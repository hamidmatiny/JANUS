"""Firmware detector tests (ADR-0009). The extractor is injected, so no Docker is needed.

Real sandboxed extraction is covered by tests/test_firmware_docker.py (JANUS_DOCKER_TESTS=1).
"""

import tempfile
from pathlib import Path

import pytest

from janus.detectors.base import PartialDetection
from janus.detectors.binary.signatures import load_signatures
from janus.detectors.firmware import ExtractionLimitExceeded, ExtractionLimits, FirmwareDetector
from janus.detectors.firmware.safe_extract import ExtractReport
from janus.detectors.firmware.sandbox import ExtractionFailedError
from janus.engine import scan
from tests.elf_builder import make_elf

AES = next(s for s in load_signatures().signatures if s.id == "aes-sbox").patterns[0]


def _image(tmp_path: Path, name: str = "fw.bin", data: bytes = b"hsqs" + b"\x00" * 60) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _fake_extractor(files: dict[str, bytes], skipped: list[str] | None = None):  # type: ignore[no-untyped-def]
    seen: list[Path] = []

    def extract(image: Path, dest: Path, limits: ExtractionLimits) -> ExtractReport:
        seen.append(dest)
        for rel, data in files.items():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).write_bytes(data)
        return ExtractReport(files=len(files), skipped=list(skipped or []))

    extract.seen = seen  # type: ignore[attr-defined]
    return extract


@pytest.mark.parametrize(
    ("name", "data", "accepted"),
    [
        ("fw.bin", b"random bytes", True),  # suffix
        ("rootfs", b"hsqs" + b"\x00" * 12, True),  # squashfs magic
        ("initrd", b"070701" + b"0" * 10, True),  # cpio
        ("blob.gz", b"\x1f\x8b\x08\x00", True),
        ("app", make_elf(), False),  # ELF belongs to the binary detector
        ("notes.txt", b"hello", False),
    ],
)
def test_accepts(tmp_path: Path, name: str, data: bytes, accepted: bool) -> None:
    assert FirmwareDetector().accepts(_image(tmp_path, name, data)) is accepted


def test_size_cap(tmp_path: Path) -> None:
    assert not FirmwareDetector(max_bytes=4).accepts(_image(tmp_path))


def test_raw_scan_without_extraction(tmp_path: Path) -> None:
    img = _image(tmp_path, data=b"\x00" * 100 + AES + b"OpenSSL 1.1.1w  11 Sep 2023")
    obs = list(FirmwareDetector().detect(img, "fw.bin"))
    kinds = {(o.crypto.name, o.crypto.properties["evidence_kind"]) for o in obs}
    assert kinds == {("AES", "constant"), ("OpenSSL", "string")}
    assert {o.crypto.properties["inner_detector"] for o in obs} == {"raw-bytes"}
    assert {o.location.path for o in obs} == {"fw.bin"}


def test_extracted_tree_is_scanned_and_attributed(tmp_path: Path) -> None:
    files = {
        "fw_extract/rootfs/usr/bin/agent": make_elf(
            needed=("libcrypto.so.3",), imported=("EVP_aes_128_cbc",)
        ),
        "fw_extract/rootfs/etc/ssh/sshd_config": b"Ciphers aes128-cbc,aes256-gcm@openssh.com\n",
        "fw_extract/rootfs/etc/motd": b"welcome",
    }
    extractor = _fake_extractor(files)
    det = FirmwareDetector(ExtractionLimits(), extractor=extractor)
    obs = list(det.detect(_image(tmp_path), "images/fw.bin"))
    got = {(o.location.path, o.crypto.name, o.crypto.properties["inner_detector"]) for o in obs}
    agent = "images/fw.bin!/fw_extract/rootfs/usr/bin/agent"
    sshd = "images/fw.bin!/fw_extract/rootfs/etc/ssh/sshd_config"
    assert (agent, "libcrypto.so.3", "binary") in got
    assert (agent, "aes_128_cbc", "binary") in got
    assert (sshd, "aes128-cbc", "config") in got
    assert all(o.location.line == 1 for o in obs if o.location.path == sshd)
    assert not extractor.seen[0].exists()  # work dir removed


def test_limit_exceeded_keeps_raw_findings_and_reports(tmp_path: Path) -> None:
    def bomb(image: Path, dest: Path, limits: ExtractionLimits) -> ExtractReport:
        (dest / "partial").write_bytes(b"x")
        raise ExtractionLimitExceeded("total extracted bytes > 1")

    img = _image(tmp_path, data=b"hsqs" + AES)
    with pytest.raises(PartialDetection, match="limit exceeded") as exc:
        list(FirmwareDetector(ExtractionLimits(), extractor=bomb).detect(img, "fw.bin"))
    assert [o.crypto.name for o in exc.value.observations] == ["AES"]  # raw scan only


def test_extractor_failure_and_unsafe_members(tmp_path: Path) -> None:
    def failing(image: Path, dest: Path, limits: ExtractionLimits) -> ExtractReport:
        raise ExtractionFailedError("unblob exited with code 1")

    with pytest.raises(PartialDetection, match="not extracted"):
        list(FirmwareDetector(ExtractionLimits(), extractor=failing).detect(_image(tmp_path), "f"))
    skipping = _fake_extractor({"a/sshd_config": b"MACs hmac-md5\n"}, ["'../x': unsafe path"])
    with pytest.raises(PartialDetection, match="unsafe path") as exc:
        list(FirmwareDetector(ExtractionLimits(), extractor=skipping).detect(_image(tmp_path), "f"))
    assert [o.crypto.name for o in exc.value.observations] == ["md5"]


def test_inner_detector_errors_do_not_abort_the_image(tmp_path: Path) -> None:
    files = {"x/broken": b"\x7fELF" + b"\xff" * 80, "x/sshd_config": b"Ciphers 3des-cbc\n"}
    det = FirmwareDetector(ExtractionLimits(), extractor=_fake_extractor(files))
    with pytest.raises(PartialDetection, match="malformed ELF") as exc:
        list(det.detect(_image(tmp_path), "fw.bin"))
    assert [o.crypto.name for o in exc.value.observations] == ["3des-cbc"]


def test_engine_records_partial_firmware(tmp_path: Path) -> None:
    def failing(image: Path, dest: Path, limits: ExtractionLimits) -> ExtractReport:
        raise ExtractionLimitExceeded("more than 1 files")

    _image(tmp_path, data=b"hsqs" + AES)
    result = scan(tmp_path, detectors=[FirmwareDetector(ExtractionLimits(), extractor=failing)])
    assert [e.detector for e in result.errors] == ["firmware"]
    assert "limit exceeded" in result.errors[0].message
    assert [f.crypto_asset.name for f in result.findings] == ["AES"]
    assert not list(Path(tempfile.gettempdir()).glob("janus-fw-*/partial"))


def test_raw_scan_never_parses_elf_or_reports_linked_libraries(tmp_path: Path) -> None:
    """Without --extract-firmware an image is only scanned for constants/banners (ADR-0008/9):
    an embedded, uncompressed ELF with DT_NEEDED must not yield linked-library or API findings."""
    elf = make_elf(needed=("libcrypto.so.3",), imported=("EVP_md5",), rodata=AES)
    img = _image(tmp_path, data=b"hsqs" + b"\x00" * 60 + elf)
    obs = list(FirmwareDetector().detect(img, "fw.bin"))
    assert {o.crypto.properties["evidence_kind"] for o in obs} == {"constant"}
    assert [o.crypto.name for o in obs] == ["AES"]
    # Even a blob that *starts* with ELF magic is never parsed by the raw scan (the engine
    # routes such files to the binary detector, but detect() itself must not parse).
    raw_elf = _image(tmp_path, "elf.bin", elf)
    kinds = {o.crypto.properties["evidence_kind"] for o in FirmwareDetector().detect(raw_elf, "e")}
    assert kinds == {"constant"}


def test_scan_without_extraction_is_independent_of_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same output whether or not Docker exists, when --extract-firmware is not set."""
    _image(tmp_path, data=b"hsqs" + AES)
    (tmp_path / "svc").write_bytes(make_elf(needed=("libcrypto.so.3",), imported=("EVP_md5",)))

    def ids() -> list[tuple[str, str, str]]:
        r = scan(tmp_path)
        return [(f.id, f.detector, f.crypto_asset.name) for f in r.findings] + [
            (e.detector, e.path or "", e.message) for e in r.errors
        ]

    with_docker = ids()
    monkeypatch.setattr("janus.detectors.firmware.sandbox.shutil.which", lambda _: None)
    monkeypatch.setenv("PATH", "")
    assert ids() == with_docker
    findings = {(i[1], i[2]) for i in with_docker}
    assert ("firmware", "AES") in findings  # raw-byte constant from the image
    assert ("binary", "libcrypto.so.3") in findings  # the ELF itself is still parsed
