"""Hostile-input tests for firmware extraction (ADR-0009). No Docker needed.

Every host-side limit has a test with a crafted tar stream: decompression/size bomb, inode
flood, depth, oversized member, path traversal (``..``, absolute, backslash), symlink,
hardlink, device/FIFO, duplicate member, and a pre-existing symlink in the work dir.
"""

import io
import tarfile
import threading
from pathlib import Path
from typing import Any

import pytest

from janus.detectors.firmware.safe_extract import (
    ExtractionLimitExceeded,
    ExtractionLimits,
    extract_tar_stream,
)
from janus.detectors.firmware.sandbox import (
    CAP_EXIT,
    PLATFORM,
    UNBLOB_IMAGE,
    ExtractionFailedError,
    ExtractionUnavailableError,
    docker_command,
    run_unblob,
)

KiB = 1024


def _tar(members: list[tuple[tarfile.TarInfo, bytes | None]], mode: str = "w") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tar:  # type: ignore[call-overload]
        for info, data in members:
            if data is not None:
                info.size = len(data)
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


def _file(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    return tarfile.TarInfo(name), data


def _special(name: str, kind: bytes, target: str = "") -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = target
    return info, None


def _extract(data: bytes, dest: Path, **limits: Any) -> Any:
    return extract_tar_stream(io.BytesIO(data), dest, ExtractionLimits().lowered(**limits))


def _escaped(tmp_path: Path) -> list[Path]:
    return [p for p in tmp_path.parent.iterdir() if p.name in ("evil", "passwd", "escape")]


# ------------------------------------------------------------------ happy path


def test_regular_tree_is_extracted(tmp_path: Path) -> None:
    data = _tar([_file("./etc/ssh/sshd_config", b"Ciphers aes128-cbc\n"), _file("bin/a", b"x")])
    report = _extract(data, tmp_path)
    assert (report.files, report.bytes_written, report.skipped) == (2, 20, [])
    assert (tmp_path / "etc/ssh/sshd_config").read_bytes() == b"Ciphers aes128-cbc\n"


def test_compressed_stream_is_accepted(tmp_path: Path) -> None:
    data = _tar([_file("a.txt", b"hello")], mode="w:gz")
    assert _extract(data, tmp_path).files == 1


# ------------------------------------------------------------------ size / count / depth limits


def test_decompression_bomb_hits_total_size_cap(tmp_path: Path) -> None:
    # 4 MiB of zeros compresses to a few KiB: a small bomb against a 1 MiB cap.
    bomb = _tar([_file(f"z{i}", b"\x00" * (1024 * KiB)) for i in range(4)], mode="w:gz")
    assert len(bomb) < 64 * KiB
    with pytest.raises(ExtractionLimitExceeded, match="total extracted bytes"):
        _extract(bomb, tmp_path, max_total_bytes=1024 * KiB + 1)


def test_inode_flood_hits_file_count_cap(tmp_path: Path) -> None:
    flood = _tar([_file(f"f{i}", b"") for i in range(30)])
    with pytest.raises(ExtractionLimitExceeded, match="more than 10 files"):
        _extract(flood, tmp_path, max_files=10)


def test_oversized_single_file(tmp_path: Path) -> None:
    with pytest.raises(ExtractionLimitExceeded, match="bytes >"):
        _extract(_tar([_file("big", b"a" * 2048)]), tmp_path, max_file_bytes=1024)


def test_nesting_depth_cap(tmp_path: Path) -> None:
    deep = "/".join(f"d{i}" for i in range(40)) + "/leaf"
    with pytest.raises(ExtractionLimitExceeded, match="path depth 41 > 32"):
        _extract(_tar([_file(deep, b"x")]), tmp_path)


def test_bytes_written_are_counted_even_if_the_header_lies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tarfile.TarFile.extractfile

    def lying(self: tarfile.TarFile, member: Any) -> io.BytesIO | None:
        real(self, member)
        return io.BytesIO(b"y" * 4096)  # more data than the header declared

    monkeypatch.setattr(tarfile.TarFile, "extractfile", lying)
    with pytest.raises(ExtractionLimitExceeded, match="bytes written"):
        _extract(_tar([_file("small", b"x")]), tmp_path, max_file_bytes=1024)


# ------------------------------------------------------------------ traversal / unsafe members


@pytest.mark.parametrize(
    "name", ["../evil", "/etc/passwd", "a/../../escape", "..\\evil", "nul\x00byte"]
)
def test_path_traversal_is_refused(tmp_path: Path, name: str) -> None:
    work = tmp_path / "work"
    work.mkdir()
    raw = _pax_named_member(name)  # tarfile refuses to *write* some names; PAX allows any
    report = _extract(raw, work)
    assert report.files == 0
    assert report.skipped
    assert "unsafe path" in report.skipped[0]
    assert not _escaped(work)
    assert not any(work.iterdir())


def _pax_named_member(name: str) -> bytes:
    """A one-member tar whose PAX 'path' record is ``name``, so any byte sequence is tested."""
    info = tarfile.TarInfo("x")
    info.size = 5
    info.pax_headers = {"path": name}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        tar.addfile(info, io.BytesIO(b"pwned"))
    return buf.getvalue()


@pytest.mark.parametrize(
    ("kind", "target", "label"),
    [
        (tarfile.SYMTYPE, "/etc/passwd", "symlink"),
        (tarfile.LNKTYPE, "etc/shadow", "hardlink"),
        (tarfile.CHRTYPE, "", "special"),
        (tarfile.FIFOTYPE, "", "special"),
    ],
)
def test_links_and_devices_are_refused(
    tmp_path: Path, kind: bytes, target: str, label: str
) -> None:
    report = _extract(_tar([_special("etc/link", kind, target)]), tmp_path)
    assert report.files == 0
    assert label in report.skipped[0]
    assert not (tmp_path / "etc" / "link").exists()


def test_symlink_then_write_through_it_is_impossible(tmp_path: Path) -> None:
    data = _tar([_special("lib", tarfile.SYMTYPE, "/etc"), _file("lib/evil", b"x")])
    report = _extract(data, tmp_path)
    assert (tmp_path / "lib" / "evil").read_bytes() == b"x"  # a real dir, not a link to /etc
    assert not (tmp_path / "lib").is_symlink()
    assert "symlink" in report.skipped[0]


def test_preexisting_symlink_in_workdir_is_not_followed(tmp_path: Path) -> None:
    work, outside = tmp_path / "work", tmp_path / "outside"
    work.mkdir()
    outside.mkdir()
    (work / "link").symlink_to(outside)
    report = _extract(_tar([_file("link/escape", b"x")]), work)
    assert "resolves outside" in report.skipped[0]
    assert not (outside / "escape").exists()


def test_duplicate_member_is_refused(tmp_path: Path) -> None:
    report = _extract(_tar([_file("a", b"first"), _file("a", b"second")]), tmp_path)
    assert (tmp_path / "a").read_bytes() == b"first"
    assert report.files == 1
    assert "duplicate" in report.skipped[0]


# ------------------------------------------------------------------ limits object


def test_limits_can_only_be_lowered() -> None:
    assert ExtractionLimits().lowered(max_files=5).max_files == 5
    with pytest.raises(ValueError, match="must be > 0 and <="):
        ExtractionLimits().lowered(max_total_bytes=10**15)
    with pytest.raises(ValueError, match="must be > 0"):
        ExtractionLimits().lowered(max_files=0)
    with pytest.raises(ValueError, match="unknown extraction limit"):
        ExtractionLimits().lowered(max_bananas=1)


# ------------------------------------------------------------------ sandbox command + runner


def test_docker_command_carries_every_control(tmp_path: Path) -> None:
    image = tmp_path / "fw.bin"
    image.write_bytes(b"x")
    limits = ExtractionLimits().lowered(max_total_bytes=1000, max_files=10, unblob_depth=3)
    cmd = docker_command(image, limits, "janus-unblob-test")
    joined = " ".join(cmd)
    for flag in (
        "--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
        "--user 1000:1000", "--pids-limit 256", "--memory 1g", f"--platform {PLATFORM}",
        "/work:rw,size=1000,nr_inodes=10,mode=1777", ",readonly", UNBLOB_IMAGE,
    ):  # fmt: skip
        assert flag in joined, flag
    assert cmd[-1] == "3"  # unblob -d
    assert "@sha256:" in UNBLOB_IMAGE


class _FakeProc:
    def __init__(self, stdout: Any, rc: int = 0) -> None:
        self.stdout = stdout
        self.rc = rc
        self.killed = threading.Event()

    def kill(self) -> None:
        self.killed.set()

    def wait(self, timeout: float | None = None) -> int:
        return self.rc


def _runner(proc: _FakeProc, killed: list[str]) -> dict[str, Any]:
    return {"popen": lambda *a, **k: proc, "kill": killed.append}


def test_run_unblob_success_and_failure(tmp_path: Path) -> None:
    killed: list[str] = []
    ok = _FakeProc(io.BytesIO(_tar([_file("etc/a.conf", b"x")])))
    report = run_unblob(tmp_path / "fw", tmp_path, ExtractionLimits(), **_runner(ok, killed))
    assert report.files == 1
    bad = _FakeProc(io.BytesIO(_tar([])), rc=1)
    with pytest.raises(ExtractionFailedError, match="code 1"):
        run_unblob(tmp_path / "fw", tmp_path / "x", ExtractionLimits(), **_runner(bad, killed))
    assert killed == []


def test_run_unblob_container_cap_exit_code(tmp_path: Path) -> None:
    proc = _FakeProc(io.BytesIO(_tar([_file("partial", b"x")])), rc=CAP_EXIT)
    with pytest.raises(ExtractionLimitExceeded, match="tmpfs size or inode cap"):
        run_unblob(tmp_path / "fw", tmp_path, ExtractionLimits(), **_runner(proc, []))


def test_run_unblob_kills_container_on_limit(tmp_path: Path) -> None:
    killed: list[str] = []
    proc = _FakeProc(io.BytesIO(_tar([_file(f"f{i}", b"") for i in range(5)])))
    with pytest.raises(ExtractionLimitExceeded):
        run_unblob(
            tmp_path / "fw", tmp_path, ExtractionLimits().lowered(max_files=2),
            **_runner(proc, killed),
        )  # fmt: skip
    assert killed
    assert killed[0].startswith("janus-unblob-")
    assert proc.killed.is_set()


def test_run_unblob_garbage_stream(tmp_path: Path) -> None:
    killed: list[str] = []
    proc = _FakeProc(io.BytesIO(b"this is not a tar stream" * 40))
    with pytest.raises(ExtractionFailedError, match="unreadable extractor output"):
        run_unblob(tmp_path / "fw", tmp_path, ExtractionLimits(), **_runner(proc, killed))
    assert killed


class _BlockingStream(io.RawIOBase):
    def __init__(self, proc_killed: threading.Event) -> None:
        self.proc_killed = proc_killed

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        self.proc_killed.wait(5)
        return 0  # stream closes once the container is killed


def test_run_unblob_wall_clock_timeout(tmp_path: Path) -> None:
    killed: list[str] = []
    proc = _FakeProc(None)
    proc.stdout = io.BufferedReader(_BlockingStream(proc.killed))
    with pytest.raises(ExtractionLimitExceeded, match="timeout"):
        run_unblob(
            tmp_path / "fw", tmp_path, ExtractionLimits().lowered(timeout_s=0.2),
            **_runner(proc, killed),
        )  # fmt: skip
    assert killed


def test_run_unblob_without_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("janus.detectors.firmware.sandbox.shutil.which", lambda _: None)
    with pytest.raises(ExtractionUnavailableError, match="docker not found"):
        run_unblob(tmp_path / "fw", tmp_path, ExtractionLimits())


def test_ci_pins_the_same_unblob_image() -> None:
    """The CI sandbox job must pull exactly the digest the code runs (ADR-0009)."""
    ci = (Path(__file__).parent.parent / ".github" / "workflows" / "ci.yml").read_text("utf-8")
    assert f"UNBLOB_IMAGE: {UNBLOB_IMAGE}" in ci
    assert "JANUS_DOCKER_TESTS" in ci
