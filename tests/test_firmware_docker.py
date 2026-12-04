"""Real sandboxed extraction (ADR-0009). Runs only with JANUS_DOCKER_TESTS=1 and Docker.

Inputs are generated here (never downloaded): a gzip'd tar firmware, a gzip bomb, an inode
flood and a nesting bomb. Each one must either extract correctly or hit a limit cleanly.
"""

import gzip
import io
import os
import shutil
import tarfile
from pathlib import Path

import pytest

from janus.detectors.base import PartialDetection
from janus.detectors.firmware import ExtractionLimits, FirmwareDetector
from tests.elf_builder import make_elf

pytestmark = pytest.mark.skipif(
    os.environ.get("JANUS_DOCKER_TESTS") != "1" or shutil.which("docker") is None,
    reason="set JANUS_DOCKER_TESTS=1 (and run Docker) for sandboxed-extraction tests",
)
MiB = 1024 * 1024


def _targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _detect(tmp_path: Path, data: bytes, limits: ExtractionLimits) -> list[str]:
    image = tmp_path / "fw.bin"
    image.write_bytes(data)
    return [
        f"{o.location.path}|{o.crypto.name}"
        for o in FirmwareDetector(limits).detect(image, "fw.bin")
    ]


def test_real_extraction_finds_inner_crypto(tmp_path: Path) -> None:
    fw = _targz(
        {
            "rootfs/usr/bin/agent": make_elf(needed=("libcrypto.so.3",), imported=("EVP_md5",)),
            "rootfs/etc/ssh/sshd_config": b"Ciphers 3des-cbc\n",
        }
    )
    got = _detect(tmp_path, fw, ExtractionLimits())
    assert any(g.endswith("/rootfs/usr/bin/agent|libcrypto.so.3") for g in got), got
    assert any(g.endswith("/rootfs/usr/bin/agent|md5") for g in got), got
    assert any(g.endswith("/rootfs/etc/ssh/sshd_config|3des-cbc") for g in got), got
    assert all(g.startswith("fw.bin!/") for g in got)


def test_gzip_bomb_is_stopped(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0) as gz:
        for _ in range(256):
            gz.write(b"\x00" * MiB)  # 256 MiB of zeros
    assert len(buf.getvalue()) < 2 * MiB
    limits = ExtractionLimits().lowered(max_total_bytes=16 * MiB)
    with pytest.raises(PartialDetection, match="limit exceeded"):
        _detect(tmp_path, buf.getvalue(), limits)


def test_inode_flood_is_stopped(tmp_path: Path) -> None:
    flood = _targz({f"f/{i}": b"" for i in range(400)})
    with pytest.raises(PartialDetection, match="limit exceeded"):
        _detect(tmp_path, flood, ExtractionLimits().lowered(max_files=50))


def test_nesting_beyond_unblob_depth_is_not_unpacked(tmp_path: Path) -> None:
    data = _targz({"deep/sshd_config": b"Ciphers arcfour\n"})
    for level in range(5):
        data = _targz({f"layer{level}.tar.gz": data})
    got = _detect(tmp_path, data, ExtractionLimits().lowered(unblob_depth=2))
    assert not any("arcfour" in g for g in got)
