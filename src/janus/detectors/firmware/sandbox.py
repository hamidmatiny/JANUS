"""Run unblob ONLY inside a locked-down container and stream the result back (ADR-0009).

Layer 1 (kernel): read-only rootfs, no network, no capabilities, non-root user, pids/memory/CPU
caps, output on a tmpfs capped by size and inode count, unblob recursion depth cap.
Layer 2 (host): the tar stream is extracted by ``safe_extract`` with its own limits.
"""

import shutil
import subprocess
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

from janus.detectors.firmware.safe_extract import (
    ExtractionLimitExceeded,
    ExtractionLimits,
    ExtractReport,
    extract_tar_stream,
)

UNBLOB_IMAGE = (
    "ghcr.io/onekey-sec/unblob"
    "@sha256:b1c02f12550cec15516f1e5acc8dcb0a1422462f576a431ae83269c41fb02b53"
)  # unblob 26.11.26, pinned by digest (ADR-0009)
PLATFORM = "linux/amd64"
CAP_EXIT = 75  # the container saw its tmpfs size/inode cap (unblob itself exits 0 on ENOSPC)
_SCRIPT = (
    'unblob -d "$1" -p 2 -e /work/out --log /tmp/unblob.log /in/firmware >/tmp/unblob.out 2>&1;'
    " rc=$?; cap=0;"
    ' grep -qs "No space left on device" /tmp/unblob.log /tmp/unblob.out && cap=1;'
    " [ \"$(df -P /work | awk 'NR==2{print $4}')\" -lt 256 ] && cap=1;"
    " [ \"$(df -Pi /work | awk 'NR==2{print $4}')\" -lt 8 ] && cap=1;"
    " mkdir -p /work/out 2>/dev/null; tar -C /work/out -cf - . ;"
    f' [ "$cap" = 1 ] && exit {CAP_EXIT}; exit $rc'
)


class ExtractionUnavailableError(RuntimeError):
    """Docker is not available, so firmware cannot be extracted safely."""


class ExtractionFailedError(RuntimeError):
    """The sandboxed extractor failed; partial output is discarded."""


def docker_command(image: Path, limits: ExtractionLimits, name: str) -> list[str]:
    """The exact `docker run` invocation. Every flag here is a security control."""
    return [
        "docker", "run", "--rm", "--name", name,
        "--platform", PLATFORM,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", "1000:1000",
        "--pids-limit", "256",
        "--memory", "1g",
        "--cpus", "2",
        "--tmpfs",
        f"/work:rw,size={limits.max_total_bytes},nr_inodes={limits.max_files},mode=1777",
        "--tmpfs", "/tmp:rw,size=64m,mode=1777",  # noqa: S108 - path inside the container
        "--mount", f"type=bind,source={image.resolve()},target=/in/firmware,readonly",
        "--entrypoint", "sh",
        UNBLOB_IMAGE,
        "-c", _SCRIPT, "janus-unblob", str(limits.unblob_depth),
    ]  # fmt: skip


Popen = Callable[..., "subprocess.Popen[bytes]"]


def _docker_kill(name: str) -> None:
    subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["docker", "kill", name],  # noqa: S607 - docker resolved from PATH by design
        capture_output=True,
        check=False,
        timeout=30,
    )


def run_unblob(
    image: Path,
    dest: Path,
    limits: ExtractionLimits,
    *,
    popen: Popen | None = None,
    kill: Callable[[str], None] = _docker_kill,
    docker: str | None = None,
) -> ExtractReport:
    """Extract ``image`` into the empty directory ``dest`` through the sandbox."""
    if popen is None:
        if (docker or shutil.which("docker")) is None:
            raise ExtractionUnavailableError("docker not found on PATH")
        popen = subprocess.Popen
    name = f"janus-unblob-{uuid.uuid4().hex[:12]}"
    proc = popen(
        docker_command(image, limits, name),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
    )
    timed_out = threading.Event()

    def on_timeout() -> None:
        timed_out.set()
        kill(name)
        proc.kill()

    timer = threading.Timer(limits.timeout_s, on_timeout)
    timer.start()
    stream: IO[bytes] | Any = proc.stdout
    try:
        report = extract_tar_stream(stream, dest, limits)
    except ExtractionLimitExceeded:
        kill(name)
        proc.kill()
        raise
    except Exception as exc:  # broken/truncated stream: never present partial output
        kill(name)
        proc.kill()
        if timed_out.is_set():
            raise ExtractionLimitExceeded(f"timeout after {limits.timeout_s:g}s") from exc
        raise ExtractionFailedError(f"unreadable extractor output: {exc}") from exc
    finally:
        timer.cancel()
    rc = proc.wait(timeout=60)
    if timed_out.is_set():
        raise ExtractionLimitExceeded(f"timeout after {limits.timeout_s:g}s")
    if rc == CAP_EXIT:
        raise ExtractionLimitExceeded(
            "container tmpfs size or inode cap reached (decompression or inode bomb?)"
        )
    if rc != 0:
        raise ExtractionFailedError(
            f"unblob exited with code {rc} (possible tmpfs size/inode cap hit or corrupt input)"
        )
    return report
