"""One long-lived, locked-down OpenSSL container per lab session; commands via `docker exec`
with argv lists (no shell). Keys live in a host temp dir that is deleted on exit."""

import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from types import TracebackType
from typing import Self

from janus.lab.images import UNAME, EmulationError, image_for, native_platform

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.:/=+@-]{1,10000}$")


class LabError(RuntimeError):
    """A lab command failed unexpectedly."""


class LabSession:
    def __init__(self, platform: str | None = None) -> None:
        self.platform = platform or native_platform()
        self.image = image_for(self.platform)
        self.name = f"janus-lab-{uuid.uuid4().hex[:12]}"
        self.workdir = Path(tempfile.mkdtemp(prefix="janus-lab-"))

    def __enter__(self) -> Self:
        if shutil.which("docker") is None:
            raise LabError("docker not found on PATH (the lab needs Docker)")
        uid = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "65534:65534"
        argv = [
            "docker", "run", "-d", "--rm", "--name", self.name, "--platform", self.platform,
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", uid, "--pids-limit", "64",
            "--tmpfs", "/tmp:rw,size=16m",  # noqa: S108 - a path inside the container
            "-v", f"{self.workdir}:/work", "-w", "/work",
            "--entrypoint", "sleep", self.image, "3600",
        ]  # fmt: skip
        subprocess.run(argv, check=True, capture_output=True, timeout=300)  # noqa: S603
        arch = self.run(["uname", "-m"]).strip()
        if arch != UNAME[self.platform]:
            self.__exit__(None, None, None)
            raise EmulationError(f"container reports {arch!r}, expected {UNAME[self.platform]!r}")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True, check=False)  # noqa: S603, S607
        shutil.rmtree(self.workdir, ignore_errors=True)  # private keys never outlive the session

    def run(self, argv: list[str], *, check: bool = True) -> str:
        """Run ``argv`` inside the container (no shell); returns stdout+stderr."""
        if any(not _SAFE_ARG.match(a) for a in argv):
            raise LabError(f"refusing unsafe argument in {argv[:3]}")
        proc = subprocess.run(  # noqa: S603
            ["docker", "exec", self.name, *argv],  # noqa: S607
            capture_output=True, text=True, timeout=600, check=False,
        )  # fmt: skip
        out = proc.stdout + proc.stderr
        if check and proc.returncode != 0:
            raise LabError(f"{' '.join(argv[:4])} failed ({proc.returncode}): {out.strip()[:300]}")
        return out

    def ok(self, argv: list[str]) -> bool:
        return (
            subprocess.run(  # noqa: S603
                ["docker", "exec", self.name, *argv],  # noqa: S607
                capture_output=True,
                check=False,
                timeout=600,
            ).returncode
            == 0
        )

    def path(self, name: str) -> Path:
        return self.workdir / name
