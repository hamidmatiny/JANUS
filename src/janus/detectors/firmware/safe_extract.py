"""Host-side, limit-enforcing extraction of the tar stream produced by the sandbox (ADR-0009).

The stream is untrusted. Members are written one by one into ``dest``. The host never trusts
member headers alone: bytes actually written are counted too. Crossing any size, count or
depth limit aborts (ExtractionLimitExceeded). Unsafe members (absolute paths, ``..``,
symlinks, hardlinks, devices, sparse files) are refused and recorded, never "fixed up".
"""

import os
import tarfile
from dataclasses import dataclass, field, fields, replace
from pathlib import Path, PurePosixPath
from typing import IO, Self

MiB = 1024 * 1024
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class ExtractionLimits:
    """Hard limits for one firmware image. They can be lowered, never raised (ADR-0009)."""

    max_total_bytes: int = 512 * MiB
    max_files: int = 20_000
    max_file_bytes: int = 128 * MiB
    max_depth: int = 32
    unblob_depth: int = 8
    timeout_s: float = 300.0

    def lowered(self, **changes: float) -> Self:
        """A copy with some limits lowered; raising any limit above the default is refused."""
        defaults = type(self)()
        names = {f.name for f in fields(self)}
        for key, value in changes.items():
            if key not in names:
                raise ValueError(f"unknown extraction limit {key!r}")
            if value <= 0 or value > getattr(defaults, key):
                raise ValueError(f"{key} must be > 0 and <= {getattr(defaults, key)}")
        return replace(self, **changes)  # type: ignore[arg-type]


class ExtractionLimitExceeded(Exception):  # noqa: N818 - reads naturally at raise sites
    """A size, count, depth or time limit was crossed; the extraction is aborted."""


@dataclass
class ExtractReport:
    files: int = 0
    bytes_written: int = 0
    skipped: list[str] = field(default_factory=list)


def _relative_parts(name: str) -> tuple[str, ...] | None:
    """Safe relative path parts of a member name, or None if the name must be refused."""
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        return None
    parts = tuple(p for p in PurePosixPath(name).parts if p not in ("", "."))
    if any(p == ".." for p in parts):
        return None
    return parts


def extract_tar_stream(fileobj: IO[bytes], dest: Path, limits: ExtractionLimits) -> ExtractReport:
    """Extract an untrusted tar stream into the empty directory ``dest`` under ``limits``."""
    root = dest.resolve()
    report = ExtractReport()
    with tarfile.open(fileobj=fileobj, mode="r|*") as tar:
        for member in tar:
            parts = _relative_parts(member.name)
            if parts is None:
                report.skipped.append(f"{member.name!r}: unsafe path")
                continue
            if not parts:
                continue  # the archive root "."
            if len(parts) > limits.max_depth:
                raise ExtractionLimitExceeded(
                    f"path depth {len(parts)} > {limits.max_depth}: {'/'.join(parts[:4])}/…"
                )
            target = root.joinpath(*parts)
            if not target.resolve().is_relative_to(root):  # defence in depth
                report.skipped.append(f"{member.name!r}: resolves outside the work dir")
                continue
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isreg() or member.issparse():
                kind = "symlink" if member.issym() else "hardlink" if member.islnk() else "special"
                report.skipped.append(f"{member.name!r}: {kind} member refused")
                continue
            report.files += 1
            if report.files > limits.max_files:
                raise ExtractionLimitExceeded(f"more than {limits.max_files} files")
            if member.size > limits.max_file_bytes:
                raise ExtractionLimitExceeded(
                    f"{'/'.join(parts)}: {member.size} bytes > {limits.max_file_bytes}"
                )
            if report.bytes_written + member.size > limits.max_total_bytes:
                raise ExtractionLimitExceeded(f"total extracted bytes > {limits.max_total_bytes}")
            source = tar.extractfile(member)
            if source is None:  # pragma: no cover - regular members always have a stream
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            written = 0
            try:
                fd = os.open(target, flags, 0o600)
            except FileExistsError:
                report.files -= 1
                report.skipped.append(f"{member.name!r}: duplicate member refused")
                continue
            with os.fdopen(fd, "wb") as out:
                while chunk := source.read(_CHUNK):
                    written += len(chunk)
                    if (
                        written > limits.max_file_bytes
                        or report.bytes_written + written > limits.max_total_bytes
                    ):
                        raise ExtractionLimitExceeded("bytes written exceed the declared limits")
                    out.write(chunk)
            report.bytes_written += written
    return report
