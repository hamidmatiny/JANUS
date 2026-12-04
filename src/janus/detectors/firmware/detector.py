"""Firmware image detector (ADR-0009).

Default: raw-byte scan of the image (constants + library banners; ADR-0008), with no
extraction. With extraction limits configured (``janus scan --extract-firmware``), the image is
unpacked by unblob inside the sandbox, and the binary/certs/config/deps/source detectors run on
the extracted files. Findings are attributed as ``<image>!/<inner path>``.
"""

import shutil
import tempfile
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import ClassVar

from janus.core.models import AssetKind
from janus.detectors.base import Detector, Observation, PartialDetection
from janus.detectors.binary.detector import BinaryAnalyzer, BinaryDetector
from janus.detectors.binary.elf import is_elf
from janus.detectors.certs.detector import CertificateDetector
from janus.detectors.config.detector import ConfigDetector
from janus.detectors.deps.detector import DependencyDetector
from janus.detectors.firmware.safe_extract import (
    ExtractionLimitExceeded,
    ExtractionLimits,
    ExtractReport,
)
from janus.detectors.firmware.sandbox import (
    ExtractionFailedError,
    ExtractionUnavailableError,
    run_unblob,
)
from janus.detectors.source.detector import SourceDetector

MAX_IMAGE_BYTES = 1024 * 1024 * 1024
# (offset, magic) of container/filesystem formats commonly found in firmware.
FIRMWARE_MAGICS: tuple[tuple[int, bytes], ...] = (
    (0, b"hsqs"),  # squashfs LE
    (0, b"sqsh"),  # squashfs BE
    (0, b"070701"),  # cpio newc
    (0, b"070702"),  # cpio crc
    (0, b"070707"),  # cpio odc
    (0, b"\x27\x05\x19\x56"),  # U-Boot uImage
    (0, b"UBI#"),  # UBI
    (0, b"\x85\x19"),  # JFFS2 LE
    (0, b"\x19\x85"),  # JFFS2 BE
    (0, b"\xd0\x0d\xfe\xed"),  # FIT / device tree
    (0, b"HDR0"),  # TRX
    (0, b"\x1f\x8b"),  # gzip
    (0, b"\xfd7zXZ\x00"),  # xz
    (0, b"\x28\xb5\x2f\xfd"),  # zstd
    (0, b"BZh"),  # bzip2
    (257, b"ustar"),  # tar
)
FIRMWARE_SUFFIXES = frozenset(
    {".bin", ".img", ".fw", ".trx", ".chk", ".ubi", ".squashfs", ".cpio", ".itb", ".uimage"}
)

Extractor = Callable[[Path, Path, ExtractionLimits], ExtractReport]


def _default_inner(analyzer: BinaryAnalyzer) -> list[Detector]:
    return [
        BinaryDetector(analyzer),
        CertificateDetector(),
        ConfigDetector(),
        DependencyDetector(),
        SourceDetector(),
    ]


class FirmwareDetector(Detector):
    name: ClassVar[str] = "firmware"
    asset_kind: ClassVar[AssetKind] = AssetKind.EMBEDDED_FIRMWARE

    def __init__(
        self,
        limits: ExtractionLimits | None = None,
        *,
        analyzer: BinaryAnalyzer | None = None,
        inner: Sequence[Detector] | None = None,
        extractor: Extractor | None = None,
        max_bytes: int = MAX_IMAGE_BYTES,
    ) -> None:
        self.limits = limits  # None = raw-byte scan only, never unpack
        self.analyzer = analyzer or BinaryAnalyzer()
        self.inner = list(inner) if inner is not None else _default_inner(self.analyzer)
        self.extractor: Extractor = extractor or run_unblob
        self.max_bytes = max_bytes

    def accepts(self, path: Path) -> bool:
        if path.stat().st_size > self.max_bytes:
            return False
        with path.open("rb") as fh:
            head = fh.read(512)
        if is_elf(head):
            return False  # the binary detector owns ELF files
        if any(head[off : off + len(magic)] == magic for off, magic in FIRMWARE_MAGICS):
            return True
        return path.suffix.lower() in FIRMWARE_SUFFIXES

    def detect(self, path: Path, rel: str) -> Iterable[Observation]:
        raw = self._raw(path, rel)
        if self.limits is None:
            return raw
        work = Path(tempfile.mkdtemp(prefix="janus-fw-"))
        try:
            try:
                report = self.extractor(path, work, self.limits)
            except ExtractionLimitExceeded as exc:
                raise PartialDetection(
                    f"firmware extraction limit exceeded: {exc}; raw bytes scanned only", raw
                ) from exc
            except (ExtractionFailedError, ExtractionUnavailableError) as exc:
                raise PartialDetection(
                    f"firmware not extracted: {exc}; raw bytes scanned only", raw
                ) from exc
            observations, problems = self._scan_tree(work, rel)
            problems += report.skipped
            if problems:
                shown = "; ".join(problems[:5])
                more = f" (+{len(problems) - 5} more)" if len(problems) > 5 else ""
                raise PartialDetection(
                    f"firmware extracted with issues: {shown}{more}", observations
                )
            return observations
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # ------------------------------------------------------------------ helpers

    def _raw(self, path: Path, rel: str) -> list[Observation]:
        obs = self.analyzer.observe(path.read_bytes(), rel, parse=False)
        return [self._tag(o, "raw-bytes", o.location.path or rel) for o in obs]

    def _scan_tree(self, work: Path, rel: str) -> tuple[list[Observation], list[str]]:
        from janus.engine import iter_files  # local import: the engine imports this module

        out: list[Observation] = []
        problems: list[str] = []
        for file in iter_files(work):
            inner_rel = file.relative_to(work).as_posix()
            for det in self.inner:
                try:
                    if not det.accepts(file):
                        continue
                    found = list(det.detect(file, inner_rel))
                except PartialDetection as exc:
                    problems.append(f"{inner_rel}: {exc}")
                    found = exc.observations
                except Exception as exc:  # one bad inner file never aborts the image
                    problems.append(f"{inner_rel}: {det.name}: {type(exc).__name__}: {exc}")
                    continue
                out += [self._tag(o, det.name, f"{rel}!/{inner_rel}") for o in found]
        return out, problems

    @staticmethod
    def _tag(obs: Observation, inner_detector: str, path: str) -> Observation:
        props = {**obs.crypto.properties, "inner_detector": inner_detector}
        return Observation(
            crypto=obs.crypto.model_copy(update={"properties": props}),
            location=obs.location.model_copy(update={"path": path}),
            evidence=obs.evidence,
            confidence=obs.confidence,
        )
