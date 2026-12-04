"""Scan engine (ADR-0005): walk a target, run detectors, classify, build a ScanResult."""

import os
from collections import Counter
from collections.abc import Iterator, Sequence
from datetime import datetime
from pathlib import Path

from janus import __version__
from janus.core.classifier import Classifier, default_classifier
from janus.core.models import Asset, Finding, ScanError, ScanResult, finding_id
from janus.detectors.base import Detector, PartialDetection
from janus.detectors.binary.detector import BinaryAnalyzer, BinaryDetector
from janus.detectors.certs.detector import CertificateDetector
from janus.detectors.config.detector import ConfigDetector
from janus.detectors.deps.detector import DependencyDetector
from janus.detectors.firmware.detector import FirmwareDetector
from janus.detectors.firmware.safe_extract import ExtractionLimits
from janus.detectors.source.detector import SourceDetector

DEFAULT_EXCLUDES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".tox",
        ".nox",
        ".idea",
        ".vscode",
    }
)


def default_detectors(extract_firmware: ExtractionLimits | None = None) -> list[Detector]:
    """All detectors. Firmware is unpacked (sandboxed, ADR-0009) only if limits are given."""
    analyzer = BinaryAnalyzer()
    return [
        SourceDetector(),
        DependencyDetector(),
        CertificateDetector(),
        ConfigDetector(),
        BinaryDetector(analyzer),
        FirmwareDetector(extract_firmware, analyzer=analyzer),
    ]


def iter_files(root: Path, excludes: frozenset[str] = DEFAULT_EXCLUDES) -> Iterator[Path]:
    """Yield regular files under ``root`` in sorted order, never following symlinks."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in excludes)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                yield path


def scan(
    target: Path,
    *,
    detectors: Sequence[Detector] | None = None,
    classifier: Classifier | None = None,
    extract_firmware: ExtractionLimits | None = None,
    started_at: datetime | None = None,
    exclude: frozenset[str] = frozenset(),
) -> ScanResult:
    """Scan ``target`` (file or directory) and return a classified ScanResult."""
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(f"scan target does not exist: {target}")
    dets = list(detectors) if detectors is not None else default_detectors(extract_firmware)
    clf = classifier or default_classifier()
    root = target if target.is_dir() else target.parent
    assets: dict[str, Asset] = {}
    findings: dict[str, Finding] = {}
    errors: list[ScanError] = []

    for path in iter_files(target, DEFAULT_EXCLUDES | exclude):
        rel = path.relative_to(root).as_posix()
        for det in dets:
            try:
                if not det.accepts(path):
                    continue
                observations = list(det.detect(path, rel))
            except PartialDetection as exc:
                errors.append(ScanError(detector=det.name, path=rel, message=str(exc)))
                observations = exc.observations
            except Exception as exc:  # one bad file must never abort the whole scan
                errors.append(
                    ScanError(detector=det.name, path=rel, message=f"{type(exc).__name__}: {exc}")
                )
                continue
            if not observations:
                continue
            asset_id = f"{det.asset_kind.value}:{target.name}"
            assets.setdefault(
                asset_id,
                Asset(
                    id=asset_id, name=f"{target.name} ({det.asset_kind.value})", kind=det.asset_kind
                ),
            )
            seen: Counter[str] = Counter()
            for obs in observations:
                # Identical observations at one location are separate occurrences (one finding
                # per occurrence, e.g. ECDHE in two suites of one cipher string), never merged.
                base = finding_id(det.name, obs.location, obs.crypto)
                seen[base] += 1
                fid = finding_id(det.name, obs.location, obs.crypto, seen[base])
                findings[fid] = Finding(
                    id=fid,
                    detector=det.name,
                    asset_id=asset_id,
                    crypto_asset=obs.crypto,
                    location=obs.location,
                    classification=clf.classify_asset(obs.crypto),
                    evidence=obs.evidence,
                    confidence=obs.confidence,
                )

    ordered = sorted(
        findings.values(),
        key=lambda f: (
            f.location.path or "",
            f.location.line or 0,
            f.detector,
            f.crypto_asset.name,
        ),
    )
    return ScanResult(
        janus_version=__version__,
        rules_version=clf.rules_version,
        target=str(target),
        started_at=started_at,  # the caller owns the clock (ADR-0010)
        assets=sorted(assets.values(), key=lambda a: a.id),
        findings=ordered,
        errors=errors,
    )
