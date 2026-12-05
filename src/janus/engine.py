"""Scan engine (ADR-0005): walk a target, run detectors, classify, build a ScanResult."""

import os
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from datetime import datetime
from pathlib import Path

from janus import __version__
from janus.core.classifier import Classifier, default_classifier
from janus.core.models import (
    Asset,
    AssetKind,
    Finding,
    ScanError,
    ScanResult,
    UnresolvedSite,
    finding_id,
)
from janus.detectors.base import Detector, Observation, PartialDetection
from janus.detectors.binary.detector import BinaryAnalyzer, BinaryDetector
from janus.detectors.certs.detector import CertificateDetector
from janus.detectors.config.detector import ConfigDetector
from janus.detectors.deps.detector import DependencyDetector
from janus.detectors.firmware.detector import FirmwareDetector
from janus.detectors.firmware.safe_extract import ExtractionLimits
from janus.detectors.source.detector import SourceDetector
from janus.tls.allowlist import Allowlist
from janus.tls.probe import Prober
from janus.tls.scanner import scan_endpoints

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


def iter_files(
    root: Path,
    excludes: frozenset[str] = DEFAULT_EXCLUDES,
    exclude_paths: frozenset[str] = frozenset(),
) -> Iterator[Path]:
    """Yield regular files under ``root`` in sorted order, never following symlinks.

    ``excludes`` are directory names pruned at any depth; ``exclude_paths`` are POSIX paths
    relative to ``root`` (a directory is pruned, a file is skipped).
    """
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in excludes and (here / d).relative_to(root).as_posix() not in exclude_paths
        )
        for name in sorted(filenames):
            path = here / name
            if path.relative_to(root).as_posix() in exclude_paths:
                continue
            if path.is_file() and not path.is_symlink():
                yield path


def to_findings(
    detector: str, asset_id: str, observations: Iterable[Observation], clf: Classifier
) -> list[Finding]:
    """Classify observations into findings. Identical observations at one location are
    separate occurrences (one finding each, e.g. ECDHE in two suites of one cipher string)."""
    out: list[Finding] = []
    seen: Counter[str] = Counter()
    for obs in observations:
        base = finding_id(detector, obs.location, obs.crypto)
        seen[base] += 1
        fid = finding_id(detector, obs.location, obs.crypto, seen[base])
        out.append(
            Finding(
                id=fid,
                detector=detector,
                asset_id=asset_id,
                crypto_asset=obs.crypto,
                location=obs.location,
                classification=clf.classify_asset(obs.crypto),
                evidence=obs.evidence,
                confidence=obs.confidence,
            )
        )
    return out


def _ordered(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            f.location.path or f.location.endpoint or "",
            f.location.line or 0,
            f.detector,
            f.crypto_asset.name,
            f.id,
        ),
    )


def scan_tls(
    endpoints: list[str],
    *,
    allowlist: Allowlist,
    prober: Prober,
    classifier: Classifier | None = None,
    started_at: datetime | None = None,
) -> ScanResult:
    """Probe allowlisted TLS endpoints (ADR-0012). Raises RefusedError before any traffic."""
    clf = classifier or default_classifier()
    outcome = scan_endpoints(endpoints, allowlist, prober)
    asset = Asset(id="tls_endpoint:tls", name="TLS endpoints", kind=AssetKind.TLS_ENDPOINT)
    findings = to_findings("tls", asset.id, outcome.observations, clf)
    return ScanResult(
        janus_version=__version__,
        rules_version=clf.rules_version,
        target="tls:" + ",".join(endpoints),
        started_at=started_at,
        assets=[asset] if findings else [],
        findings=_ordered(findings),
        errors=[ScanError(detector="tls", path=e, message=m) for e, m in outcome.errors],
    )


def merge(a: ScanResult, b: ScanResult) -> ScanResult:
    """Combine a file scan and a TLS scan into one result (same rules version required)."""
    if a.rules_version != b.rules_version:
        raise ValueError("cannot merge scans made with different rules versions")
    assets = {x.id: x for x in [*a.assets, *b.assets]}
    return a.model_copy(
        update={
            "target": f"{a.target} + {b.target}",
            "assets": sorted(assets.values(), key=lambda x: x.id),
            "findings": _ordered([*a.findings, *b.findings]),
            "errors": [*a.errors, *b.errors],
            "unresolved": [*a.unresolved, *b.unresolved],
        }
    )


def scan(
    target: Path,
    *,
    detectors: Sequence[Detector] | None = None,
    classifier: Classifier | None = None,
    extract_firmware: ExtractionLimits | None = None,
    started_at: datetime | None = None,
    exclude: frozenset[str] = frozenset(),
    exclude_paths: frozenset[str] = frozenset(),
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
    unresolved: dict[tuple[str, str, int | None, str], UnresolvedSite] = {}

    for path in iter_files(target, DEFAULT_EXCLUDES | exclude, exclude_paths):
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
            for o in observations:
                if o.unresolved:
                    site = UnresolvedSite(
                        detector=det.name,
                        path=rel,
                        line=o.location.line,
                        api=o.crypto.properties.get("api", o.crypto.name),
                        evidence=o.evidence,
                    )
                    unresolved.setdefault((det.name, rel, site.line, site.api), site)
            observations = [o for o in observations if not o.unresolved]
            if not observations:
                continue
            asset_id = f"{det.asset_kind.value}:{target.name}"
            assets.setdefault(
                asset_id,
                Asset(
                    id=asset_id, name=f"{target.name} ({det.asset_kind.value})", kind=det.asset_kind
                ),
            )
            for f in to_findings(det.name, asset_id, observations, clf):
                findings[f.id] = f

    return ScanResult(
        janus_version=__version__,
        rules_version=clf.rules_version,
        target=str(target),
        started_at=started_at,  # the caller owns the clock (ADR-0010)
        assets=sorted(assets.values(), key=lambda a: a.id),
        findings=_ordered(findings.values()),
        errors=errors,
        unresolved=sorted(unresolved.values(), key=lambda u: (u.path, u.line or 0, u.api)),
    )
