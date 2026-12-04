"""Scan engine tests."""

from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar

import pytest

from janus.core.models import (
    AssetKind,
    CryptoAsset,
    Location,
    QuantumRisk,
    ScanResult,
    finding_id,
)
from janus.detectors.base import Detector, Observation, evidence, line_of, read_text
from janus.engine import default_detectors, iter_files, scan
from tests.conftest import FIXTURES


def test_scan_source_fixtures() -> None:
    result = scan(FIXTURES / "source")
    assert result.findings
    assert all(f.location.line for f in result.findings)
    assert {a.kind for a in result.assets} == {AssetKind.SOURCE_CODE}
    decoy_hits = [f for f in result.findings if "decoy" in (f.location.path or "").lower()]
    assert decoy_hits == []
    assert result.errors == []
    restored = ScanResult.model_validate_json(result.model_dump_json())
    assert [f.id for f in restored.findings] == [f.id for f in result.findings]


def test_scan_whole_fixture_tree_uses_all_detectors(cert_dir: Path) -> None:
    result = scan(FIXTURES)
    assert {f.detector for f in result.findings} == {"source", "deps", "certs", "config"}
    assert scan(cert_dir).findings[0].detector == "certs"


def test_display_name_maps_to_one_risk_class(cert_dir: Path) -> None:
    """One displayed algorithm name never carries two risk classes, unless key size explains it.

    E.g. ``SHA-1`` (BROKEN_CLASSICAL) vs ``HMAC-SHA-1`` (QUANTUM_WEAKENED) must be distinct
    names; ``RSA`` 1024 vs 2048 may differ because the key size differs.
    """
    seen: dict[str, dict[int | None, set[QuantumRisk]]] = defaultdict(lambda: defaultdict(set))
    findings = [*scan(FIXTURES).findings, *scan(cert_dir).findings]
    for f in findings:
        seen[f.classification.display_name][f.classification.key_size].add(f.quantum_risk)
    conflicts = {
        name: {ks: sorted(r.value for r in risks) for ks, risks in by_ks.items() if len(risks) > 1}
        for name, by_ks in seen.items()
        if any(len(risks) > 1 for risks in by_ks.values())
    }
    assert conflicts == {}
    assert {"SHA-1", "HMAC-SHA-1"} <= seen.keys()  # the case that motivated this test


def test_scan_is_deterministic() -> None:
    a, b = scan(FIXTURES / "config"), scan(FIXTURES / "config")
    assert [f.id for f in a.findings] == [f.id for f in b.findings]


def test_single_file_target() -> None:
    result = scan(FIXTURES / "config" / "nginx.conf")
    assert {f.location.path for f in result.findings} == {"nginx.conf"}


def test_missing_target() -> None:
    with pytest.raises(FileNotFoundError):
        scan(Path("/definitely/not/here"))


def test_iter_files_excludes_and_symlinks(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("x", encoding="utf-8")
    (tmp_path / "a.py").write_text("x", encoding="utf-8")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.py"
    outside.write_text("import hashlib\nhashlib.md5()\n", encoding="utf-8")
    (tmp_path / "link.py").symlink_to(outside)
    assert [p.name for p in iter_files(tmp_path)] == ["a.py"]


class _Boom(Detector):
    name: ClassVar[str] = "boom"
    asset_kind: ClassVar[AssetKind] = AssetKind.CONFIG

    def accepts(self, path: Path) -> bool:
        return True

    def detect(self, path: Path, rel: str) -> Iterator[Observation]:
        if path.name == "bad.txt":
            raise RuntimeError("parser exploded")
        yield Observation(CryptoAsset(name="MD5"), Location(path=rel, line=1))


def test_detector_errors_become_scan_errors(tmp_path: Path) -> None:
    (tmp_path / "bad.txt").write_text("x", encoding="utf-8")
    (tmp_path / "good.txt").write_text("x", encoding="utf-8")
    result = scan(tmp_path, detectors=[_Boom()])
    assert len(result.errors) == 1
    assert "parser exploded" in result.errors[0].message
    assert len(result.findings) == 1


def test_default_detectors() -> None:
    assert [d.name for d in default_detectors()] == [
        "source", "deps", "certs", "config", "binary", "firmware",
    ]  # fmt: skip


def test_base_helpers(tmp_path: Path) -> None:
    assert evidence("  a\t b  ") == "a b"
    assert evidence("x" * 300).endswith("…")
    assert line_of("a\nb\nc", 4) == 3
    binary = tmp_path / "bin"
    binary.write_bytes(b"\x00\x01\x02")
    assert read_text(binary) is None
    big = tmp_path / "big"
    big.write_bytes(b"a" * 20)
    assert read_text(big, limit=10) is None


def test_repeated_tokens_in_one_cipher_string_are_separate_findings(tmp_path: Path) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text(
        "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:DES-CBC3-SHA;\n",
        encoding="utf-8",
    )
    result = scan(conf)
    names = Counter(f.crypto_asset.name for f in result.findings)
    assert names["ecdhe"] == 2  # one per suite that names it
    assert names["rsa"] == 2
    assert names["sha1"] == 2
    assert len({f.id for f in result.findings}) == len(result.findings)
    first = [f for f in result.findings if f.crypto_asset.name == "ecdhe"]
    assert finding_id(first[0].detector, first[0].location, first[0].crypto_asset) in {
        f.id for f in first
    }  # the first occurrence keeps the plain id
