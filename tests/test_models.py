"""Tests for the core Pydantic models."""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from janus.core.classifier import default_classifier
from janus.core.models import (
    Asset,
    AssetKind,
    Classification,
    CryptoAsset,
    Exposure,
    Finding,
    Location,
    Primitive,
    QuantumRisk,
    ScanError,
    ScanResult,
    finding_id,
)


def _finding(name: str = "RSA", key_size: int | None = 2048, **kw: Any) -> Finding:
    crypto = CryptoAsset(name=name, key_size=key_size)
    defaults: dict[str, Any] = {
        "detector": "test",
        "asset_id": "repo",
        "crypto_asset": crypto,
        "location": Location(path="src/app.py", line=10),
        "classification": default_classifier().classify_asset(crypto),
    }
    defaults.update(kw)
    return Finding(**defaults)


def _asset(asset_id: str = "repo") -> Asset:
    return Asset(id=asset_id, name="demo repo", kind=AssetKind.SOURCE_CODE)


def test_location_requires_path_or_endpoint() -> None:
    with pytest.raises(ValidationError, match="path or an endpoint"):
        Location()
    assert Location(endpoint="localhost:443").endpoint == "localhost:443"


def test_location_rejects_non_positive_line() -> None:
    with pytest.raises(ValidationError):
        Location(path="a", line=0)


def test_asset_defaults() -> None:
    a = _asset()
    assert a.exposure is Exposure.INTERNAL
    assert a.shelf_life_years == 10.0
    assert a.high_impact is False
    assert a.migration_years is None


def test_classification_rejects_cnsa_without_pqc_safe() -> None:
    with pytest.raises(ValidationError, match="requires quantum_risk=PQC_SAFE"):
        Classification(
            rule_id="x",
            canonical_name="X",
            quantum_risk=QuantumRisk.QUANTUM_WEAKENED,
            cnsa2_compliant=True,
            primitive=Primitive.HASH,
            rules_version="2026.12.0",
        )


@pytest.mark.parametrize(
    ("name", "param", "label"),
    [
        ("AES", None, "AES"),
        ("ML-KEM", "768", "ML-KEM-768"),
        ("X25519 / X448 (ECDH on Montgomery curves)", "25519",
         "X25519 / X448 (ECDH on Montgomery curves) [25519]"),
    ],
)  # fmt: skip
def test_classification_display_name(name: str, param: str | None, label: str) -> None:
    c = Classification(
        rule_id="x",
        canonical_name=name,
        quantum_risk=QuantumRisk.UNKNOWN,
        cnsa2_compliant=False,
        primitive=Primitive.OTHER,
        parameter_set=param,
        rules_version="2026.12.0",
    )
    assert c.display_name == label
    assert "display_name" not in c.model_dump()  # presentation only, not serialised


def test_finding_exposes_risk_and_cnsa() -> None:
    f = _finding()
    assert f.quantum_risk is QuantumRisk.QUANTUM_VULNERABLE
    assert f.cnsa2_compliant is False
    dumped = f.model_dump(mode="json")
    assert dumped["quantum_risk"] == "QUANTUM_VULNERABLE"
    assert dumped["cnsa2_compliant"] is False


def test_finding_id_is_deterministic_and_location_sensitive() -> None:
    a, b = _finding(), _finding()
    assert a.id == b.id
    assert len(a.id) == 16
    moved = _finding(location=Location(path="src/app.py", line=11))
    assert moved.id != a.id
    assert a.id == finding_id("test", a.location, a.crypto_asset)


def test_finding_keeps_explicit_id() -> None:
    assert _finding(id="custom").id == "custom"


def test_finding_rejects_bad_confidence_and_long_evidence() -> None:
    with pytest.raises(ValidationError):
        _finding(confidence=1.5)
    with pytest.raises(ValidationError):
        _finding(evidence="x" * 501)


def test_scan_result_round_trip_json() -> None:
    result = ScanResult(
        janus_version="0.1.0",
        rules_version="2026.12.0",
        target=".",
        assets=[_asset()],
        findings=[_finding(), _finding("AES-256-GCM", None)],
        errors=[ScanError(detector="test", message="unreadable", path="x.bin")],
        started_at=datetime(2026, 12, 4, 12, 0, tzinfo=UTC),
    )
    restored = ScanResult.model_validate_json(result.model_dump_json())
    assert restored.findings[0].id == result.findings[0].id
    assert restored.findings[1].cnsa2_compliant is True
    assert restored.started_at == datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    # timestamps are owned by the caller (ADR-0010): nothing is read from the clock by default
    assert ScanResult(janus_version="0", rules_version="x", target=".").started_at is None


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("quantum_risk", "PQC_SAFE", "quantum_risk does not match"),
        ("cnsa2_compliant", True, "cnsa2_compliant does not match"),
    ],
)
def test_finding_rejects_tampered_computed_fields(field: str, value: object, message: str) -> None:
    data = _finding().model_dump(mode="json")
    data[field] = value
    with pytest.raises(ValidationError, match=message):
        Finding.model_validate(data)


def test_finding_accepts_classification_instance_with_computed_fields() -> None:
    f = _finding()
    data = {**dict(f), "quantum_risk": f.quantum_risk, "cnsa2_compliant": f.cnsa2_compliant}
    assert Finding.model_validate(data).id == f.id


def test_scan_result_counts_by_risk_is_zero_filled() -> None:
    result = ScanResult(
        janus_version="0.1.0",
        rules_version="2026.12.0",
        target=".",
        assets=[_asset()],
        findings=[_finding(), _finding("RSA", 1024), _finding("MD5", None)],
    )
    counts = result.counts_by_risk()
    assert list(counts) == list(QuantumRisk)
    assert counts[QuantumRisk.BROKEN_CLASSICAL] == 2
    assert counts[QuantumRisk.QUANTUM_VULNERABLE] == 1
    assert counts[QuantumRisk.HYBRID] == 0


def test_scan_result_rejects_dangling_asset_reference() -> None:
    with pytest.raises(ValidationError, match="unknown assets"):
        ScanResult(
            janus_version="0.1.0",
            rules_version="r",
            target=".",
            assets=[_asset("other")],
            findings=[_finding()],
        )


def test_scan_result_rejects_duplicate_asset_ids() -> None:
    with pytest.raises(ValidationError, match="unique"):
        ScanResult(janus_version="0.1.0", rules_version="r", target=".", assets=[_asset()] * 2)


def test_models_forbid_extra_fields() -> None:
    with pytest.raises(ValidationError):
        CryptoAsset(name="RSA", colour="blue")  # type: ignore[call-arg]
