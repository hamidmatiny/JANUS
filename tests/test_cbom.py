"""CycloneDX 1.6 CBOM tests: schema validity, pinned schema, and finding round trip."""

import copy
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from janus.cbom import (
    CbomValidationError,
    occurrence_finding_ids,
    to_cbom,
    validate_cbom,
    validation_errors,
)
from janus.cbom.validate import SCHEMA_SHA256, schema_sha256
from janus.core.classifier import default_classifier
from janus.core.models import (
    Asset,
    AssetKind,
    CryptoAsset,
    CryptoAssetType,
    Finding,
    Location,
    Primitive,
    ScanResult,
)
from janus.engine import scan
from tests.conftest import FIXTURES

ADR = Path(__file__).parent.parent / "docs" / "adr" / "0007-cyclonedx-cbom-mapping.md"


def _all_refs(doc: dict[str, Any]) -> list[str]:
    refs = [doc["metadata"]["component"]["bom-ref"]]
    for comp in doc["components"]:
        refs.append(comp["bom-ref"])
        refs += [o["bom-ref"] for o in comp.get("evidence", {}).get("occurrences", [])]
    return refs


def _referenced(doc: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for dep in doc["dependencies"]:
        out += [dep["ref"], *dep.get("dependsOn", [])]
    for comp in doc["components"]:
        cp = comp["cryptoProperties"]
        out += [
            v
            for k, v in {
                **cp.get("certificateProperties", {}),
                **cp.get("relatedCryptoMaterialProperties", {}),
            }.items()
            if k.endswith("Ref")
        ]
    return out


def _assert_round_trip(result: ScanResult) -> dict[str, Any]:
    doc = to_cbom(result)
    assert validation_errors(doc) == []
    ids = occurrence_finding_ids(doc)
    assert len(ids) == len(result.findings)
    assert Counter(ids) == Counter(f.id for f in result.findings)
    assert all(c["cryptoProperties"]["assetType"] for c in doc["components"])
    refs = _all_refs(doc)
    assert len(refs) == len(set(refs)), "bom-refs must be unique"
    assert set(_referenced(doc)) <= set(refs), "every reference must resolve"
    return doc


# ------------------------------------------------------------------ pinned schema


@pytest.mark.parametrize("name", sorted(SCHEMA_SHA256))
def test_vendored_schema_matches_pinned_hash_and_adr(name: str) -> None:
    digest = schema_sha256(name)
    assert digest == SCHEMA_SHA256[name]
    assert f"`{digest}`" in ADR.read_text(encoding="utf-8")


# ------------------------------------------------------------------ round trip


@pytest.mark.parametrize("sub", ["source", "deps", "config", "certs", "."])
def test_fixture_scans_round_trip(sub: str) -> None:
    result = scan(FIXTURES / sub)
    assert result.findings
    _assert_round_trip(result)


def test_generated_certs_and_keys_round_trip(cert_dir: Path) -> None:
    doc = _assert_round_trip(scan(cert_dir))
    kinds = Counter(c["cryptoProperties"]["assetType"] for c in doc["components"])
    assert {"algorithm", "certificate", "related-crypto-material"} <= kinds.keys()
    rcm = [
        c["cryptoProperties"]["relatedCryptoMaterialProperties"]
        for c in doc["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    ]
    assert {"private-key", "public-key"} <= {m["type"] for m in rcm}
    certs = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert all(c["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"] for c in certs)


def test_protocol_components() -> None:
    doc = _assert_round_trip(scan(FIXTURES / "config"))
    protocols = {
        c["name"]: c["cryptoProperties"]["protocolProperties"]
        for c in doc["components"]
        if c["cryptoProperties"]["assetType"] == "protocol"
    }
    assert protocols["TLS 1.2"] == {"type": "tls", "version": "1.2"}


def test_janus_properties_carry_classification() -> None:
    doc = to_cbom(scan(FIXTURES / "source" / "python"))
    for comp in doc["components"]:
        names = {p["name"] for p in comp["properties"]}
        assert {"janus:quantum_risk", "janus:cnsa2_compliant", "janus:rules_version"} <= names


def test_deterministic_and_empty() -> None:
    result = scan(FIXTURES / "config")
    assert to_cbom(result) == to_cbom(result)
    empty = ScanResult(janus_version="0", rules_version="x", target="empty-target")
    doc = to_cbom(empty)
    assert doc["components"] == []
    assert doc["dependencies"] == [{"ref": "target", "dependsOn": []}]
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", doc["serialNumber"])


# ------------------------------------------------------------------ mapping details


def _finding(asset: CryptoAsset, detector: str = "source", line: int = 1) -> Finding:
    return Finding(
        detector=detector,
        asset_id=f"x:{detector}",
        crypto_asset=asset,
        location=Location(path="f.txt", line=line),
        classification=default_classifier().classify_asset(asset),
        evidence="evidence | with pipe",
    )


def _result(*findings: Finding) -> ScanResult:
    assets = [
        Asset(id=aid, name=aid, kind=AssetKind.SOURCE_CODE)
        for aid in sorted({f.asset_id for f in findings})
    ]
    return ScanResult(
        janus_version="0", rules_version="x", target="t", assets=assets, findings=list(findings)
    )


def test_algorithm_mapping_modes_offsets_and_context() -> None:
    gcm = _finding(CryptoAsset(name="AES", key_size=256, mode="GCM", primitive=Primitive.AE))
    xts = _finding(CryptoAsset(name="AES", key_size=256, mode="XTS"), line=2)
    lib = Finding(
        detector="deps",
        asset_id="x:deps",
        crypto_asset=CryptoAsset(name="RSA", library="python-rsa", library_version="4.9"),
        location=Location(path="requirements.txt", line=3, byte_offset=17),
        classification=default_classifier().classify("RSA"),
        confidence=0.8,
    )
    doc = _assert_round_trip(_result(gcm, xts, lib))
    by_name = {c["name"]: c for c in doc["components"]}
    assert by_name["AES-256-GCM"]["cryptoProperties"]["algorithmProperties"]["mode"] == "gcm"
    assert by_name["AES-256-XTS"]["cryptoProperties"]["algorithmProperties"]["mode"] == "other"
    occ = by_name["RSA"]["evidence"]["occurrences"][0]
    assert occ["offset"] == 17
    assert "library=python-rsa 4.9" in occ["additionalContext"]
    assert "confidence=0.8" in occ["additionalContext"]


def test_related_material_types() -> None:
    def rcm(props: dict[str, str], name: str = "RSA") -> Finding:
        return _finding(
            CryptoAsset(
                name=name,
                key_size=2048,
                asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                properties=props,
            ),
            detector="certs",
        )

    findings = [
        rcm({"pem_label": "DH PARAMETERS", "private": "false"}, name="DH"),
        rcm({"format": "openssh-public"}, name="DSA"),
        rcm({}, name="mystery key"),
    ]
    doc = _assert_round_trip(_result(*findings))
    types = {
        c["name"]: c["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"]
        for c in doc["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    }
    assert types == {
        "Diffie-Hellman (finite field)-2048 other": "other",
        "DSA-2048 public key": "public-key",
        "mystery key-2048 unknown": "unknown",
    }


def test_key_protection_cipher_is_an_algorithm() -> None:
    dek = _finding(
        CryptoAsset(
            name="DES-EDE3-CBC",
            asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
            primitive=Primitive.BLOCK_CIPHER,
            properties={"role": "private-key-encryption"},
        ),
        detector="certs",
    )
    doc = _assert_round_trip(_result(dek))
    assert doc["components"][0]["cryptoProperties"]["assetType"] == "algorithm"


# ------------------------------------------------------------------ the validator itself


def test_validator_rejects_invalid_documents() -> None:
    doc = to_cbom(scan(FIXTURES / "config" / "nginx.conf"))
    bad = copy.deepcopy(doc)
    bad["components"][0]["cryptoProperties"]["algorithmProperties"] = {"primitive": "bogus"}
    errors = validation_errors(bad)
    assert errors
    assert "bogus" in errors[0]
    with pytest.raises(CbomValidationError, match=r"not valid CycloneDX 1\.6"):
        validate_cbom(bad)


def test_spdx_reference_resolves_offline() -> None:
    doc = to_cbom(scan(FIXTURES / "config" / "nginx.conf"))
    good, bad = copy.deepcopy(doc), copy.deepcopy(doc)
    good["components"][0]["licenses"] = [{"license": {"id": "MIT"}}]
    bad["components"][0]["licenses"] = [{"license": {"id": "NOT-A-LICENSE"}}]
    assert validation_errors(good) == []
    assert validation_errors(bad)
