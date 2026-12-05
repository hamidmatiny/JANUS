"""Pydantic data models shared by every pipeline stage (see ADR-0001).

These models are the contract between detectors, the classifier, the risk engine and the
output writers. ``ScanResult`` is the JSON-serialisable unit that is persisted and diffed.
"""

import hashlib
from collections import Counter
from datetime import datetime
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, PositiveInt, computed_field, model_validator

SCAN_RESULT_SCHEMA_VERSION = 2  # 2: `unresolved` sites (ADR-0022)


class QuantumRisk(StrEnum):
    """Exactly one of these is assigned to every finding."""

    BROKEN_CLASSICAL = "BROKEN_CLASSICAL"
    """Already unsafe today (MD5, SHA-1 signatures, DES, RC4, RSA < 2048, ...)."""
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    """Broken by Shor's algorithm (RSA, DSA, DH, ECDH, ECDSA, EdDSA, X25519 alone)."""
    QUANTUM_WEAKENED = "QUANTUM_WEAKENED"
    """Grover-reduced and below CNSA 2.0 (AES-128/192, SHA-256, ...)."""
    PQC_SAFE = "PQC_SAFE"
    """NIST PQC / quantum-adequate symmetric (ML-KEM, ML-DSA, SLH-DSA, LMS, AES-256, SHA-384)."""
    HYBRID = "HYBRID"
    """Classical + PQC combined (X25519MLKEM768, composite signatures)."""
    UNKNOWN = "UNKNOWN"
    """Crypto detected but parameters undeterminable: needs manual review."""


class Primitive(StrEnum):
    """CycloneDX 1.6 ``cryptoProperties.algorithmProperties.primitive`` vocabulary."""

    DRBG = "drbg"
    MAC = "mac"
    BLOCK_CIPHER = "block-cipher"
    STREAM_CIPHER = "stream-cipher"
    SIGNATURE = "signature"
    HASH = "hash"
    PKE = "pke"
    XOF = "xof"
    KDF = "kdf"
    KEY_AGREE = "key-agree"
    KEM = "kem"
    AE = "ae"
    COMBINER = "combiner"
    OTHER = "other"
    UNKNOWN = "unknown"


class CryptoAssetType(StrEnum):
    """CycloneDX 1.6 ``cryptoProperties.assetType`` vocabulary."""

    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"
    RELATED_CRYPTO_MATERIAL = "related-crypto-material"


class AssetKind(StrEnum):
    """What kind of thing contains the crypto. Drives default migration effort (Phase 5)."""

    SOURCE_CODE = "source_code"
    DEPENDENCY = "dependency"
    CONFIG = "config"
    SERVICE_BINARY = "service_binary"
    EMBEDDED_FIRMWARE = "embedded_firmware"
    CERTIFICATE_STORE = "certificate_store"
    TLS_ENDPOINT = "tls_endpoint"


class Exposure(StrEnum):
    """How reachable the asset is by an adversary recording traffic or data."""

    NETWORK_FACING = "network_facing"
    INTERNAL = "internal"
    OFFLINE = "offline"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Location(_Model):
    """Where a finding was observed: a file position and/or a network endpoint."""

    path: str | None = None
    line: PositiveInt | None = None
    column: PositiveInt | None = None
    byte_offset: int | None = Field(default=None, ge=0)
    endpoint: str | None = None

    @model_validator(mode="after")
    def _require_anchor(self) -> Self:
        if self.path is None and self.endpoint is None:
            raise ValueError("a Location needs at least a path or an endpoint")
        return self


class CryptoAsset(_Model):
    """A raw cryptographic observation as reported by a detector (no judgement attached)."""

    name: str = Field(min_length=1, description="Algorithm/protocol name exactly as observed.")
    asset_type: CryptoAssetType = CryptoAssetType.ALGORITHM
    primitive: Primitive = Primitive.UNKNOWN
    key_size: PositiveInt | None = None
    parameter_set: str | None = None
    mode: str | None = None
    curve: str | None = None
    oid: str | None = None
    library: str | None = None
    library_version: str | None = None
    properties: dict[str, str] = Field(
        default_factory=dict, description="Detector-specific metadata (never key material)."
    )


class Classification(_Model):
    """The classifier's verdict for one observation. Produced only by ``janus.core.classifier``."""

    rule_id: str | None = Field(description="Matching rules entry id, or None if unmatched.")
    canonical_name: str
    quantum_risk: QuantumRisk
    cnsa2_compliant: bool
    primitive: Primitive
    key_size: PositiveInt | None = None
    parameter_set: str | None = None
    mode: str | None = None
    replacement: str | None = None
    note: str | None = None
    rules_version: str

    @property
    def display_name(self) -> str:
        """Human-facing algorithm label: canonical name plus parameter set, if any."""
        if not self.parameter_set:
            return self.canonical_name
        if all(ch.isalnum() or ch == "-" for ch in self.canonical_name):
            return f"{self.canonical_name}-{self.parameter_set}"
        return f"{self.canonical_name} [{self.parameter_set}]"

    @model_validator(mode="after")
    def _cnsa_implies_safe(self) -> Self:
        if self.cnsa2_compliant and self.quantum_risk is not QuantumRisk.PQC_SAFE:
            raise ValueError("cnsa2_compliant=True requires quantum_risk=PQC_SAFE")
        return self


class Asset(_Model):
    """A deployable thing that contains crypto: a repo, binary, firmware image, endpoint, ..."""

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    kind: AssetKind
    exposure: Exposure = Exposure.INTERNAL
    shelf_life_years: float = Field(default=10.0, ge=0)
    high_impact: bool = False
    migration_years: float | None = Field(
        default=None, ge=0, description="Override; default derived from kind (Phase 5)."
    )


def finding_id(detector: str, location: Location, crypto: CryptoAsset, occurrence: int = 1) -> str:
    """Stable identifier so the same finding has the same id across scans (needed by diff).

    ``occurrence`` distinguishes repeats of an identical observation at the same location
    (e.g. ``ECDHE`` named by two suites of one cipher string). The first occurrence keeps the
    plain id, so ids of non-repeated findings do not change.
    """
    parts: tuple[str, ...] = (
        detector,
        location.path or "",
        str(location.line or ""),
        str(location.column or ""),
        str(location.byte_offset if location.byte_offset is not None else ""),
        location.endpoint or "",
        crypto.name.lower(),
        str(crypto.key_size or ""),
        crypto.parameter_set or "",
    )
    if occurrence > 1:
        parts = (*parts, f"#{occurrence}")
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


class Finding(_Model):
    """One classified piece of cryptography at one location."""

    id: str = ""
    detector: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    crypto_asset: CryptoAsset
    location: Location
    classification: Classification
    evidence: str | None = Field(default=None, max_length=500)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    priority: float | None = Field(default=None, ge=0, le=100, description="Set in Phase 5.")

    @model_validator(mode="before")
    @classmethod
    def _accept_serialised_computed_fields(cls, data: object) -> object:
        """Allow re-loading our own JSON: computed fields must agree with the classification."""
        if not isinstance(data, dict) or not ({"quantum_risk", "cnsa2_compliant"} & data.keys()):
            return data
        data = dict(data)
        risk = data.pop("quantum_risk", None)
        cnsa = data.pop("cnsa2_compliant", None)
        cls_data = data.get("classification")
        cls_obj = (
            cls_data
            if isinstance(cls_data, Classification)
            else Classification.model_validate(cls_data)
        )
        if risk is not None and QuantumRisk(risk) is not cls_obj.quantum_risk:
            raise ValueError("quantum_risk does not match classification.quantum_risk")
        if cnsa is not None and bool(cnsa) is not cls_obj.cnsa2_compliant:
            raise ValueError("cnsa2_compliant does not match classification.cnsa2_compliant")
        return data

    @model_validator(mode="after")
    def _fill_id(self) -> Self:
        if not self.id:
            # object.__setattr__ avoids re-triggering validate_assignment recursion.
            object.__setattr__(
                self, "id", finding_id(self.detector, self.location, self.crypto_asset)
            )
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def quantum_risk(self) -> QuantumRisk:
        return self.classification.quantum_risk

    @computed_field  # type: ignore[prop-decorator]
    @property
    def cnsa2_compliant(self) -> bool:
        return self.classification.cnsa2_compliant


class ScanError(_Model):
    """A non-fatal problem encountered during a scan (unreadable file, parser failure, ...)."""

    detector: str
    message: str
    path: str | None = None


class UnresolvedSite(_Model):
    """A recognised crypto API call whose algorithm could not be resolved statically
    (ADR-0022). Listed for review; never a finding or an inventory asset."""

    detector: str
    path: str
    line: PositiveInt | None = None
    api: str
    evidence: str | None = Field(default=None, max_length=500)


class ScanResult(_Model):
    """Everything one ``janus scan`` produced."""

    schema_version: int = SCAN_RESULT_SCHEMA_VERSION
    janus_version: str
    rules_version: str
    target: str
    # Set by the caller (the CLI reads the clock; src/ never does, ADR-0010). None = not recorded.
    started_at: datetime | None = None
    finished_at: datetime | None = None
    assets: list[Asset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[ScanError] = Field(default_factory=list)
    unresolved: list[UnresolvedSite] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_references(self) -> Self:
        asset_ids = [a.id for a in self.assets]
        if len(asset_ids) != len(set(asset_ids)):
            raise ValueError("asset ids must be unique")
        known = set(asset_ids)
        dangling = sorted({f.asset_id for f in self.findings} - known)
        if dangling:
            raise ValueError(f"findings reference unknown assets: {dangling}")
        return self

    def counts_by_risk(self) -> dict[QuantumRisk, int]:
        """Finding counts for every risk class (zero-filled, in enum order)."""
        counts = Counter(f.quantum_risk for f in self.findings)
        return {risk: counts.get(risk, 0) for risk in QuantumRisk}
