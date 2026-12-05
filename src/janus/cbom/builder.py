"""ScanResult → CycloneDX 1.6 CBOM (ADR-0007).

One component per distinct classified crypto asset; every finding becomes exactly one
``evidence.occurrences[]`` entry, so the CBOM accounts for every finding (round trip).
"""

import hashlib
import re
import uuid
from pathlib import PurePath
from typing import Any

from janus import __version__
from janus.cbom.validate import validate_cbom
from janus.core.classifier import default_classifier
from janus.core.models import SCAN_RESULT_SCHEMA_VERSION, CryptoAssetType, Finding, ScanResult
from janus.core.rules import RuleSet

SPEC_VERSION = "1.6"
TARGET_REF = "target"
_SERIAL_NAMESPACE = uuid.UUID("6f1d9a52-3c0e-5b7f-9a41-2d8e7c3b5a10")
_MODES = frozenset({"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"})
_PROTOCOLS: dict[str, tuple[str, str]] = {
    "sslv2": ("tls", "SSLv2"),
    "sslv3": ("tls", "SSLv3"),
    "tls1.0": ("tls", "1.0"),
    "tls1.1": ("tls", "1.1"),
    "tls1.2": ("tls", "1.2"),
    "tls1.3": ("tls", "1.3"),
    "ssh1": ("ssh", "1"),
}
_SLUG = re.compile(r"[^a-z0-9]+")

Json = dict[str, Any]


def _short_hash(*parts: object) -> str:
    return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()[:10]


def _mode(f: Finding) -> str | None:
    """Mode parsed by the classifier, else the one the detector observed."""
    return f.classification.mode or f.crypto_asset.mode


def _ref(kind: str, name: str, key: tuple[object, ...]) -> str:
    slug = _SLUG.sub("-", name.lower()).strip("-")[:48] or "unnamed"
    return f"crypto/{kind}/{slug}-{_short_hash(*key)}"


def _props(pairs: dict[str, str | None]) -> list[Json]:
    return [{"name": f"janus:{k}", "value": v} for k, v in pairs.items() if v is not None]


class _Builder:
    def __init__(self, result: ScanResult, rules: RuleSet) -> None:
        self.result = result
        self.rules = rules
        self.components: dict[str, Json] = {}
        self.depends: dict[str, list[str]] = {}

    # ------------------------------------------------------------------ helpers

    def _asset_type(self, f: Finding) -> CryptoAssetType:
        rule_id = f.classification.rule_id
        if rule_id is not None and self.rules.get(rule_id).asset_type is CryptoAssetType.PROTOCOL:
            return CryptoAssetType.PROTOCOL
        if f.crypto_asset.properties.get("role") == "private-key-encryption":
            return CryptoAssetType.ALGORITHM  # the cipher protecting a key is an algorithm
        return f.crypto_asset.asset_type

    @staticmethod
    def _algo_name(f: Finding) -> str:
        c = f.classification
        name = c.display_name
        if c.key_size and not c.parameter_set and str(c.key_size) not in name:
            name = f"{name}-{c.key_size}"
        mode = _mode(f)
        if mode and mode.lower() not in name.lower():
            name = f"{name}-{mode.upper()}"
        return name

    @staticmethod
    def _classification_key(f: Finding) -> tuple[object, ...]:
        c, a = f.classification, f.crypto_asset
        return (
            c.rule_id or a.name.lower(),
            c.display_name,
            c.primitive.value,
            c.key_size,
            c.parameter_set,
            _mode(f),
            a.curve,
            a.oid,
            c.quantum_risk.value,
            c.cnsa2_compliant,
        )

    def _janus_props(self, f: Finding) -> list[Json]:
        c = f.classification
        return _props(
            {
                "quantum_risk": c.quantum_risk.value,
                "cnsa2_compliant": str(c.cnsa2_compliant).lower(),
                "rule_id": c.rule_id,
                "rules_version": c.rules_version,
                "replacement": c.replacement,
                "note": c.note,
            }
        )

    def _component(self, ref: str, name: str, crypto: Json, f: Finding) -> Json:
        comp = self.components.get(ref)
        if comp is None:
            comp = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": name,
                "cryptoProperties": crypto,
                "properties": self._janus_props(f),
            }
            self.components[ref] = comp
        return comp

    def _algorithm(self, f: Finding) -> str:
        """Algorithm component for ``f``'s classification (created without occurrences)."""
        c, a = f.classification, f.crypto_asset
        key = ("algorithm", *self._classification_key(f))
        name = self._algo_name(f)
        ref = _ref("algorithm", name, key)
        props: Json = {"primitive": c.primitive.value}
        param = c.parameter_set or (str(c.key_size) if c.key_size else None)
        if param:
            props["parameterSetIdentifier"] = param
        if a.curve:
            props["curve"] = a.curve
        mode = _mode(f)
        if mode:
            props["mode"] = mode.lower() if mode.lower() in _MODES else "other"
        crypto: Json = {"assetType": "algorithm", "algorithmProperties": props}
        if a.oid:
            crypto["oid"] = a.oid
        self._component(ref, name, crypto, f)
        return ref

    def _certificate(self, f: Finding) -> str:
        p = f.crypto_asset.properties
        subject = p.get("subject", "unknown")
        key_ref = self._algorithm(f)
        ref = _ref(
            "certificate", subject, ("certificate", f.location.path, subject, p.get("serial"))
        )
        cert: Json = {"subjectName": f"CN={subject}", "certificateFormat": "X.509"}
        if "issuer" in p:
            cert["issuerName"] = f"CN={p['issuer']}"
        if "not_after" in p:
            cert["notValidAfter"] = p["not_after"]
        cert["subjectPublicKeyRef"] = key_ref
        crypto = {"assetType": "certificate", "certificateProperties": cert}
        self._component(ref, f"X.509 certificate CN={subject}", crypto, f)
        self._depend(ref, key_ref)
        return ref

    @staticmethod
    def _rcm_type(f: Finding) -> str:
        p = f.crypto_asset.properties
        if p.get("pem_label") == "DH PARAMETERS":
            return "other"
        if (
            p.get("private") == "true"
            or p.get("format") == "openssh-private"
            or p.get("encrypted") == "true"
        ):
            return "private-key"
        if p.get("private") == "false" or "subject" in p or p.get("format") == "openssh-public":
            return "public-key"
        return "unknown"

    def _related(self, f: Finding) -> str:
        kind = self._rcm_type(f)
        name = f"{self._algo_name(f)} {kind.replace('-', ' ')}"
        ref = _ref("material", name, ("material", kind, *self._classification_key(f)))
        rcm: Json = {"type": kind}
        if f.classification.key_size:
            rcm["size"] = f.classification.key_size
        algo_ref = self._algorithm(f) if f.classification.rule_id is not None else None
        if algo_ref is not None:
            rcm["algorithmRef"] = algo_ref
        crypto = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm}
        self._component(ref, name, crypto, f)
        if algo_ref is not None:
            self._depend(ref, algo_ref)
        return ref

    def _protocol(self, f: Finding) -> str:
        name = f.classification.display_name
        ref = _ref("protocol", name, ("protocol", *self._classification_key(f)))
        ptype, version = _PROTOCOLS.get(f.classification.rule_id or "", ("unknown", None))
        proto: Json = {"type": ptype}
        if version is not None:
            proto["version"] = version
        crypto = {"assetType": "protocol", "protocolProperties": proto}
        self._component(ref, name, crypto, f)
        return ref

    def _depend(self, src: str, dst: str) -> None:
        deps = self.depends.setdefault(src, [])
        if dst not in deps:
            deps.append(dst)

    @staticmethod
    def _occurrence(f: Finding) -> Json:
        loc = f.location
        occ: Json = {"bom-ref": f"finding:{f.id}", "location": loc.path or loc.endpoint or ""}
        if loc.line is not None:
            occ["line"] = loc.line
        if loc.byte_offset is not None:
            occ["offset"] = loc.byte_offset
        api = f.crypto_asset.properties.get("api")
        if api:
            occ["symbol"] = api
        ctx = [f"detector={f.detector}"]
        kind = f.crypto_asset.properties.get("evidence_kind")
        if kind:
            ctx.append(f"evidence_kind={kind}")
        if f.crypto_asset.library:
            lib = f.crypto_asset.library
            ver = f.crypto_asset.library_version
            ctx.append(f"library={lib}" + (f" {ver}" if ver else ""))
        if f.confidence < 1.0:
            ctx.append(f"confidence={f.confidence:g}")
        if f.evidence:
            ctx.append(f"evidence={f.evidence}")
        occ["additionalContext"] = "; ".join(ctx)
        return occ

    # ------------------------------------------------------------------ build

    def add(self, f: Finding) -> None:
        kind = self._asset_type(f)
        if kind is CryptoAssetType.CERTIFICATE:
            ref = self._certificate(f)
        elif kind is CryptoAssetType.RELATED_CRYPTO_MATERIAL:
            ref = self._related(f)
        elif kind is CryptoAssetType.PROTOCOL:
            ref = self._protocol(f)
        else:
            ref = self._algorithm(f)
        comp = self.components[ref]
        comp.setdefault("evidence", {"occurrences": []})["occurrences"].append(self._occurrence(f))
        self._depend(TARGET_REF, ref)

    def document(self) -> Json:
        r = self.result
        target_name = PurePath(r.target).name or r.target
        stamp = r.started_at.isoformat() if r.started_at is not None else ""
        serial = uuid.uuid5(_SERIAL_NAMESPACE, f"{r.target}|{stamp}")
        return {
            "bomFormat": "CycloneDX",
            "specVersion": SPEC_VERSION,
            "serialNumber": f"urn:uuid:{serial}",
            "version": 1,
            "metadata": {
                **({"timestamp": stamp} if stamp else {}),
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "name": "janus",
                            "version": r.janus_version,
                            "externalReferences": [
                                {"type": "vcs", "url": "https://github.com/hamidmatiny/JANUS"}
                            ],
                        }
                    ]
                },
                "component": {"type": "application", "bom-ref": TARGET_REF, "name": target_name},
                "properties": _props(
                    {
                        "rules_version": r.rules_version,
                        "scan_result_schema": str(SCAN_RESULT_SCHEMA_VERSION),
                        "generator_version": __version__,
                    }
                )
                + [  # ADR-0022: crypto calls whose algorithm JANUS could not name
                    {
                        "name": "janus:unresolved",
                        "value": f"{u.path}:{u.line or ''} {u.api}",
                    }
                    for u in r.unresolved
                ],
            },
            "components": list(self.components.values()),
            "dependencies": [{"ref": src, "dependsOn": dsts} for src, dsts in self.depends.items()],
        }


def to_cbom(result: ScanResult, *, rules: RuleSet | None = None, validate: bool = True) -> Json:
    """Convert a ScanResult to a CycloneDX 1.6 CBOM dict (validated unless told otherwise)."""
    builder = _Builder(result, rules if rules is not None else default_classifier().rules)
    for finding in result.findings:
        builder.add(finding)
    if TARGET_REF not in builder.depends:
        builder.depends[TARGET_REF] = []
    doc = builder.document()
    if validate:
        validate_cbom(doc)
    return doc


def occurrence_finding_ids(document: Json) -> list[str]:
    """All finding ids recorded in a CBOM's occurrences (for round-trip checks)."""
    out: list[str] = []
    for comp in document.get("components", []):
        for occ in comp.get("evidence", {}).get("occurrences", []):
            ref = occ.get("bom-ref", "")
            if ref.startswith("finding:"):
                out.append(ref.removeprefix("finding:"))
    return out
