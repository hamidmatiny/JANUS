"""SARIF 2.1.0 output for GitHub code scanning (ADR-0013). Validated against the vendored
OASIS schema (draft-04) before it is returned; paths are always relative POSIX URIs."""

import hashlib
import json
from functools import cache
from importlib import resources
from pathlib import PurePosixPath
from typing import Any

from jsonschema import Draft4Validator

from janus import __version__
from janus.core.evidence import is_candidate
from janus.core.models import Finding, QuantumRisk, ScanResult, UnresolvedSite
from janus.risk.config import default_risk_model

SARIF_SCHEMA_FILE = "sarif-schema-2.1.0.json"
SARIF_SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/hamidmatiny/JANUS"
INNER_SEP = "!/"
LEVEL = {
    QuantumRisk.BROKEN_CLASSICAL: "error",
    QuantumRisk.QUANTUM_VULNERABLE: "error",
    QuantumRisk.UNKNOWN: "warning",
    QuantumRisk.QUANTUM_WEAKENED: "warning",
    QuantumRisk.HYBRID: "note",
    QuantumRisk.PQC_SAFE: "note",
}

Json = dict[str, Any]


class SarifValidationError(ValueError):
    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__(f"SARIF is not valid 2.1.0 ({len(errors)} errors): {errors[:3]}")


def schema_bytes() -> bytes:
    return resources.files("janus.report").joinpath("schema", SARIF_SCHEMA_FILE).read_bytes()


def schema_sha256() -> str:
    return hashlib.sha256(schema_bytes()).hexdigest()


@cache
def _validator() -> Draft4Validator:
    return Draft4Validator(json.loads(schema_bytes()))


def validation_errors(doc: Json) -> list[str]:
    errs = sorted(_validator().iter_errors(doc), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errs]


def _relative_uri(path: str) -> str | None:
    """Repository-relative POSIX URI, or None if the path is not safely relative."""
    p = PurePosixPath(path.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or not p.parts:
        return None
    return p.as_posix()


UNRESOLVED_RULE = "JANUS.unresolved-algorithm"


def _unresolved_id(u: UnresolvedSite) -> str:
    """Stable id for an unresolved site, so code scanning tracks it across runs."""
    key = "\x1f".join((u.detector, u.path, str(u.line or ""), u.api))
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _rule_id(f: Finding) -> str:
    return f"JANUS.{f.classification.rule_id or 'unmatched'}"


def to_sarif(result: ScanResult) -> Json:
    model = default_risk_model()
    rules: dict[str, Json] = {}
    results: list[Json] = []
    for f in result.findings:
        if f.cnsa2_compliant or f.crypto_asset.properties.get("evidence_kind") == "linked-library":
            continue  # nothing to migrate / context only (ADR-0010, ADR-0008)
        raw = f.location.path
        if raw is None:
            continue  # endpoint findings have no file; GitHub rejects location-less results
        outer, sep, inner = raw.partition(INNER_SEP)
        uri = _relative_uri(outer)
        if uri is None:
            continue  # never emit absolute or escaping paths
        c = f.classification
        rid = _rule_id(f)
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": (c.rule_id or "unmatched").replace("-", "_"),
                # one rule serves every unclassified finding: describe the class, not
                # whichever finding came first (the specific name is in each message)
                "shortDescription": {
                    "text": f"{c.canonical_name}: quantum risk {c.quantum_risk.value}"
                    if c.rule_id
                    else "Cryptography with no classification rule: quantum risk UNKNOWN"
                },
                "help": {"text": c.replacement or "Review this cryptography for PQC migration."},
                "properties": {
                    "security-severity": f"{10 * model.risk_class[c.quantum_risk]:.1f}",
                    "tags": ["security", "cryptography", "post-quantum"],
                },
            }
        where = f" in {inner}" if sep else ""
        location: Json = {
            "physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}}
        }
        if f.location.line:
            location["physicalLocation"]["region"] = {"startLine": f.location.line}
        possible = "Possible: " if is_candidate(f) else ""
        results.append(
            {
                "ruleId": rid,
                "level": "note" if possible else LEVEL[c.quantum_risk],
                "message": {
                    "text": f"{possible}{c.display_name} ({c.quantum_risk.value}){where}. "
                    f"{('Migrate to: ' + c.replacement) if c.replacement else ''}".strip()
                },
                "locations": [location],
                "partialFingerprints": {"janusFindingId/v1": f.id},
                "properties": {
                    "quantum_risk": c.quantum_risk.value,
                    "detector": f.detector,
                    "rules_version": c.rules_version,
                },
            }
        )
    for u in result.unresolved:  # ADR-0022: listed for review, never an algorithm finding
        uri = _relative_uri(u.path.partition(INNER_SEP)[0])
        if uri is None:
            continue
        rules.setdefault(
            UNRESOLVED_RULE,
            {
                "id": UNRESOLVED_RULE,
                "name": "unresolved_algorithm",
                "shortDescription": {"text": "Crypto API call with an unresolved algorithm"},
                "help": {
                    "text": "The algorithm is chosen at run time or outside this file: "
                    "review which algorithms reach this call."
                },
                "properties": {"tags": ["cryptography", "post-quantum", "needs-review"]},
            },
        )
        loc: Json = {
            "physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}}
        }
        if u.line:
            loc["physicalLocation"]["region"] = {"startLine": u.line}
        results.append(
            {
                "ruleId": UNRESOLVED_RULE,
                "level": "note",
                "message": {
                    "text": f"Needs review: {u.api} is called with an algorithm JANUS "
                    "could not resolve statically."
                },
                "locations": [loc],
                "partialFingerprints": {"janusUnresolvedId/v1": _unresolved_id(u)},
                "properties": {"detector": u.detector, "api": u.api},
            }
        )
    doc: Json = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "janus",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "Scan root"}}},
                "results": results,
            }
        ],
    }
    errors = validation_errors(doc)
    if errors:
        raise SarifValidationError(errors)
    return doc
