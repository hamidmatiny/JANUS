"""Tests for the rules file and its loader/validator (ADR-0002)."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from janus.core.models import Primitive, QuantumRisk
from janus.core.rules import (
    Condition,
    RulesError,
    RuleSet,
    default_rules_path,
    load_ruleset,
    normalise,
)


def _rule(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "foo",
        "name": "Foo",
        "primitive": "hash",
        "quantum_risk": "UNKNOWN",
        "cnsa2_compliant": False,
        "source": "Test fixture source note.",
    }
    base.update(overrides)
    return base


def _ruleset(*rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "version": "2026.12.0",
        "updated": "2026-12-04",
        "algorithms": list(rules),
    }


# --------------------------------------------------------------------- bundled file


def test_bundled_rules_load_and_meet_minimums() -> None:
    rs = load_ruleset()
    assert len(rs.algorithms) >= 40
    assert rs.schema_version == 1
    assert all(r.source.strip() for r in rs.algorithms)


def test_bundled_rules_cover_every_risk_class() -> None:
    risks = {r.quantum_risk for r in load_ruleset().algorithms}
    for rule in load_ruleset().algorithms:
        risks.update(o.quantum_risk for o in rule.overrides if o.quantum_risk)
    assert risks == set(QuantumRisk)


def test_bundled_rules_contain_cnsa2_suite() -> None:
    rs = load_ruleset()
    assert {r.id for r in rs.algorithms if r.cnsa2_compliant} >= {"sha384", "sha512", "lms", "xmss"}
    ml_kem = rs.get("ml-kem")
    assert any(o.cnsa2_compliant and o.when.parameter_set_in == ["1024"] for o in ml_kem.overrides)


def test_default_rules_path_exists() -> None:
    assert default_rules_path().is_file()


def test_load_explicit_path_matches_default() -> None:
    assert load_ruleset(default_rules_path()).version == load_ruleset().version


def test_get_unknown_rule_raises() -> None:
    with pytest.raises(KeyError, match="no rule"):
        load_ruleset().get("does-not-exist")


# --------------------------------------------------------------------- normalisation


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("AES_256_GCM", "aes-256-gcm"),
        ("  SHA 256 ", "sha-256"),
        ("HSS/LMS", "hss-lms"),
        ("a__-__b", "a-b"),
        ("-x-", "x"),
    ],
)
def test_normalise(raw: str, expected: str) -> None:
    assert normalise(raw) == expected


# --------------------------------------------------------------------- invariants


def test_valid_minimal_ruleset() -> None:
    rs = RuleSet.model_validate(_ruleset(_rule(aliases=["Foo_Bar"])))
    match = rs.lookup("foo bar")
    assert match is not None
    assert match.rule.id == "foo"
    assert rs.lookup("") is None
    assert rs.lookup_oid("1.2.3") is None


@pytest.mark.parametrize(
    ("rules", "message"),
    [
        ((_rule(), _rule()), "duplicate rule id"),
        ((_rule(aliases=["x"]), _rule(id="bar", aliases=["X"])), "alias 'x' claimed"),
        (
            (_rule(oids={"1.2.3": None}), _rule(id="bar", oids={"1.2.3": None})),
            "OID 1.2.3 claimed",
        ),
        ((_rule(oids={"not-an-oid": None}),), "invalid OID"),
        ((_rule(patterns=["(unclosed"]),), "bad pattern"),
        ((_rule(patterns=["^(?P<bogus>x)$"]),), "unsupported named groups"),
        ((_rule(quantum_risk="QUANTUM_WEAKENED", cnsa2_compliant=True),), "requires PQC_SAFE"),
        (
            (_rule(overrides=[{"when": {"key_size_lt": 10}, "cnsa2_compliant": True}]),),
            "requires PQC_SAFE",
        ),
        ((_rule(overrides=[{"when": {}, "quantum_risk": "PQC_SAFE"}]),), "at least one field"),
        ((_rule(unexpected="x"),), "Extra inputs"),
        ((_rule(source="short"),), "at least 10"),
    ],
)
def test_invalid_rulesets_rejected(rules: tuple[dict[str, Any], ...], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        RuleSet.model_validate(_ruleset(*rules))


def test_bad_version_string_rejected() -> None:
    data = _ruleset(_rule())
    data["version"] = "v1"
    with pytest.raises(ValueError, match="pattern"):
        RuleSet.model_validate(data)


# --------------------------------------------------------------------- conditions


def test_condition_semantics() -> None:
    c = Condition(key_size_gte=256)
    assert c.matches(256, None, None)
    assert not c.matches(128, None, None)
    assert not c.matches(None, None, None)

    lt = Condition(key_size_lt=2048)
    assert lt.matches(1024, None, None)
    assert not lt.matches(2048, None, None)
    assert not lt.matches(None, None, None)

    ps = Condition(parameter_set_in=["1024"])
    assert ps.matches(None, "1024", None)
    assert not ps.matches(None, None, None)

    usage = Condition(usage_in=[Primitive.MAC])
    assert usage.matches(None, None, Primitive.MAC)
    assert not usage.matches(None, None, Primitive.SIGNATURE)

    combined = Condition(key_size_in=[128], usage_in=[Primitive.AE])
    assert combined.matches(128, None, Primitive.AE)
    assert not combined.matches(128, None, None)
    numeric = Condition(parameter_set_lt=384)
    assert numeric.matches(None, "256", None)
    assert not numeric.matches(None, "384", None)
    assert not numeric.matches(None, None, None)  # unknown never matches
    assert not numeric.matches(None, "SHA-256", None)  # non-numeric never matches


# --------------------------------------------------------------------- file loading errors


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(RulesError, match="cannot read"):
        load_ruleset(tmp_path / "nope.yaml")


def test_malformed_yaml(tmp_path: Path) -> None:
    p = tmp_path / "bad.yaml"
    p.write_text("algorithms: [unclosed", encoding="utf-8")
    with pytest.raises(RulesError, match="cannot read"):
        load_ruleset(p)


def test_non_mapping_yaml(tmp_path: Path) -> None:
    p = tmp_path / "list.yaml"
    p.write_text("- 1\n- 2\n", encoding="utf-8")
    with pytest.raises(RulesError, match="mapping"):
        load_ruleset(p)


def test_schema_violation_wrapped(tmp_path: Path) -> None:
    p = tmp_path / "invalid.yaml"
    p.write_text(yaml.safe_dump(_ruleset(_rule(), _rule())), encoding="utf-8")
    with pytest.raises(RulesError, match="duplicate rule id"):
        load_ruleset(p)


@pytest.mark.parametrize(
    ("usage_names", "message"),
    [
        ({"hash": {"mac": "HMAC"}}, "exactly one {name}"),
        ({"hash": {"mac": "{name}-{name}"}}, "exactly one {name}"),
        ({"hash": {"mac": "{name}-{mode}"}}, "exactly one {name}"),
        ({"hash": {"hash": "{name}"}}, "usage equals base primitive"),
    ],
)
def test_invalid_usage_names_rejected(usage_names: dict[str, Any], message: str) -> None:
    data = _ruleset(_rule())
    data["usage_names"] = usage_names
    with pytest.raises(ValueError, match=re.escape(message)):
        RuleSet.model_validate(data)


def test_usage_display_name() -> None:
    data = _ruleset(_rule())
    data["usage_names"] = {"hash": {"mac": "HMAC-{name}"}}
    rs = RuleSet.model_validate(data)
    rule = rs.get("foo")
    assert rs.display_name(rule, Primitive.MAC) == "HMAC-Foo"
    assert rs.display_name(rule, Primitive.KDF) == "Foo"
    assert rs.display_name(rule, None) == "Foo"


@pytest.mark.parametrize(
    ("usage_rules", "message"),
    [({"key-agree": "nope"}, "unknown 'nope'"), ({"key-agree": "bar"}, "redirects")],
)
def test_usage_rules_targets_validated(usage_rules: dict[str, str], message: str) -> None:
    bar = _rule(id="bar", name="Bar", usage_rules={"signature": "foo"})
    with pytest.raises(ValueError, match=message):
        RuleSet.model_validate(_ruleset(_rule(usage_rules=usage_rules), bar))


def test_national_block_ciphers_have_sourced_entries() -> None:
    """Policy 2026.12.5: ARIA, SEED, LEA, Kuznyechik and Magma (Phase 9 fix 11)."""
    from janus.core.classifier import default_classifier

    clf = default_classifier()
    expected = {
        ("ARIA-256-CBC", None): ("aria", "PQC_SAFE"),
        ("aria-128-gcm", None): ("aria", "QUANTUM_WEAKENED"),
        ("SEED-CBC", None): ("seed", "QUANTUM_WEAKENED"),
        ("LEA", 192): ("lea", "QUANTUM_WEAKENED"),
        ("kuznyechik", None): ("kuznyechik", "PQC_SAFE"),
        ("GOST 28147-89", None): ("magma", "BROKEN_CLASSICAL"),
    }
    for (name, ks), (rid, risk) in expected.items():
        c = clf.classify(name, key_size=ks)
        assert (c.rule_id, c.quantum_risk.value) == (rid, risk), name
        assert not c.cnsa2_compliant
    entries = {e.id: e for e in load_ruleset().algorithms}
    for rid in ("aria", "seed", "lea", "kuznyechik", "magma"):
        assert re.search(r"RFC \d{4}|ISO/IEC \d+", entries[rid].source), rid
