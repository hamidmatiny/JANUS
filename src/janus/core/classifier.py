"""The single authority that assigns ``quantum_risk`` and ``cnsa2_compliant`` (ADR-0001/0002).

Detectors report *what* they saw; this module decides *how bad* it is, using only the data
in ``rules/algorithms.yaml``. Nothing here hard-codes an algorithm.
"""

from functools import cache

from janus.core.models import Classification, CryptoAsset, Primitive, QuantumRisk
from janus.core.rules import RuleMatch, RuleSet, load_ruleset

UNMATCHED_NOTE = "No classification rule matched; manual review required."


class Classifier:
    def __init__(self, rules: RuleSet | None = None) -> None:
        self.rules = rules if rules is not None else load_ruleset()

    @property
    def rules_version(self) -> str:
        return self.rules.version

    def classify(
        self,
        name: str | None,
        *,
        key_size: int | None = None,
        parameter_set: str | None = None,
        usage: Primitive | None = None,
        oid: str | None = None,
    ) -> Classification:
        """Classify one observation.

        Lookup order: ``oid`` → ``name`` alias → ``name`` patterns. Explicitly passed
        ``key_size`` / ``parameter_set`` take precedence over values parsed from the name or OID.
        ``usage`` (the primitive the algorithm is used as, e.g. ``mac`` for HMAC-SHA1) can
        trigger usage-specific overrides, is reported as the primitive, and selects a
        usage-specific name from ``usage_names`` so one displayed name never carries two
        risk classes (``SHA-1`` vs ``HMAC-SHA-1``).
        """
        if usage is Primitive.UNKNOWN:
            usage = None
        match: RuleMatch | None = None
        if oid:
            match = self.rules.lookup_oid(oid)
        if match is None and name:
            match = self.rules.lookup(name)

        if match is None:
            return Classification(
                rule_id=None,
                canonical_name=name or oid or "<unnamed>",
                quantum_risk=QuantumRisk.UNKNOWN,
                cnsa2_compliant=False,
                primitive=usage or Primitive.UNKNOWN,
                key_size=key_size,
                parameter_set=parameter_set,
                note=UNMATCHED_NOTE,
                rules_version=self.rules.version,
            )

        rule = match.rule
        if usage is not None and usage in rule.usage_rules:
            rule = self.rules.get(rule.usage_rules[usage])  # e.g. P-384 used as key-agree: ECDH
        ks = key_size if key_size is not None else match.key_size
        ps = parameter_set if parameter_set is not None else match.parameter_set
        risk, cnsa, note = rule.quantum_risk, rule.cnsa2_compliant, None
        for override in rule.overrides:
            if override.when.matches(ks, ps, usage):
                risk = override.quantum_risk or risk
                cnsa = cnsa if override.cnsa2_compliant is None else override.cnsa2_compliant
                note = override.note
                break

        return Classification(
            rule_id=rule.id,
            canonical_name=self.rules.display_name(rule, usage),
            quantum_risk=risk,
            cnsa2_compliant=cnsa,
            primitive=usage or rule.primitive,
            key_size=ks,
            parameter_set=ps,
            mode=match.mode,
            replacement=None if risk is QuantumRisk.PQC_SAFE and cnsa else rule.replacement,
            note=note,
            rules_version=self.rules.version,
        )

    def classify_asset(self, asset: CryptoAsset) -> Classification:
        """Convenience wrapper for a detector's ``CryptoAsset`` observation."""
        return self.classify(
            asset.name,
            key_size=asset.key_size,
            parameter_set=asset.parameter_set,
            usage=asset.primitive,
            oid=asset.oid,
        )


@cache
def default_classifier() -> Classifier:
    """Process-wide classifier over the bundled rules (rules are loaded once)."""
    return Classifier()
