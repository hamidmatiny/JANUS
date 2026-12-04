"""Loader and schema for ``src/janus/rules/algorithms.yaml`` (see ADR-0002)."""

import re
from dataclasses import dataclass
from datetime import date
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

from janus.core.models import CryptoAssetType, Primitive, QuantumRisk

ALLOWED_GROUPS = frozenset({"key_size", "parameter_set", "mode"})
_NORMALISE_RE = re.compile(r"[\s_/]+")
_DASHES_RE = re.compile(r"-{2,}")


class RulesError(ValueError):
    """The rules file is missing, malformed or violates an invariant."""


def normalise(name: str) -> str:
    """Canonical lookup form: lowercase; whitespace, ``_`` and ``/`` runs become ``-``."""
    out = _NORMALISE_RE.sub("-", name.strip().lower())
    return _DASHES_RE.sub("-", out).strip("-")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Condition(_Strict):
    """All set fields must hold for the condition to match. Unknown values never match."""

    key_size_lt: int | None = None
    key_size_gte: int | None = None
    key_size_in: list[int] | None = None
    parameter_set_in: list[str] | None = None
    parameter_set_lt: int | None = None  # numeric parameter sets only (e.g. digest bits)
    usage_in: list[Primitive] | None = None

    @model_validator(mode="after")
    def _non_empty(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("an override condition must set at least one field")
        return self

    def matches(
        self, key_size: int | None, parameter_set: str | None, usage: Primitive | None
    ) -> bool:
        if self.key_size_lt is not None and (key_size is None or key_size >= self.key_size_lt):
            return False
        if self.key_size_gte is not None and (key_size is None or key_size < self.key_size_gte):
            return False
        if self.key_size_in is not None and key_size not in self.key_size_in:
            return False
        if self.parameter_set_in is not None and (
            parameter_set is None
            or parameter_set.lower() not in {p.lower() for p in self.parameter_set_in}
        ):
            return False
        if self.parameter_set_lt is not None and not (
            parameter_set is not None
            and parameter_set.isdigit()
            and int(parameter_set) < self.parameter_set_lt
        ):
            return False
        return self.usage_in is None or usage in self.usage_in


class Override(_Strict):
    when: Condition
    quantum_risk: QuantumRisk | None = None
    cnsa2_compliant: bool | None = None
    note: str | None = None


class AlgorithmRule(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9.+\-]*$")
    name: str = Field(min_length=1)
    asset_type: CryptoAssetType = CryptoAssetType.ALGORITHM
    primitive: Primitive
    quantum_risk: QuantumRisk
    cnsa2_compliant: bool
    aliases: list[str] = Field(default_factory=list)
    patterns: list[str] = Field(default_factory=list)
    oids: dict[str, str | None] = Field(default_factory=dict)
    overrides: list[Override] = Field(default_factory=list)
    # Report a different rule when used as <primitive>, e.g. a named curve used for key
    # agreement is ECDH, not "EC key". Targets must exist and must not redirect again.
    usage_rules: dict[Primitive, str] = Field(default_factory=dict)
    replacement: str | None = None
    source: str = Field(min_length=10)

    _compiled: tuple[re.Pattern[str], ...] = PrivateAttr(default=())

    @field_validator("oids")
    @classmethod
    def _oid_syntax(cls, v: dict[str, str | None]) -> dict[str, str | None]:
        for oid in v:
            if not re.fullmatch(r"[0-2](?:\.\d+)+", oid):
                raise ValueError(f"invalid OID {oid!r}")
        return v

    @model_validator(mode="after")
    def _validate(self) -> Self:
        compiled: list[re.Pattern[str]] = []
        for pat in self.patterns:
            try:
                rx = re.compile(pat)
            except re.error as exc:
                raise ValueError(f"rule {self.id}: bad pattern {pat!r}: {exc}") from exc
            bad = set(rx.groupindex) - ALLOWED_GROUPS
            if bad:
                raise ValueError(f"rule {self.id}: unsupported named groups {sorted(bad)}")
            compiled.append(rx)
        self._compiled = tuple(compiled)

        def check(risk: QuantumRisk, cnsa: bool, where: str) -> None:
            if cnsa and risk is not QuantumRisk.PQC_SAFE:
                raise ValueError(f"rule {self.id} ({where}): cnsa2_compliant requires PQC_SAFE")

        check(self.quantum_risk, self.cnsa2_compliant, "base")
        for i, ov in enumerate(self.overrides):
            check(
                ov.quantum_risk or self.quantum_risk,
                self.cnsa2_compliant if ov.cnsa2_compliant is None else ov.cnsa2_compliant,
                f"override {i}",
            )
        return self

    @property
    def compiled_patterns(self) -> tuple[re.Pattern[str], ...]:
        return self._compiled


@dataclass(frozen=True, slots=True)
class RuleMatch:
    """A rule plus whatever parameters the lookup could extract from the name / OID."""

    rule: AlgorithmRule
    key_size: int | None = None
    parameter_set: str | None = None
    mode: str | None = None


class RuleSet(_Strict):
    schema_version: Literal[1]
    version: str = Field(pattern=r"^\d{4}\.\d{2}\.\d+$")
    updated: date
    usage_names: dict[Primitive, dict[Primitive, str]] = Field(default_factory=dict)
    algorithms: list[AlgorithmRule] = Field(min_length=1)

    _by_alias: dict[str, AlgorithmRule] = PrivateAttr(default_factory=dict)
    _by_oid: dict[str, tuple[AlgorithmRule, str | None]] = PrivateAttr(default_factory=dict)
    _by_id: dict[str, AlgorithmRule] = PrivateAttr(default_factory=dict)

    @field_validator("usage_names")
    @classmethod
    def _usage_templates(
        cls, v: dict[Primitive, dict[Primitive, str]]
    ) -> dict[Primitive, dict[Primitive, str]]:
        for base, by_usage in v.items():
            for usage, template in by_usage.items():
                if usage is base:
                    raise ValueError(f"usage_names.{base}.{usage}: usage equals base primitive")
                if template.count("{name}") != 1 or template.replace("{name}", "").count("{"):
                    raise ValueError(
                        f"usage_names.{base}.{usage}: template must contain exactly one {{name}}"
                    )
        return v

    def display_name(self, rule: AlgorithmRule, usage: Primitive | None) -> str:
        """Name for a rule used as ``usage`` (e.g. SHA-1 used as a MAC -> ``HMAC-SHA-1``)."""
        template = self.usage_names.get(rule.primitive, {}).get(usage) if usage else None
        return rule.name if template is None else template.replace("{name}", rule.name)

    @model_validator(mode="after")
    def _index(self) -> Self:
        by_id: dict[str, AlgorithmRule] = {}
        by_alias: dict[str, AlgorithmRule] = {}
        by_oid: dict[str, tuple[AlgorithmRule, str | None]] = {}
        for rule in self.algorithms:
            if rule.id in by_id:
                raise ValueError(f"duplicate rule id {rule.id!r}")
            by_id[rule.id] = rule
        for rule in self.algorithms:
            for alias in {normalise(rule.id), *(normalise(a) for a in rule.aliases)}:
                owner = by_alias.get(alias)
                if owner is not None and owner.id != rule.id:
                    raise ValueError(f"alias {alias!r} claimed by {owner.id!r} and {rule.id!r}")
                by_alias[alias] = rule
            for oid, param in rule.oids.items():
                if oid in by_oid:
                    raise ValueError(f"OID {oid} claimed by {by_oid[oid][0].id!r} and {rule.id!r}")
                by_oid[oid] = (rule, param)
        for rule in self.algorithms:
            for usage, target in rule.usage_rules.items():
                if target not in by_id:
                    raise ValueError(f"rule {rule.id}: usage_rules.{usage} -> unknown {target!r}")
                if by_id[target].usage_rules:
                    raise ValueError(f"rule {rule.id}: usage_rules target {target!r} redirects")
        self._by_id, self._by_alias, self._by_oid = by_id, by_alias, by_oid
        return self

    def get(self, rule_id: str) -> AlgorithmRule:
        try:
            return self._by_id[rule_id]
        except KeyError:
            raise KeyError(f"no rule with id {rule_id!r}") from None

    def lookup_oid(self, oid: str) -> RuleMatch | None:
        hit = self._by_oid.get(oid.strip())
        if hit is None:
            return None
        rule, param = hit
        return RuleMatch(rule=rule, parameter_set=param)

    def lookup(self, name: str) -> RuleMatch | None:
        """Exact alias/id match first, then patterns in file order (full match)."""
        key = normalise(name)
        if not key:
            return None
        rule = self._by_alias.get(key)
        if rule is not None:
            return RuleMatch(rule=rule)
        for rule in self.algorithms:
            for rx in rule.compiled_patterns:
                m = rx.fullmatch(key)
                if m is None:
                    continue
                groups = m.groupdict()
                ks = groups.get("key_size")
                return RuleMatch(
                    rule=rule,
                    key_size=int(ks) if ks else None,
                    parameter_set=groups.get("parameter_set") or None,
                    mode=groups.get("mode") or None,
                )
        return None


def default_rules_path() -> Path:
    return Path(str(resources.files("janus.rules").joinpath("algorithms.yaml")))


def load_ruleset(path: Path | None = None) -> RuleSet:
    """Load and validate a rules file. ``None`` means the bundled default (cached)."""
    if path is None:
        return _load_default()
    return _load(path)


@cache
def _load_default() -> RuleSet:
    return _load(default_rules_path())


def _load(path: Path) -> RuleSet:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RulesError(f"cannot read rules file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise RulesError(f"rules file {path} must contain a mapping at top level")
    try:
        return RuleSet.model_validate(raw)
    except ValueError as exc:
        raise RulesError(f"invalid rules file {path}: {exc}") from exc
