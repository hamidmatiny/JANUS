"""Migration map (ADR-0011): algorithm / usage / asset kind -> CNSA 2.0 recommendation."""

from functools import cache
from importlib import resources
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from janus.core.models import AssetKind, Primitive
from janus.core.rules import RuleSet, load_ruleset
from janus.risk.config import RiskConfigError

Effort = Literal["low", "medium", "high"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Match(_Strict):
    rule_id: str | None = None
    rule_ids: list[str] | None = None
    usage: list[Primitive] | None = None
    asset_kind: list[AssetKind] | None = None
    unmatched: bool | None = None

    @property
    def ids(self) -> set[str]:
        return {*(self.rule_ids or []), *([self.rule_id] if self.rule_id else [])}

    @property
    def is_catch_all(self) -> bool:
        return not self.model_fields_set

    def matches(self, rule_id: str | None, usage: Primitive, kind: AssetKind) -> bool:
        if self.unmatched is not None and self.unmatched != (rule_id is None):
            return False
        ids = self.ids
        if ids and rule_id not in ids:
            return False
        if self.usage is not None and usage not in self.usage:
            return False
        return self.asset_kind is None or kind in self.asset_kind


class Recommendation(_Strict):
    match: Match
    replacement: str = Field(min_length=1)
    transition: str = Field(min_length=1)
    effort: Effort
    source: str = Field(min_length=10)


class MigrationMap(_Strict):
    schema_version: Literal[1]
    version: str = Field(pattern=r"^\d{4}\.\d{2}\.\d+$")
    entries: list[Recommendation] = Field(min_length=1)

    @model_validator(mode="after")
    def _catch_all_last(self) -> Self:
        if not self.entries[-1].match.is_catch_all:
            raise ValueError("the last entry must be a catch-all (`match: {}`)")
        if any(e.match.is_catch_all for e in self.entries[:-1]):
            raise ValueError("only the last entry may be a catch-all")
        return self

    def validate_against(self, rules: RuleSet) -> None:
        """Every id must exist; every rule that can be non-CNSA must be covered (ADR-0011)."""
        known = {r.id for r in rules.algorithms}
        for i, e in enumerate(self.entries):
            unknown = e.match.ids - known
            if unknown:
                raise ValueError(f"entry {i}: unknown rule ids {sorted(unknown)}")
        specific = [e.match for e in self.entries[:-1]]
        for rule in rules.algorithms:
            outcomes = [rule.cnsa2_compliant] + [
                rule.cnsa2_compliant if o.cnsa2_compliant is None else o.cnsa2_compliant
                for o in rule.overrides
            ]
            if all(outcomes):
                continue  # CNSA 2.0 compliant in every outcome: nothing to migrate
            covered = any(rule.id in m.ids for m in specific)  # usage-only entries don't count
            if not covered:
                raise ValueError(f"no migration entry covers rule {rule.id!r}")

    def recommend(self, rule_id: str | None, usage: Primitive, kind: AssetKind) -> Recommendation:
        return next(e for e in self.entries if e.match.matches(rule_id, usage, kind))


def default_path() -> Path:
    return Path(str(resources.files("janus.rules").joinpath("migration_map.yaml")))


def load_migration_map(path: Path | None = None, rules: RuleSet | None = None) -> MigrationMap:
    target = path or default_path()
    try:
        mm = MigrationMap.model_validate(yaml.safe_load(target.read_text(encoding="utf-8")))
        mm.validate_against(rules or load_ruleset())
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise RiskConfigError(f"invalid migration map {target}: {exc}") from exc
    return mm


@cache
def default_migration_map() -> MigrationMap:
    return load_migration_map()
