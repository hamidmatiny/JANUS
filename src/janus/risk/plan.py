"""Migration plan (ADR-0010/0011): findings -> scored, grouped, deterministically ordered items.

The plan depends only on its inputs (scan, asset file, risk model, migration map, as-of date):
no clock, no absolute paths, no timestamps.
"""

from collections import defaultdict
from datetime import date
from pathlib import PurePath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from janus import __version__
from janus.core.evidence import candidate_set, is_candidate, possible_suffix
from janus.core.models import AssetKind, Exposure, Finding, Primitive, QuantumRisk, ScanResult
from janus.core.rules import RuleSet, load_ruleset, normalise
from janus.risk.assets import AssetsFile, ResolvedAsset, resolve
from janus.risk.config import RiskModel, default_risk_model
from janus.risk.graph import Edge, build_graph, node_link, rollup
from janus.risk.migration import MigrationMap, default_migration_map
from janus.risk.scoring import EffectiveRisk, ScoreInputs, effective_risk, score

PLAN_SCHEMA_VERSION = 1
MAX_LOCATIONS = 20


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Mosca(_Out):
    shelf_life_years: float  # X
    migration_years: float  # Y
    years_to_crqc: float  # Z
    holds: bool  # X + Y > Z


class ScoreTerms(_Out):
    R: float  # symbols as in docs/risk-model.md
    E: float
    H: int
    D: float


class PlanItem(_Out):
    rank: int
    priority: float
    asset: str
    asset_kind: AssetKind
    exposure: Exposure
    high_impact: bool
    algorithm: str
    rule_id: str | None
    usage: Primitive
    key_size: int | None
    parameter_set: str | None
    evidence_kind: str
    classified_risk: QuantumRisk
    effective_risk: QuantumRisk
    needs_review: bool
    review_reasons: list[str]
    defaults_used: list[str]
    replacement: str
    transition: str
    effort: Literal["low", "medium", "high"]
    recommendation_source: str
    deadline: date
    mosca: Mosca
    score: ScoreTerms
    occurrences: int
    findings: list[str]
    locations: list[str]


class PlanGroup(_Out):
    deadline: date
    label: str
    items: list[PlanItem]


class AssetSummary(_Out):
    asset: str
    files: int
    findings: int
    items: int
    max_priority: float | None


class LinkedLibrary(_Out):
    path: str
    soname: str
    library: str | None


class MigrationPlan(_Out):
    schema_version: int
    as_of: date
    janus_version: str
    rules_version: str
    risk_model_version: str
    migration_map_version: str
    target: str
    parameters: dict[str, Any]
    summary: dict[str, int]
    groups: list[PlanGroup]
    assets: list[AssetSummary]
    linked_libraries: list[LinkedLibrary]


def _location(f: Finding) -> str:
    loc = f.location.path or f.location.endpoint or ""
    return f"{loc}:{f.location.line}" if f.location.line else loc


_IMPLEMENTATION = frozenset({"constant", "string", "static-symbol"})


def _label(f: Finding) -> str:
    c = f.classification
    label = c.display_name
    if c.key_size and str(c.key_size) not in label:
        label = f"{label} ({c.key_size}-bit)"
    if f.crypto_asset.properties.get("evidence_kind") in _IMPLEMENTATION:
        label = f"{label} (implementation present)"
    return label + possible_suffix(f)


def build_plan(
    result: ScanResult,
    *,
    as_of: date,
    assets: AssetsFile | None = None,
    model: RiskModel | None = None,
    migration: MigrationMap | None = None,
    rules: RuleSet | None = None,
) -> tuple[MigrationPlan, dict[str, Any]]:
    """Build the plan and its graph (node-link JSON) for ``result`` as of ``as_of``."""
    model = model or default_risk_model()
    migration = migration or default_migration_map()
    rules = rules or load_ruleset()
    assets = assets or AssetsFile(schema_version=1)
    scan_assets = {a.id: a for a in result.assets}

    groups: dict[tuple[Any, ...], list[tuple[Finding, ResolvedAsset, EffectiveRisk]]] = {}
    linked: list[LinkedLibrary] = []
    edges: list[Edge] = []
    no_action = 0
    for f in result.findings:
        kind = f.crypto_asset.properties.get("evidence_kind", "")
        path = f.location.path or f.location.endpoint or ""
        scan_asset = scan_assets.get(f.asset_id)
        asset_kind = scan_asset.kind if scan_asset else AssetKind.SOURCE_CODE
        ra = resolve(path, asset_kind, scan_asset.name if scan_asset else f.asset_id, assets, model)
        if kind == "linked-library":
            linked.append(
                LinkedLibrary(path=path, soname=f.crypto_asset.name, library=f.crypto_asset.library)
            )
            edges.append(Edge(ra.name, path, f.crypto_asset.name, f.id, None, None))
            continue
        if f.cnsa2_compliant:
            no_action += 1
            edges.append(Edge(ra.name, path, _label(f), f.id, None, None))
            continue
        c = f.classification
        er = effective_risk(c, rules, model)
        key = (
            ra.name,
            c.rule_id or normalise(f.crypto_asset.name),
            c.primitive.value,
            c.key_size or 0,
            c.parameter_set or "",
            kind or "usage",
        )
        groups.setdefault(key, []).append((f, ra, er))

    items_by_deadline: dict[date, list[PlanItem]] = defaultdict(list)
    item_keys: dict[str, str] = {}
    for key, members in groups.items():
        members.sort(key=lambda m: m[0].id)
        f0, ra, er = members[0]
        c = f0.classification
        s = score(
            ScoreInputs(
                er.risk, ra.exposure, ra.shelf_life_years, ra.migration_years, ra.high_impact
            ),
            as_of,
            model,
        )
        rec = migration.recommend(c.rule_id, c.primitive, ra.kind)
        reasons = sorted({r for _, _, e in members for r in e.reasons})
        candidates = sorted({c for m, _, _ in members if is_candidate(m) for c in candidate_set(m)})
        if candidates:  # ADR-0022: possible, not confirmed
            reasons.append(
                f"candidate algorithm (one of {len(candidates)}: {', '.join(candidates)})"
            )
        item = PlanItem(
            rank=0,
            priority=round(s.priority, 4),
            asset=ra.name,
            asset_kind=ra.kind,
            exposure=ra.exposure,
            high_impact=ra.high_impact,
            algorithm=_label(f0),
            rule_id=c.rule_id,
            usage=c.primitive,
            key_size=c.key_size,
            parameter_set=c.parameter_set,
            evidence_kind=key[5],
            classified_risk=c.quantum_risk,
            effective_risk=er.risk,
            needs_review=bool(candidates) or any(e.needs_review for _, _, e in members),
            review_reasons=reasons,
            defaults_used=sorted(set(ra.defaults_used)),
            replacement=rec.replacement,
            transition=rec.transition,
            effort=rec.effort,
            recommendation_source=rec.source,
            deadline=s.deadline,
            mosca=Mosca(
                shelf_life_years=ra.shelf_life_years,
                migration_years=ra.migration_years,
                years_to_crqc=model.years_to_crqc,
                holds=s.mosca_holds,
            ),
            score=ScoreTerms(R=s.r, E=s.e, H=s.h, D=round(s.d, 6)),
            occurrences=len(members),
            findings=[m[0].id for m in members],
            locations=sorted({_location(m[0]) for m in members})[:MAX_LOCATIONS],
        )
        items_by_deadline[s.deadline].append(item)
        item_id = "|".join(map(str, key))
        for m in members:
            item_keys[m[0].id] = item_id
            edges.append(
                Edge(
                    ra.name, m[0].location.path or "", _label(m[0]), m[0].id, item.priority, item_id
                )
            )

    plan_groups: list[PlanGroup] = []
    for deadline in sorted(items_by_deadline):
        ordered = sorted(
            items_by_deadline[deadline],
            key=lambda i: (-i.priority, i.asset, i.algorithm, i.usage.value, i.findings[0]),
        )
        label = (
            "High-impact systems (DoW)"
            if deadline == model.deadlines.high_impact
            else "All other systems (DoW)"
        )
        plan_groups.append(
            PlanGroup(
                deadline=deadline,
                label=label,
                items=[i.model_copy(update={"rank": n}) for n, i in enumerate(ordered, 1)],
            )
        )

    graph = build_graph(edges)
    plan = MigrationPlan(
        schema_version=PLAN_SCHEMA_VERSION,
        as_of=as_of,
        janus_version=__version__,
        rules_version=result.rules_version,
        risk_model_version=model.version,
        migration_map_version=migration.version,
        target=PurePath(result.target).name or result.target,
        parameters={
            "weights": model.weights.model_dump(),
            "years_to_crqc": model.years_to_crqc,
            "deadline_horizon_months": model.deadline_horizon_months,
            "deadlines": {k: str(v) for k, v in model.deadlines.model_dump().items()},
        },
        summary={
            "items": sum(len(g.items) for g in plan_groups),
            "needs_review": sum(i.needs_review for g in plan_groups for i in g.items),
            "findings_in_plan": sum(i.occurrences for g in plan_groups for i in g.items),
            "no_action_cnsa2_compliant": no_action,
            "linked_libraries": len(linked),
        },
        groups=plan_groups,
        assets=[
            AssetSummary(
                asset=r.asset,
                files=r.files,
                findings=r.findings,
                items=r.items,
                max_priority=r.max_priority,
            )
            for r in rollup(graph)
        ],
        linked_libraries=sorted(linked, key=lambda x: (x.path, x.soname)),
    )
    return plan, node_link(graph)
