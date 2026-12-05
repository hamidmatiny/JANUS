"""Self-contained HTML report (ADR-0013).

Scanned files are untrusted: every value is rendered through Jinja2 with autoescape ON, no
`|safe`, no JavaScript, inline CSS only, and a CSP of `default-src 'none'`.
"""

from collections import Counter
from datetime import date
from functools import cache
from pathlib import PurePath
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from janus.core.models import Finding, ScanResult
from janus.report.markdown import RISK_MEANING, RISK_ORDER
from janus.risk.assets import AssetsFile
from janus.risk.config import default_risk_model
from janus.risk.plan import MigrationPlan, build_plan

TOP_N = 20
EVIDENCE_MAX = 160


@cache
def environment() -> Environment:
    return Environment(
        loader=PackageLoader("janus.report", "templates"),
        autoescape=True,  # everything rendered comes from untrusted scanned content
        undefined=StrictUndefined,
        keep_trailing_newline=True,
    )


def _location(f: Finding) -> str:
    loc = f.location.path or f.location.endpoint or ""
    return f"{loc}:{f.location.line}" if f.location.line else loc


def _evidence(text: str | None) -> str:
    t = " ".join((text or "").split())
    return t if len(t) <= EVIDENCE_MAX else t[: EVIDENCE_MAX - 1] + "…"


def _deadline_view(plan: MigrationPlan) -> list[dict[str, Any]]:
    """Both DoW deadlines, always (spec: deadline 2030 / 2031 view), even when one is empty."""
    model = default_risk_model()
    by_deadline = {g.deadline: g for g in plan.groups}
    view = []
    for deadline, label in (
        (model.deadlines.high_impact, "High-impact systems (DoW)"),
        (model.deadlines.default, "All other systems (DoW)"),
    ):
        group = by_deadline.get(deadline)
        view.append({"deadline": deadline, "label": label, "items": group.items if group else []})
    return view


def render_html(result: ScanResult, *, as_of: date, assets: AssetsFile | None = None) -> str:
    plan, _ = build_plan(result, as_of=as_of, assets=assets)
    by_id = {f.id: f for f in result.findings}
    counts = Counter(
        f.quantum_risk
        for f in result.findings
        if f.crypto_asset.properties.get("evidence_kind") != "linked-library"
    )
    items = [i for g in plan.groups for i in g.items]
    top = sorted(items, key=lambda i: (-i.priority, i.deadline, i.asset, i.algorithm))[:TOP_N]
    asset_findings: dict[str, list[dict[str, str]]] = {}
    for i in sorted(items, key=lambda i: (i.asset, i.algorithm, i.findings[0])):
        for fid in i.findings:
            f = by_id[fid]
            asset_findings.setdefault(i.asset, []).append(
                {
                    "location": _location(f),
                    "algorithm": i.algorithm,
                    "risk": i.effective_risk.value,
                    "detector": f.detector,
                    "evidence": _evidence(f.evidence),
                }
            )
    return (
        environment()
        .get_template("report.html.j2")
        .render(
            target=PurePath(result.target).name or result.target,
            as_of=as_of.isoformat(),
            janus_version=plan.janus_version,
            rules_version=plan.rules_version,
            risk_model_version=plan.risk_model_version,
            migration_map_version=plan.migration_map_version,
            summary=[
                {"risk": r.value, "count": counts.get(r, 0), "meaning": RISK_MEANING[r]}
                for r in RISK_ORDER
            ],
            plan_summary=plan.summary,
            top=top,
            groups=_deadline_view(plan),
            assets=plan.assets,
            asset_findings=asset_findings,
            linked=plan.linked_libraries,
            errors=result.errors,
            unresolved=result.unresolved,
        )
    )
