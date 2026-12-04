"""Plan output: JSON (canonical, sorted keys) and Markdown."""

import json

from janus.risk.plan import MigrationPlan, PlanItem


def plan_json(plan: MigrationPlan) -> str:
    return json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def _risk(i: PlanItem) -> str:
    if i.effective_risk is i.classified_risk:
        return f"`{i.effective_risk.value}`"
    return f"`{i.effective_risk.value}` (classified `{i.classified_risk.value}`)"


def plan_markdown(plan: MigrationPlan) -> str:
    p = plan.parameters
    w = p["weights"]
    s = plan.summary
    out = [
        "# JANUS PQC migration plan",
        "",
        f"- **Target:** `{plan.target}` · **as of:** {plan.as_of.isoformat()}",
        f"- **JANUS** {plan.janus_version} · **rules** {plan.rules_version} · **risk model** "
        f"{plan.risk_model_version} · **migration map** {plan.migration_map_version}",
        f"- **Items:** {s['items']} ({s['findings_in_plan']} findings) · **needs review:** "
        f"{s['needs_review']} · **already CNSA 2.0 compliant (no action):** "
        f"{s['no_action_cnsa2_compliant']} · **linked crypto libraries:** {s['linked_libraries']}",
        "",
        f"Priority `P = 100·clamp(R·({w['risk']} + {w['exposure']}·E + {w['hndl']}·H + "
        f"{w['deadline']}·D), 0, 1)`; Mosca `H = 1 if X + Y > Z` with Z = {p['years_to_crqc']} "
        f"years; `D = clamp(1 - months_remaining/{p['deadline_horizon_months']:g}, 0, 1)`. "
        "Items whose strength (key size or parameter set) is unknown are scored as the worst "
        "case and marked ⚠ "
        "(see docs/risk-model.md).",
    ]
    for group in plan.groups:
        out += [
            "",
            f"## Deadline {group.deadline.isoformat()}: {group.label} ({len(group.items)} items)",
            "",
            "| # | P | Asset | Algorithm | Usage | Risk | Replace with (CNSA 2.0) | Transition "
            "| Effort | Occ. |",
            "|---:|---:|---|---|---|---|---|---|---|---:|",
        ]
        for i in group.items:
            flag = " ⚠" if i.needs_review else ""
            out.append(
                f"| {i.rank} | {i.priority:.1f}{flag} | {_cell(i.asset)} | {_cell(i.algorithm)} "
                f"| {i.usage.value} | {_risk(i)} | {_cell(i.replacement)} "
                f"| {_cell(i.transition)} | {i.effort} | {i.occurrences} |"
            )
    review = [i for g in plan.groups for i in g.items if i.needs_review]
    if review:
        out += [
            "",
            "## Needs review",
            "",
            "| Deadline | # | Asset | Algorithm | Why |",
            "|---|---:|---|---|---|",
        ]
        out += [
            f"| {i.deadline.isoformat()} | {i.rank} | {_cell(i.asset)} | {_cell(i.algorithm)} "
            f"| {_cell('; '.join(i.review_reasons))} |"
            for i in review
        ]
    out += [
        "",
        "## Assets",
        "",
        "| Asset | Files | Findings | Plan items | Max P |",
        "|---|---:|---:|---:|---:|",
    ]
    out += [
        f"| {_cell(a.asset)} | {a.files} | {a.findings} | {a.items} | "
        f"{'' if a.max_priority is None else f'{a.max_priority:.1f}'} |"
        for a in plan.assets
    ]
    if plan.linked_libraries:
        out += [
            "",
            "## Dynamically linked crypto libraries (context, not plan items)",
            "",
            "| Binary | Library | Soname |",
            "|---|---|---|",
        ]
        out += [
            f"| `{_cell(x.path)}` | {_cell(x.library or '')} | `{x.soname}` |"
            for x in plan.linked_libraries
        ]
    return "\n".join([*out, ""])
