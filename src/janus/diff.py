"""Compare two scans by stable finding id (ADR-0014): new / fixed / changed, deterministic."""

import json
from typing import Any

from pydantic import BaseModel, ConfigDict

from janus.core.models import Finding, ScanResult

COMPARED = ("quantum_risk", "cnsa2_compliant", "rule_id", "key_size", "replacement")


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DiffEntry(_Out):
    id: str
    location: str
    algorithm: str
    quantum_risk: str
    cnsa2_compliant: bool


class ChangedEntry(DiffEntry):
    changes: dict[str, tuple[Any, Any]]  # field -> (old, new)


class ScanDiff(_Out):
    base_rules_version: str
    head_rules_version: str
    new: list[DiffEntry]
    fixed: list[DiffEntry]
    changed: list[ChangedEntry]
    unchanged: int

    @property
    def new_needing_action(self) -> list[DiffEntry]:
        return [e for e in self.new if not e.cnsa2_compliant]


def _loc(f: Finding) -> str:
    loc = f.location.path or f.location.endpoint or ""
    return f"{loc}:{f.location.line}" if f.location.line else loc


def _key(f: Finding) -> tuple[str, int, str]:
    return (f.location.path or f.location.endpoint or "", f.location.line or 0, f.id)


def _entry(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "location": _loc(f),
        "algorithm": f.classification.display_name,
        "quantum_risk": f.quantum_risk.value,
        "cnsa2_compliant": f.cnsa2_compliant,
    }


def _fields(f: Finding) -> dict[str, Any]:
    c = f.classification
    return {
        "quantum_risk": c.quantum_risk.value,
        "cnsa2_compliant": c.cnsa2_compliant,
        "rule_id": c.rule_id,
        "key_size": c.key_size,
        "replacement": c.replacement,
    }


def diff_scans(base: ScanResult, head: ScanResult) -> ScanDiff:
    a = {f.id: f for f in base.findings}
    b = {f.id: f for f in head.findings}
    new = [DiffEntry(**_entry(b[i])) for i in sorted(b.keys() - a.keys(), key=lambda i: _key(b[i]))]
    fixed = [
        DiffEntry(**_entry(a[i])) for i in sorted(a.keys() - b.keys(), key=lambda i: _key(a[i]))
    ]
    changed: list[ChangedEntry] = []
    unchanged = 0
    for i in sorted(a.keys() & b.keys(), key=lambda i: _key(b[i])):
        old, cur = _fields(a[i]), _fields(b[i])
        delta = {k: (old[k], cur[k]) for k in COMPARED if old[k] != cur[k]}
        if delta:
            changed.append(ChangedEntry(**_entry(b[i]), changes=delta))
        else:
            unchanged += 1
    return ScanDiff(
        base_rules_version=base.rules_version,
        head_rules_version=head.rules_version,
        new=new,
        fixed=fixed,
        changed=changed,
        unchanged=unchanged,
    )


def diff_json(d: ScanDiff) -> str:
    return json.dumps(d.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"


def diff_markdown(d: ScanDiff) -> str:
    out = [
        "# JANUS scan diff",
        "",
        f"- rules {d.base_rules_version} → {d.head_rules_version}",
        f"- **new:** {len(d.new)} ({len(d.new_needing_action)} need action) · **fixed:** "
        f"{len(d.fixed)} · **changed:** {len(d.changed)} · unchanged: {d.unchanged}",
    ]
    for title, rows in (("New", d.new), ("Fixed", d.fixed)):
        if rows:
            out += [
                "",
                f"## {title}",
                "",
                "| Location | Algorithm | Risk | Id |",
                "|---|---|---|---|",
            ]
            out += [
                f"| `{r.location}` | {r.algorithm} | `{r.quantum_risk}` | `{r.id}` |" for r in rows
            ]
    if d.changed:
        out += ["", "## Changed", "", "| Location | Algorithm | Change | Id |", "|---|---|---|---|"]
        for r in d.changed:
            what = "; ".join(f"{k}: {o} → {n}" for k, (o, n) in sorted(r.changes.items()))
            out.append(f"| `{r.location}` | {r.algorithm} | {what} | `{r.id}` |")
    return "\n".join([*out, ""])
