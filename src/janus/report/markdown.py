"""Human-readable Markdown report of a ScanResult.

Only facts from the scan and the rules are printed; prioritisation arrives with the risk
engine (Phase 5), so this report orders by risk class only.
"""

from collections import Counter, defaultdict

from janus.core.evidence import possible_suffix
from janus.core.models import Finding, QuantumRisk, ScanResult

# Worst first. UNKNOWN sits before the safe classes: it needs a human decision.
RISK_ORDER: tuple[QuantumRisk, ...] = (
    QuantumRisk.BROKEN_CLASSICAL,
    QuantumRisk.QUANTUM_VULNERABLE,
    QuantumRisk.QUANTUM_WEAKENED,
    QuantumRisk.UNKNOWN,
    QuantumRisk.HYBRID,
    QuantumRisk.PQC_SAFE,
)
RISK_MEANING = {
    QuantumRisk.BROKEN_CLASSICAL: "Unsafe today, regardless of quantum computers",
    QuantumRisk.QUANTUM_VULNERABLE: "Broken by Shor's algorithm on a CRQC",
    QuantumRisk.QUANTUM_WEAKENED: "Grover-reduced; below CNSA 2.0",
    QuantumRisk.UNKNOWN: "Parameters undeterminable; manual review required",
    QuantumRisk.HYBRID: "Classical + PQC; transition state",
    QuantumRisk.PQC_SAFE: "Post-quantum or quantum-adequate symmetric",
}
DEADLINES = (
    ("High-impact systems migrated to PQC (DoW)", "2030-12-31"),
    ("All systems migrated to PQC (DoW)", "2031-12-31"),
)
MAX_EVIDENCE = 80


def _cell(text: str | None) -> str:
    """Escape a value for a Markdown table cell."""
    if not text:
        return ""
    flat = " ".join(text.split()).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")
    return flat if len(flat) <= MAX_EVIDENCE else flat[: MAX_EVIDENCE - 1] + "…"


def _location(f: Finding) -> str:
    loc = f.location.path or f.location.endpoint or ""
    return f"{loc}:{f.location.line}" if f.location.line else loc


IMPLEMENTATION_KINDS = frozenset({"constant", "string", "static-symbol"})


def _kind(f: Finding) -> str:
    return f.crypto_asset.properties.get("evidence_kind", "")


def _algorithm(f: Finding) -> str:
    c = f.classification
    label = c.display_name
    if c.key_size and str(c.key_size) not in label:
        label = f"{label} ({c.key_size}-bit)"
    if _kind(f) in IMPLEMENTATION_KINDS:
        label = f"{label} (implementation present)"
    return label + possible_suffix(f)


def render_markdown(result: ScanResult) -> str:
    """Render ``result`` as a Markdown document (deterministic for a given result)."""
    linked = [f for f in result.findings if _kind(f) == "linked-library"]
    findings = [f for f in result.findings if _kind(f) != "linked-library"]
    counts = Counter(f.quantum_risk for f in findings)
    cnsa = sum(f.cnsa2_compliant for f in findings)
    out: list[str] = [
        "# JANUS cryptographic inventory",
        "",
        f"- **Target:** `{_cell(result.target)}`",
        "- **Scanned:** "
        + (
            result.started_at.isoformat(timespec="seconds") if result.started_at else "not recorded"
        ),
        f"- **JANUS:** {result.janus_version} · **rules:** {result.rules_version}",
        f"- **Findings:** {len(findings)} · **linked crypto libraries:** {len(linked)} "
        f"· **scan errors:** {len(result.errors)} "
        f"· **unresolved crypto calls:** {len(result.unresolved)}",
        "",
        "## Summary by quantum risk",
        "",
        "| Risk class | Findings | Meaning |",
        "|---|---:|---|",
    ]
    out += [f"| `{r.value}` | {counts.get(r, 0)} | {RISK_MEANING[r]} |" for r in RISK_ORDER]
    needs_action = sum(counts.get(r, 0) for r in RISK_ORDER[:4])
    out += [
        "",
        "## CNSA 2.0 readiness",
        "",
        f"{cnsa} of {len(findings)} findings use a CNSA 2.0 algorithm at a CNSA 2.0 parameter "
        f"set. {needs_action} findings are broken, quantum-vulnerable, quantum-weakened or "
        "unknown and need migration or review.",
        "",
        "| Milestone | Deadline |",
        "|---|---|",
    ]
    out += [f"| {name} | {date} |" for name, date in DEADLINES]

    # Inventory: one row per distinct algorithm / parameter / risk.
    inventory: dict[tuple[str, str, bool, str], list[Finding]] = defaultdict(list)
    for f in findings:
        inventory[(_algorithm(f), f.quantum_risk.value, f.cnsa2_compliant, f.detector)].append(f)
    rank = {r.value: i for i, r in enumerate(RISK_ORDER)}
    out += [
        "",
        "## Inventory",
        "",
        "| Algorithm | Risk | CNSA 2.0 | Detector | Occurrences | Suggested replacement |",
        "|---|---|---|---|---:|---|",
    ]
    for (algo, risk, ok, det), group in sorted(
        inventory.items(), key=lambda kv: (rank[kv[0][1]], kv[0][0].lower(), kv[0][3])
    ):
        repl = group[0].classification.replacement
        out.append(
            f"| {_cell(algo)} | `{risk}` | {'yes' if ok else 'no'} | {det} | {len(group)} "
            f"| {_cell(repl)} |"
        )

    out += ["", "## Findings by risk class"]
    for risk in RISK_ORDER:
        group = [f for f in findings if f.quantum_risk is risk]
        if not group:
            continue
        out += [
            "",
            f"### `{risk.value}` ({len(group)})",
            "",
            "| Location | Algorithm | Detector | Evidence |",
            "|---|---|---|---|",
        ]
        out += [
            f"| `{_cell(_location(f))}` | {_cell(_algorithm(f))} | {f.detector} "
            f"| {_cell(f.evidence)} |"
            for f in group
        ]

    if linked:
        out += [
            "",
            "## Dynamically linked crypto libraries (DT_NEEDED)",
            "",
            "Reported separately: linking a library is not evidence that any particular "
            "algorithm is used. Imported APIs appear above as findings.",
            "",
            "| Binary | Library | Soname |",
            "|---|---|---|",
        ]
        out += [
            f"| `{_cell(f.location.path)}` | {_cell(f.crypto_asset.library)} "
            f"| `{_cell(f.crypto_asset.name)}` |"
            for f in linked
        ]

    if result.unresolved:
        out += [
            "",
            "## Needs review: crypto calls with an unresolved algorithm",
            "",
            "A recognised crypto API is called, but its algorithm is chosen at run time or "
            "outside this file. These are not counted as findings (ADR-0022).",
            "",
            "| Location | API | Evidence |",
            "|---|---|---|",
        ]
        out += [
            f"| `{_cell(u.path)}{':' + str(u.line) if u.line else ''}` | `{_cell(u.api)}` "
            f"| `{_cell(u.evidence)}` |"
            for u in result.unresolved
        ]

    if result.errors:
        out += ["", "## Scan errors", "", "| Detector | Path | Message |", "|---|---|---|"]
        out += [f"| {e.detector} | `{_cell(e.path)}` | {_cell(e.message)} |" for e in result.errors]
    out += [
        "",
        "---",
        "",
        "Classification comes from `algorithms.yaml` "
        f"(rules {result.rules_version}). Findings are not yet prioritised; "
        "`janus plan` (Phase 5) adds Mosca-based priorities.",
        "",
    ]
    return "\n".join(out)
