"""Mutation check (CLAUDE.md quality bar): break the code on purpose, run the tests that
must catch it, always restore. Exit 0 only if every mutation is caught.

    make mutation        # or: uv run python scripts/mutation_check.py
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# (name, file, exact text to replace, replacement, tests that must fail)
M = [
    (
        "M1 worst-case rule disabled",
        "src/janus/risk/scoring.py",
        "strength_unknown = c.key_size is None and c.parameter_set is None",
        "strength_unknown = False",
        [
            "tests/test_risk_scoring.py::test_effective_risk",
            "tests/test_risk_scoring.py::test_missing_parameters_never_lower_priority",
        ],
    ),
    (
        "M2 risk term inverted",
        "src/janus/risk/scoring.py",
        "clamp(r * (w.risk",
        "clamp((1 - r) * (w.risk",
        [
            "tests/test_risk_scoring.py::test_worse_risk_class_never_lowers",
            "tests/test_risk_scoring.py::test_pinned_scores",
        ],
    ),
    (
        "M3 deadline pressure sign flipped",
        "src/janus/risk/scoring.py",
        "clamp(1.0 - months_remaining(as_of, deadline) / horizon_months)",
        "clamp(months_remaining(as_of, deadline) / horizon_months)",
        [
            "tests/test_risk_scoring.py::test_more_deadline_pressure_never_lowers",
            "tests/test_risk_scoring.py::test_documented_worked_examples",
        ],
    ),
    (
        "M4 Mosca made non-strict",
        "src/janus/risk/scoring.py",
        "return shelf_life_years + migration_years > years_to_crqc",
        "return shelf_life_years + migration_years >= years_to_crqc",
        ["tests/test_risk_scoring.py::test_mosca_is_strict_and_d_clamps"],
    ),
    (
        "M5 weight-sum check removed",
        "src/janus/risk/config.py",
        "        if abs(total - 1.0) > WEIGHT_TOLERANCE:",
        "        if False:",
        [
            "tests/test_risk_config.py::test_weights_must_sum_to_one",
            "tests/test_risk_config.py::test_invalid_risk_models_rejected",
        ],
    ),
    (
        "M6 R monotonicity check removed",
        "src/janus/risk/config.py",
        "        if any(a < b for a, b in pairwise(r)):",
        "        if False:",
        ["tests/test_risk_config.py::test_invalid_risk_models_rejected"],
    ),
    (
        "M7 migration coverage check removed",
        "src/janus/risk/migration.py",
        "covered = any(rule.id in m.ids for m in specific)",
        "covered = True",
        ["tests/test_risk_config.py::test_invalid_migration_maps_rejected"],
    ),
    (
        "M8 plan sorted ascending",
        "src/janus/risk/plan.py",
        "key=lambda i: (-i.priority, i.asset",
        "key=lambda i: (i.priority, i.asset",
        [
            "tests/test_plan.py::test_plan_items_grouping_and_ordering",
            "tests/test_plan.py::test_plan_on_corpus_matches_snapshot",
        ],
    ),
    (
        "M9 member order not normalised",
        "src/janus/risk/plan.py",
        "        members.sort(key=lambda m: m[0].id)\n",
        "",
        ["tests/test_plan.py::test_plan_is_deterministic_under_input_order"],
    ),
    (
        "M10 CNSA findings not skipped",
        "src/janus/risk/plan.py",
        "        if f.cnsa2_compliant:",
        "        if False:",
        ["tests/test_plan.py::test_plan_items_grouping_and_ordering"],
    ),
    (
        "M11 asset exposure ignored",
        "src/janus/risk/assets.py",
        "exposure = pick(spec.exposure if spec else None,",
        "exposure = pick(None,",
        ["tests/test_risk_config.py::test_resolve_with_and_without_asset_file"],
    ),
    (
        "M12 wall-clock read added to src",
        "src/janus/risk/scoring.py",
        "def clamp(value: float",
        "def _leak() -> object:\n    import datetime\n\n"
        "    return datetime.datetime.now()\n\n\ndef clamp(value: float",
        ["tests/test_plan.py::test_no_wall_clock_reads_in_src_except_cli"],
    ),
    (
        "M13 raw firmware scan parses ELF",
        "src/janus/detectors/firmware/detector.py",
        "obs = self.analyzer.observe(path.read_bytes(), rel, parse=False)",
        "obs = self.analyzer.observe(path.read_bytes(), rel, parse=True)",
        [
            "tests/test_detector_firmware.py::test_raw_scan_never_parses_elf_or_reports_linked_libraries"
        ],
    ),
    (
        "M14 CI digest drift",
        ".github/workflows/ci.yml",
        "unblob@sha256:b1c02f12",
        "unblob@sha256:00000000",
        ["tests/test_firmware_limits.py::test_ci_pins_the_same_unblob_image"],
    ),
    (
        "M15 additive formula restored",
        "src/janus/risk/scoring.py",
        "return 100.0 * clamp(r * (w.risk + w.exposure * e + w.hndl * h + w.deadline * d))",
        "return 100.0 * clamp(w.risk * r + w.exposure * e + w.hndl * h + w.deadline * d)",
        [
            "tests/test_risk_scoring.py::test_zero_risk_scores_zero_in_any_context",
            "tests/test_risk_scoring.py::test_each_risk_class_stays_in_its_band",
            "tests/test_risk_scoring.py::test_pinned_scores",
        ],
    ),
]


def main() -> int:
    ok = True
    for name, rel, old, new, tests in M:
        path = ROOT / rel
        orig = path.read_text(encoding="utf-8")
        if old not in orig:
            print(f"STALE   {name}: mutation target not found in {rel}")
            ok = False
            continue
        try:
            path.write_text(orig.replace(old, new, 1), encoding="utf-8")
            run = subprocess.run(
                [sys.executable, "-m", "pytest", "--no-cov", "-q", "-x", *tests],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            lines = [ln for ln in run.stdout.splitlines() if ln.strip()]
            caught = run.returncode != 0
            ok &= caught
            print(f"{'CAUGHT' if caught else 'MISSED'}  {name:38} -> {lines[-1] if lines else ''}")
        finally:
            path.write_text(orig, encoding="utf-8")
    print("ALL MUTATIONS CAUGHT" if ok else "SOME MUTATIONS MISSED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
