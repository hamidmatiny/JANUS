"""Regenerate metrics/metrics.json from real runs. The README may only cite numbers from here.

Collects: test counts, coverage, rules version/entry counts, detector data sizes and the
benchmark summaries (it runs scripts/benchmark.py for the dev set and the held-out set).
`make metrics` is a phase-boundary command: it scores the holdout (ADR-0006 amendment 1).
The lab summary is read from lab/results.json (machine-specific; regenerate with
`make lab-bench` on the machine it describes; never re-run here).
"""

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from janus import __version__
from janus.core.rules import load_ruleset
from janus.detectors.deps.detector import load_catalog
from janus.detectors.source.rules import load_source_rules

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
OUT = ROOT / "metrics" / "metrics.json"
README = ROOT / "README.md"
MSTART, MEND = "<!-- metrics:start -->", "<!-- metrics:end -->"
BENCHMARK = ROOT / "benchmarks" / "results.json"
HOLDOUT = ROOT / "benchmarks" / "holdout-results.json"
HOLDOUT_V2 = ROOT / "benchmarks" / "holdout-v2-results.json"
HOLDOUT_V3 = ROOT / "benchmarks" / "holdout-v3-results.json"
HOLDOUT_V3_BASELINE = ROOT / "benchmarks" / "holdout-v3-baseline.json"
LAB = ROOT / "lab" / "results.json"


def _git_commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip() or None


def _run_tests() -> tuple[dict[str, int], float]:
    BUILD.mkdir(exist_ok=True)
    junit, cov = BUILD / "junit.xml", BUILD / "coverage.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            f"--junitxml={junit}",
            f"--cov-report=json:{cov}",
        ],
        cwd=ROOT,
        check=False,
    )
    root = ET.parse(junit).getroot()  # noqa: S314 - file we just generated locally
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    if suite is None:
        raise SystemExit("no testsuite element in junit output")
    total = int(suite.get("tests", 0))
    failed = int(suite.get("failures", 0)) + int(suite.get("errors", 0))
    skipped = int(suite.get("skipped", 0))
    tests = {
        "total": total,
        "passed": total - failed - skipped,
        "failed": failed,
        "skipped": skipped,
        "pytest_exit_code": proc.returncode,
    }
    coverage = json.loads(cov.read_text())["totals"]
    return tests, round(float(coverage["percent_covered"]), 2)


def _summary(path: Path) -> dict[str, object]:
    res = json.loads(path.read_text(encoding="utf-8"))
    return {
        "source": str(path.relative_to(ROOT)),
        "corpus": res["corpus"],
        "overall": res["overall"],
        "per_detector": res["per_detector"],
        "per_resolution": res.get("per_resolution"),
        "key_size_accuracy": res["key_size_accuracy"],
        "clean_file_false_positives": res["clean_file_false_positives"],
        "misses": res.get("misses_total", len(res.get("misses", []))),
    }


def _run_benchmark() -> dict[str, object]:
    subprocess.run([sys.executable, "scripts/benchmark.py"], cwd=ROOT, check=True)
    subprocess.run([sys.executable, "scripts/benchmark.py", "--holdout"], cwd=ROOT, check=True)
    subprocess.run(
        [sys.executable, "scripts/benchmark.py", "--set", "holdout-v2"], cwd=ROOT, check=True
    )
    subprocess.run(
        [sys.executable, "scripts/benchmark.py", "--set", "holdout-v3"], cwd=ROOT, check=True
    )
    baseline = json.loads(HOLDOUT_V3_BASELINE.read_text(encoding="utf-8"))
    return {
        "holdout_v3": _summary(HOLDOUT_V3),
        "holdout_v3_baseline": {
            k: baseline[k] for k in ("ref", "overall", "per_resolution", "per_detector")
        },
        "holdout_v2": _summary(HOLDOUT_V2),
        "holdout": _summary(HOLDOUT),
        "dev": _summary(BENCHMARK),
    }


def _lab_summary() -> dict[str, object] | None:
    if not LAB.is_file():
        return None
    res = json.loads(LAB.read_text(encoding="utf-8"))
    return {
        "source": "lab/results.json",
        "generated_at": res["generated_at"],
        "hardware": res["hardware"],
        "openssl": res["measurements"][0]["openssl"],
        "operations": len(res["measurements"]),
    }


def _run_mutations() -> dict[str, int]:
    """`make mutation`: every mutation must be CAUGHT (lab mutations need Docker)."""
    run = subprocess.run(
        [sys.executable, "scripts/mutation_check.py"], cwd=ROOT, capture_output=True, text=True
    )
    lines = run.stdout.splitlines()
    caught = sum(ln.startswith("CAUGHT") for ln in lines)
    total = sum(ln.startswith(("CAUGHT", "MISSED", "STALE")) for ln in lines)
    return {"caught": caught, "total": total, "exit_code": run.returncode}


def readme_metrics_block(m: dict[str, Any]) -> str:
    t, mu = m["tests"], m["mutations"]
    rows = [
        ("Tests", f"{t['passed']} passed, {t['failed']} failed, {t['skipped']} skipped "
                  "(Docker/TLS/lab tests run in their CI jobs)"),
        ("Line + branch coverage of `src/janus`", f"{m['coverage_percent_branch_and_line']} %"),
        ("Mutation checks (`make mutation`)", f"{mu['caught']} of {mu['total']} caught"),
        ("Algorithm rules (`algorithms.yaml`)",
         f"{m['rules']['algorithm_entries']} entries, policy {m['rules']['version']}"),
        ("Source API rules / crypto libraries recognised",
         f"{m['detector_data']['source_api_rules']} / {m['detector_data']['crypto_libraries']}"),
    ]  # fmt: skip
    return "\n".join(
        [
            MSTART,
            f"Generated by `make metrics` (JANUS {m['janus_version']}, commit {m['git_commit']}, "
            f"Python {m['python']}); do not edit by hand.",
            "",
            "| Metric | Value |",
            "|---|---|",
            *(f"| {k} | {v} |" for k, v in rows),
            MEND,
        ]
    )


def _update_readme(m: dict[str, Any]) -> None:
    text = README.read_text(encoding="utf-8")
    if MSTART in text and MEND in text:
        before, rest = text.split(MSTART, 1)
        _, after = rest.split(MEND, 1)
        README.write_text(before + readme_metrics_block(m) + after, encoding="utf-8")


def main() -> int:
    benchmark = _run_benchmark()
    tests, coverage = _run_tests()
    rules = load_ruleset()
    metrics = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "git_commit": _git_commit(),
        "janus_version": __version__,
        "python": sys.version.split()[0],
        "tests": tests,
        "coverage_percent_branch_and_line": coverage,
        "rules": {"version": rules.version, "algorithm_entries": len(rules.algorithms)},
        "detector_data": {
            "source_api_rules": load_source_rules().rule_count(),
            "crypto_libraries": len(load_catalog().libraries),
        },
        "benchmark": benchmark,
        "lab": _lab_summary(),
        "mutations": _run_mutations(),
    }
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    _update_readme(metrics)
    print(json.dumps(metrics, indent=2))
    ok = tests["pytest_exit_code"] == 0 and metrics["mutations"]["exit_code"] == 0
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
