"""README benchmark block (scripts/benchmark.py): v2 headline with the static/dynamic split."""

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

SCRIPT = Path(__file__).parent.parent / "scripts" / "benchmark.py"


def _mod() -> ModuleType:
    spec = importlib.util.spec_from_file_location("benchmark_script", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _counts(tp: int, fp: int, fn: int) -> dict[str, Any]:
    p, r = tp / (tp + fp), tp / (tp + fn)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": 2 * p * r / (p + r)}


def _res(items: int, labels: int, **extra: Any) -> dict[str, Any]:
    return {
        "corpus": {"items": items, "labels": labels},
        "rules_version": "r", "janus_version": "v", "git_commit": "abc1234",
        "overall": _counts(60, 10, 40), "per_detector": {"source": _counts(60, 10, 40)},
        "per_risk_class": {"PQC_SAFE": _counts(1, 1, 1)},
        "key_size_accuracy": {"correct": 1, "total": 2, "accuracy": 0.5},
        "clean_file_false_positives": 0, "misses_total": 40, **extra,
    }  # fmt: skip


def test_v2_is_the_headline_with_the_split_next_to_it() -> None:
    m = _mod()
    split = {
        "static": {"tp": 50, "fn": 10, "recall": 50 / 60, "precision": None, "f1": None},
        "dynamic": {"tp": 10, "fn": 30, "recall": 0.25, "precision": None, "f1": None},
    }
    tags = {"constant": {"tp": 0, "fn": 24, "recall": 0.0, "precision": None, "f1": None}}
    v2 = _res(7, 209, per_resolution=split, per_tag=tags)
    block = m.readme_block(_res(6, 110), _res(7, 125), v2)
    assert "| `constant` | 0 | 24 | 0.0% |" in block
    v2 = block.index("Holdout v2 (headline)")
    v1 = block.index("Holdout v1: `benchmarks/holdout/`")
    dev = block.index("Dev set")
    assert v2 < v1 < dev
    head = block[v2:v1]
    assert "**Overall: precision 85.7%, recall 60.0%, F1 70.6%** (7 projects, 209 labels)" in head
    assert "| statically resolvable | 50 | 10 | 83.3% |" in head
    assert "| run-time-chosen (`dynamic`) | 10 | 30 | 25.0% |" in head
    assert head.index("statically resolvable") < head.index("| Scope |")  # split beside headline
    assert "planned" not in block  # v2 exists now; v1's caveat must not promise it


def test_v3_is_the_headline_with_the_baseline_beside_it() -> None:
    m = _mod()
    split = {
        "static": {"tp": 50, "fn": 10, "recall": 50 / 60, "precision": None, "f1": None},
        "dynamic": {"tp": 10, "fn": 30, "recall": 0.25, "precision": None, "f1": None},
    }
    v3 = _res(7, 191, per_resolution=split, per_tag={})
    v3["corpus"]["files"] = 39
    base = {
        "ref": "v0.9.0",
        "overall": _counts(20, 20, 80),
        "per_resolution": {
            "static": {"tp": 19, "fn": 41, "recall": 19 / 60},
            "dynamic": {"tp": 1, "fn": 39, "recall": 0.025},
        },
        "per_detector": {"source": _counts(20, 20, 80)},
    }
    dev2_before = _res(7, 209)
    dev2_before["overall"] = _counts(10, 10, 90)
    block = m.readme_block(
        _res(6, 110), _res(7, 125), _res(7, 209, per_resolution=split), v3, base, dev2_before
    )
    h3 = block.index("Holdout v3 (headline; scored for v0.10.0, now dev set 3")
    d2 = block.index("Dev set 2 (formerly holdout v2")
    v1 = block.index("Holdout v1 (now a dev set)")
    dev = block.index("Dev set: `benchmarks/corpus/`")
    assert h3 < d2 < v1 < dev
    head = block[h3:d2]
    assert "| Recall | 20.0% | 60.0% |" in head  # baseline | this release
    assert "| Precision | 50.0% | 85.7% |" in head
    assert "| TP / FP / FN | 20 / 20 / 80 | 60 / 10 / 40 |" in head
    assert "| run-time-chosen (`dynamic`) | 2.5% | 25.0% |" in head
    assert "Holdout v2 (headline)" not in block
    assert (
        "The Phase 9 fixes raised dev set 2 F1 from 16.7% to 70.6%, but holdout v3 F1 only "
        "from 28.6% to 70.6%: they generalised poorly"
    ) in head


def test_without_v2_the_v1_holdout_stays_the_headline() -> None:
    block = _mod().readme_block(_res(6, 110), _res(7, 125))
    assert "Held-out set (headline)" in block
    assert "Holdout v2" not in block


def test_metrics_block_is_generated_from_metrics_json_values() -> None:
    spec = importlib.util.spec_from_file_location("metrics_script", SCRIPT.parent / "metrics.py")
    assert spec is not None
    assert spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    block = m.readme_metrics_block(
        {
            "janus_version": "9.9.9",
            "git_commit": "abc1234",
            "python": "3.12.0",
            "tests": {"passed": 10, "failed": 0, "skipped": 2},
            "coverage_percent_branch_and_line": 95.5,
            "mutations": {"caught": 35, "total": 35},
            "rules": {"algorithm_entries": 69, "version": "2026.12.4"},
            "detector_data": {"source_api_rules": 192, "crypto_libraries": 58},
        }
    )
    assert block.startswith("<!-- metrics:start -->")
    assert block.endswith("<!-- metrics:end -->")
    assert "| Tests | 10 passed, 0 failed, 2 skipped" in block
    assert "| Line + branch coverage of `src/janus` | 95.5 % |" in block
    assert "| Mutation checks (`make mutation`) | 35 of 35 caught |" in block
