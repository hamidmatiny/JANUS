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
    block = m.readme_block(_res(6, 110), _res(7, 125), _res(7, 209, per_resolution=split))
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


def test_without_v2_the_v1_holdout_stays_the_headline() -> None:
    block = _mod().readme_block(_res(6, 110), _res(7, 125))
    assert "Held-out set (headline)" in block
    assert "Holdout v2" not in block
