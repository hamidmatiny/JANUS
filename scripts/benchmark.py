"""Score JANUS on a labelled corpus (ADR-0006 and its Amendment 1).

    python scripts/benchmark.py            # dev set  -> benchmarks/results.json (full detail)
    python scripts/benchmark.py --holdout  # held-out -> benchmarks/holdout-results.json
                                           #             (aggregates only, phase boundaries only)
    python scripts/benchmark.py --set holdout-v2  # dev2: real open-source code (ADR-0017)
    python scripts/benchmark.py --set holdout-v3  # headline (ADR-0020/0021): aggregates only;
                                           #             files fetched + SHA-verified first

Both runs rewrite the README block between the benchmark markers from whichever results files
exist, so the README never carries hand-typed numbers.
"""

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from janus import __version__
from janus.benchmark import run_benchmark
from janus.detectors.firmware.safe_extract import ExtractionLimits

ROOT = Path(__file__).resolve().parent.parent
SETS = {
    "dev": (ROOT / "benchmarks" / "corpus", ROOT / "benchmarks" / "results.json"),
    "holdout": (ROOT / "benchmarks" / "holdout", ROOT / "benchmarks" / "holdout-results.json"),
    "holdout-v2": (
        ROOT / "benchmarks" / "holdout-v2",
        ROOT / "benchmarks" / "holdout-v2-results.json",
    ),
    "holdout-v3": (
        ROOT / "benchmarks" / "holdout-v3",
        ROOT / "benchmarks" / "holdout-v3-results.json",
    ),
}
BASELINE_V3 = ROOT / "benchmarks" / "holdout-v3-baseline.json"
ROUND_START = "v0.9.0"  # tag the Phase 9 accuracy round started from (ADR-0020)
REAL_CODE = ("holdout-v2", "holdout-v3")  # fetched and SHA-verified before scoring
HELD_OUT = ("holdout", "holdout-v2", "holdout-v3")
# Label-level detail is withheld for the holdout so it cannot guide fixes (ADR-0006 am. 1).
HOLDOUT_CAVEAT = (
    "Holdout v1 was written by the same author as the fixes, after the fix list was known; "
    "treat it as optimistic."
)
HOLDOUT_V2_CAVEAT = (
    "Holdout v2 is 7 permissively licensed open-source projects pinned by commit (ADR-0017); "
    "the code is real, but the labels were written by the JANUS author from the code and "
    "`algorithms.yaml`. The user checked a seeded random sample of 20 labels before scoring "
    "(17 approved; the 3 issues were fixed in a separate commit, before any JANUS run). It is "
    "a small sample of the ecosystem, not a census. Run-time-chosen labels are call sites "
    "whose algorithm is not named there (e.g. `Signature.getInstance(algorithm)`); precision "
    "is only defined overall and per detector, because a false positive matches no label."
)
HOLDOUT_V3_CAVEAT = (
    "Holdout v3 is 7 permissively licensed open-source projects, none a v2 project or a v2 "
    "direct dependency, pinned by commit (ADR-0021). Labels were written by the JANUS author "
    "from the code and `algorithms.yaml` and committed before any JANUS run; the user reviewed "
    "two seeded random samples of 20 labels, and the fixes were committed before any run. "
    "The baseline is v3 scored once with the code at tag v0.9.0 (sealed, totals only); the "
    "release column is v3 scored once with this code. Candidate findings (a finite set of "
    "possible algorithms, ADR-0022) count as findings: a wrong candidate is a false positive."
)
HOLDOUT_WITHHELD = ("misses", "false_positives", "risk_mismatches", "label_policy_drift")
README = ROOT / "README.md"
START, END = "<!-- benchmark:start -->", "<!-- benchmark:end -->"


def _git_commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True,
            check=True,
        )  # fmt: skip
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip() or None


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _row(name: str, m: dict[str, Any]) -> str:
    return (
        f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | {_pct(m['precision'])} "
        f"| {_pct(m['recall'])} | {_pct(m['f1'])} |"
    )


def _section(title: str, res: dict[str, Any]) -> list[str]:
    c, ks = res["corpus"], res["key_size_accuracy"]
    head = [
        "| Scope | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    misses = res.get("misses_total", len(res.get("misses", [])))
    return [
        f"#### {title}",
        "",
        f"{c['items']} items, {c['labels']} labels; rules {res['rules_version']}, "
        f"JANUS {res['janus_version']}, commit {res['git_commit']}.",
        "",
        *head,
        _row("**overall**", res["overall"]),
        *(_row(f"detector `{k}`", v) for k, v in res["per_detector"].items()),
        "",
        *head,
        *(_row(f"`{k}`", v) for k, v in res["per_risk_class"].items()),
        "",
        f"Key-size accuracy on matched labels: {ks['correct']}/{ks['total']} "
        f"({_pct(ks['accuracy'])}). False positives in no-crypto files: "
        f"{res['clean_file_false_positives']}. Misses: {misses}.",
        "",
    ]


def _split(res: dict[str, Any]) -> list[str]:
    rows = ["| Labels | TP | FN | Recall |", "|---|---:|---:|---:|"]
    names = {"static": "statically resolvable", "dynamic": "run-time-chosen (`dynamic`)"}
    for key in ("static", "dynamic"):
        m = res["per_resolution"][key]
        rows.append(f"| {names[key]} | {m['tp']} | {m['fn']} | {_pct(m['recall'])} |")
    return rows


def _vs(before: dict[str, Any] | None, after: dict[str, Any], key: str) -> str:
    b = _pct(before.get(key)) if before else "n/a"
    return f"{b} | {_pct(after.get(key))}"


def _at_ref(path: Path, ref: str) -> dict[str, Any] | None:
    """A results file as committed at ``ref`` (the release the round started from)."""
    try:
        out = subprocess.run(
            ["git", "show", f"{ref}:{path.relative_to(ROOT).as_posix()}"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )  # fmt: skip
    except (OSError, subprocess.CalledProcessError):
        return None
    doc: dict[str, Any] = json.loads(out.stdout)
    return doc


def _generalisation(
    base: dict[str, Any] | None,
    res: dict[str, Any],
    dev2_before: dict[str, Any] | None,
    dev2_after: dict[str, Any] | None,
) -> list[str]:
    """One generated sentence comparing the round's effect on dev2 and on v3."""
    if not (base and dev2_before and dev2_after):
        return []
    return [
        f"The Phase 9 fixes raised dev set 2 F1 from {_pct(dev2_before['overall']['f1'])} "
        f"to {_pct(dev2_after['overall']['f1'])}, but holdout v3 F1 only from "
        f"{_pct(base['overall']['f1'])} to {_pct(res['overall']['f1'])}: they generalised "
        "poorly to unseen code (they were largely Go- and JavaScript-specific).",
        "",
    ]


def _v3_section(
    res: dict[str, Any],
    base: dict[str, Any] | None,
    dev2_before: dict[str, Any] | None = None,
    dev2_after: dict[str, Any] | None = None,
) -> list[str]:
    o, c = res["overall"], res["corpus"]
    bo = base["overall"] if base else None
    rows = [
        "#### Holdout v3 (headline; scored for v0.10.0, now dev set 3 per ADR-0006 am. 3): "
        "real open-source code, `benchmarks/holdout-v3/`",
        "",
        f"{c['items']} projects, {c['labels']} labels, {c['files']} files. "
        "Baseline = the same set scored with the v0.9.0 code (sealed, `holdout-v3-baseline.json`).",
        "",
        "| | v0.9.0 baseline | this release |",
        "|---|---:|---:|",
        f"| Precision | {_vs(bo, o, 'precision')} |",
        f"| Recall | {_vs(bo, o, 'recall')} |",
        f"| F1 | {_vs(bo, o, 'f1')} |",
        "| TP / FP / FN | "
        + (f"{bo['tp']} / {bo['fp']} / {bo['fn']}" if bo else "n/a")
        + f" | {o['tp']} / {o['fp']} / {o['fn']} |",
        "",
        *_generalisation(base, res, dev2_before, dev2_after),
        "Recall by how the algorithm is chosen:",
        "",
        "| Labels | v0.9.0 baseline | this release |",
        "|---|---:|---:|",
    ]
    names = {"static": "statically resolvable", "dynamic": "run-time-chosen (`dynamic`)"}
    for key in ("static", "dynamic"):
        b = base["per_resolution"][key] if base else None
        rows.append(f"| {names[key]} | {_vs(b, res['per_resolution'][key], 'recall')} |")
    rows += ["", "| Detector | Precision (base / now) | Recall (base / now) |", "|---|---:|---:|"]
    for det, m in sorted(res["per_detector"].items()):
        b = base["per_detector"].get(det) if base else None
        rows.append(
            f"| {det} | {_vs(b, m, 'precision').replace(' | ', ' / ')} "
            f"| {_vs(b, m, 'recall').replace(' | ', ' / ')} |"
        )
    rows += [
        "",
        "Recall by hard-case tag, this release (labels can carry several tags):",
        "",
        "| Tag | TP | FN | Recall |",
        "|---|---:|---:|---:|",
        *(
            f"| `{k}` | {v['tp']} | {v['fn']} | {_pct(v['recall'])} |"
            for k, v in sorted(res.get("per_tag", {}).items())
        ),
        "",
        f"Clean-file false positives: {res['clean_file_false_positives']}.",
        "",
        HOLDOUT_V3_CAVEAT,
        "",
    ]
    return rows


def _v2_section(res: dict[str, Any], headline: bool = True) -> list[str]:
    o, c = res["overall"], res["corpus"]
    title = (
        "#### Holdout v2 (headline): real open-source code, `benchmarks/holdout-v2/`"
        if headline
        else "#### Dev set 2 (formerly holdout v2; its misses guided Phase 9), "
        "`benchmarks/holdout-v2/`"
    )
    return [
        title,
        "",
        f"**Overall: precision {_pct(o['precision'])}, recall {_pct(o['recall'])}, "
        f"F1 {_pct(o['f1'])}** ({c['items']} projects, {c['labels']} labels). Split by how "
        "the algorithm is chosen:",
        "",
        *_split(res),
        "",
        "Recall by hard-case tag (labels can carry several tags):",
        "",
        "| Tag | TP | FN | Recall |",
        "|---|---:|---:|---:|",
        *(
            f"| `{k}` | {v['tp']} | {v['fn']} | {_pct(v['recall'])} |"
            for k, v in sorted(res.get("per_tag", {}).items())
        ),
        "",
        *_section("Holdout v2 detail", res)[2:],
        HOLDOUT_V2_CAVEAT if headline else "Dev set: optimistic once its misses guide fixes.",
        "",
    ]


def readme_block(
    holdout: dict[str, Any] | None,
    dev: dict[str, Any] | None,
    holdout_v2: dict[str, Any] | None = None,
    holdout_v3: dict[str, Any] | None = None,
    baseline_v3: dict[str, Any] | None = None,
    dev2_before: dict[str, Any] | None = None,
) -> str:
    lines = [START, "Generated by `make holdout` / `make benchmark`; do not edit by hand.", ""]
    if holdout_v3 is not None:
        lines += _v3_section(holdout_v3, baseline_v3, dev2_before, holdout_v2)
    if holdout_v2 is not None:
        lines += _v2_section(holdout_v2, headline=holdout_v3 is None)
    if holdout is not None:
        if holdout_v3 is not None:
            title = "Holdout v1 (now a dev set): `benchmarks/holdout/`"
        else:
            title = "Holdout v1: `benchmarks/holdout/`" if holdout_v2 else "Held-out set (headline)"
        lines += _section(title, holdout)
        lines += [HOLDOUT_CAVEAT, ""]
    if dev is not None:
        lines += _section(
            "Dev set: `benchmarks/corpus/` (its misses guide fixes, so it is optimistic)", dev
        )
    return "\n".join([*lines, END])


def _load(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def update_readme() -> None:
    text = README.read_text(encoding="utf-8")
    if START not in text or END not in text:
        return
    before, rest = text.split(START, 1)
    _, after = rest.split(END, 1)
    block = readme_block(
        _load(SETS["holdout"][1]),
        _load(SETS["dev"][1]),
        _load(SETS["holdout-v2"][1]),
        _load(SETS["holdout-v3"][1]),
        _load(BASELINE_V3),
        _at_ref(SETS["holdout-v2"][1], ROUND_START),
    )
    README.write_text(before + block + after, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--holdout", action="store_true", help="score the held-out set (v1)")
    parser.add_argument("--set", choices=sorted(SETS), help="score this set")
    args = parser.parse_args(argv)
    name = args.set or ("holdout" if args.holdout else "dev")
    if name in REAL_CODE:
        fetch = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "fetch_holdout_v2.py"), "--set", name]
        )
        if fetch.returncode != 0:
            return fetch.returncode  # never score unverified third-party files
    corpus, out = SETS[name]
    # Firmware items are unpacked in the sandbox (ADR-0009); binary items need `make binaries`.
    res = run_benchmark(corpus, extract_firmware=ExtractionLimits())
    doc: dict[str, Any] = {
        "set": name,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "git_commit": _git_commit(),
        "janus_version": __version__,
        **res,
    }
    if name in HELD_OUT:
        doc["misses_total"] = len(doc["misses"])
        doc["label_policy_drift_total"] = len(doc["label_policy_drift"])
        doc["scan_errors"] = len(doc["scan_errors"])
        for key in HOLDOUT_WITHHELD:
            doc.pop(key)
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    update_readme()
    print(json.dumps({k: doc[k] for k in ("set", "corpus", "overall", "per_detector")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
