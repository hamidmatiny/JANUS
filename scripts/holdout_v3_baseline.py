"""Sealed holdout-v3 baseline (ADR-0020): score v3 ONCE with the code at tag v0.9.0.

    python scripts/holdout_v3_baseline.py [--ref v0.9.0]

1. Verifies the v3 files (fetch script, SHA-256).
2. Creates a git worktree of ``--ref`` in a temporary directory.
3. Runs that worktree's ``janus.benchmark.run_benchmark`` on this checkout's
   ``benchmarks/holdout-v3`` inside the worktree's own locked environment.
4. Writes ONLY totals to ``benchmarks/holdout-v3-baseline.json``: overall, the static/dynamic
   split and per detector. No per-label data is printed, stored or returned.

Refuses to run if the baseline file already exists (it is sealed: one score only).
"""

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
V3 = ROOT / "benchmarks" / "holdout-v3"
OUT = ROOT / "benchmarks" / "holdout-v3-baseline.json"

# Runs inside the worktree's environment; prints totals only.
_CHILD = """
import json, sys
from pathlib import Path
import janus
from janus.benchmark import run_benchmark
# the code under test must be the worktree's, not this checkout's
assert Path(janus.__file__).resolve().is_relative_to(Path(sys.argv[2]).resolve()), janus.__file__
res = run_benchmark(Path(sys.argv[1]))
KEYS = ('overall', 'per_resolution', 'per_detector')
out = {k: res[k] for k in KEYS}
out["corpus"] = {k: res["corpus"][k] for k in ("items", "labels", "files")}
out["rules_version"] = res["rules_version"]
out["janus_version"] = janus.__version__
print(json.dumps(out))
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ref", default="v0.9.0")
    args = ap.parse_args()
    if OUT.exists():
        print(f"{OUT.relative_to(ROOT)} exists: the baseline is sealed (scored once).")
        return 1
    fetch = [sys.executable, str(ROOT / "scripts" / "fetch_holdout_v2.py"), "--set", "holdout-v3"]
    if subprocess.run(fetch, check=False).returncode != 0:
        return 1
    with tempfile.TemporaryDirectory(prefix="janus-baseline-") as tmp:
        wt = Path(tmp) / "wt"
        subprocess.run(["git", "-C", str(ROOT), "worktree", "add", "--detach", str(wt), args.ref],
                       check=True, capture_output=True)  # fmt: skip
        try:
            rev = ["git", "-C", str(wt), "rev-parse", "--short", "HEAD"]
            commit = subprocess.run(rev, check=True, capture_output=True, text=True).stdout.strip()
            run = subprocess.run(
                ["uv", "run", "--project", str(wt), "--locked", "--no-dev", "python", "-c", _CHILD,
                 str(V3), str(wt)],
                cwd=wt, check=True, capture_output=True, text=True,
            )  # fmt: skip
            totals = json.loads(run.stdout.strip().splitlines()[-1])
        finally:
            subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force", str(wt)],
                           check=False, capture_output=True)  # fmt: skip
    doc = {
        "schema_version": 1,
        "set": "holdout-v3-baseline",
        "note": "Sealed baseline (ADR-0020): holdout v3 scored once with the code at "
        f"{args.ref}. Totals only; no per-label data.",
        "ref": args.ref,
        "git_commit": commit,
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        **totals,
    }
    OUT.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    o = totals["overall"]
    print(f"wrote {OUT.relative_to(ROOT)}: P {o['precision']} R {o['recall']} F1 {o['f1']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
