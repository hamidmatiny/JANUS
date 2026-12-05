"""Seeded random sample of real-code holdout labels for independent review (ADR-0017).

    python scripts/holdout_v2_sample.py [--set holdout-v3] [--n 20] [--seed 20261205]

Prints file, line(s), the code on those lines (from the fetched, SHA-verified files) and the
label. The seed and n are recorded with the review so the sample can be redrawn exactly.
"""

import argparse
import random
from pathlib import Path

from janus.benchmark import load_labels

BENCH = Path(__file__).resolve().parent.parent / "benchmarks"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--set", choices=("holdout-v2", "holdout-v3"), default="holdout-v2")
    args = ap.parse_args()
    base = BENCH / args.set
    pool = [
        (p.parent.name, lb)
        for p in sorted(base.glob("*/labels.yaml"))
        for lb in load_labels(p).labels
    ]
    rng = random.Random(args.seed)  # noqa: S311 - reproducible sampling, not cryptography
    pick = sorted(rng.sample(range(len(pool)), args.n))
    print(f"{args.set}: seed {args.seed}, {args.n} of {len(pool)} labels\n")
    for i, idx in enumerate(pick, 1):
        item, lb = pool[idx]
        lines = (base / item / lb.file).read_text(encoding="utf-8").splitlines()
        what = lb.rule_id or lb.name or f"package {lb.package}"
        fields = (
            ("key_size", lb.key_size),
            ("parameter_set", lb.parameter_set),
            ("usage", lb.usage),
            ("risk", lb.risk),
        )
        extra = ", ".join(f"{k}={v}" for k, v in fields if v)
        print(f"{i:2}. {lb.id}  {item}/{lb.file}:{','.join(map(str, sorted(lb.lines or [])))}")
        for ln in sorted(lb.lines or []):
            print(f"      {ln:4} | {lines[ln - 1].strip()[:110]}")
        print(
            f"      label: {what}"
            + (f" ({extra})" if extra else "")
            + (f"  tags={lb.tags}" if lb.tags else "")
            + (f"\n      note: {lb.note}" if lb.note else "")
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
