"""Fetch real-code benchmark files at their pinned commits and verify SHA-256 (ADR-0017).

python scripts/fetch_holdout_v2.py [--set holdout-v3]   # fetch + verify (refuses any mismatch)
python scripts/fetch_holdout_v2.py --pin [--set ...]    # first time only: record missing SHA-256s

Sets: holdout-v2 (dev2 since ADR-0006 amendment 2) and holdout-v3 (ADR-0020).
"""

import argparse
import hashlib
import re
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
V2 = ROOT / "benchmarks" / "holdout-v2"
V3 = ROOT / "benchmarks" / "holdout-v3"
SETS = ("holdout-v2", "holdout-v3")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PATH = re.compile(r"^(?!/)(?!.*\.\.)[A-Za-z0-9_./-]+$")
MAX_BYTES = 2_000_000


def _download(repo: str, commit: str, path: str) -> bytes:
    url = f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"
    with urllib.request.urlopen(url, timeout=60) as resp:
        data: bytes = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise SystemExit(f"{url}: larger than {MAX_BYTES} bytes")
    return data


KEEP = frozenset({"labels.yaml", "sources.yaml"})


def _remove_extraneous(item: Path, manifest: set[str]) -> None:
    """The scored tree must be exactly the pinned files (tool caches etc. are deleted)."""
    for p in sorted(item.rglob("*"), reverse=True):
        rel = p.relative_to(item).as_posix()
        if p.is_file() and rel not in manifest and rel not in KEEP:
            print(f"removing extraneous {item.name}/{rel}")
            p.unlink()
        elif p.is_dir() and not any(p.iterdir()):
            p.rmdir()


def fetch(pin: bool = False, name: str = "holdout-v2") -> int:
    bad = 0
    base = V3 if name == "holdout-v3" else V2
    for manifest in sorted(base.glob("*/sources.yaml")):
        raw = manifest.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        repo, commit = doc["repo"], doc["commit"]
        if not (_REPO.match(repo) and _COMMIT.match(commit)):
            raise SystemExit(f"{manifest}: repo/commit not pinned")
        changed = False
        for entry in doc["files"]:
            path = entry["path"]
            if not _PATH.match(path):
                raise SystemExit(f"{manifest}: unsafe path {path!r}")
            target = manifest.parent / path
            data = target.read_bytes() if target.is_file() else _download(repo, commit, path)
            digest = hashlib.sha256(data).hexdigest()
            if entry["sha256"] is None:
                if not pin:
                    raise SystemExit(f"{doc['item']}/{path}: no SHA-256 pinned (run --pin once)")
                entry["sha256"], changed = digest, True
            elif digest != entry["sha256"]:
                print(f"MISMATCH {doc['item']}/{path}: {digest} != {entry['sha256']}")
                bad += 1
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        _remove_extraneous(manifest.parent, {e["path"] for e in doc["files"]})
        if changed:
            header = raw.split("\n", 1)[0] + "\n"
            manifest.write_text(header + yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        print(f"{doc['item']:20} {len(doc['files']):3} files  {repo}@{commit[:12]}")
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pin", action="store_true")
    ap.add_argument("--set", choices=SETS, default="holdout-v2")
    args = ap.parse_args()
    sys.exit(fetch(args.pin, args.set))
