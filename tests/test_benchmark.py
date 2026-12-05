"""Benchmark scorer tests (ADR-0006) on synthetic corpora with known answers.

The real dev corpus and holdout are only checked for label integrity here (never scanned);
their scores live in benchmarks/*results.json and are never asserted by tests.
"""

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from janus.benchmark import Counts, Label, LabelFile, load_labels, match, run_benchmark
from janus.core.classifier import default_classifier
from janus.core.models import Primitive

BENCH = Path(__file__).parent.parent / "benchmarks"
ROOT = BENCH.parent
CORPUS = BENCH / "corpus"
HOLDOUT = BENCH / "holdout"
MANIFEST = {
    line.split()[1].rsplit("/", 1)[-1]
    for line in (BENCH / "binaries" / "manifest.sha256").read_text(encoding="utf-8").splitlines()
}

PY = """\
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa

def make(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)

def legacy():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)

def digest(b):
    return hashlib.md5(b).hexdigest()
"""


def _label(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"detector": "source", "file": "app.py"}
    return {**base, **kw}


def _item(root: Path, name: str, files: dict[str, str], labels: list[dict[str, Any]],
          clean: list[str] | None = None) -> Path:  # fmt: skip
    d = root / name
    for rel, text in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text, encoding="utf-8")
    doc = {
        "schema_version": 1,
        "item": name,
        "policy_version": default_classifier().rules_version,
        "description": "synthetic",
        "clean_files": clean or [],
        "labels": [{"id": f"{name}-{i}", **lb} for i, lb in enumerate(labels, 1)],
    }
    (d / "labels.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    return d


def test_scores_known_corpus(tmp_path: Path) -> None:
    _item(
        tmp_path,
        "a",
        {
            "app.py": PY,
            "clean.py": "import hashlib\nhashlib.sha1(b'x')\n",
            "requirements.txt": "rsa==4.9\nrequests==2.0\n",
        },
        [
            # cross-function: detected, key size unresolved (still QUANTUM_VULNERABLE)
            _label(line=5, rule_id="rsa", key_size=4096, risk="QUANTUM_VULNERABLE"),
            _label(line=8, rule_id="rsa", key_size=1024, risk="BROKEN_CLASSICAL"),
            _label(line=11, rule_id="md5", risk="BROKEN_CLASSICAL"),
            _label(line=11, name="pbkdf2", risk="UNKNOWN", tags=["no-rule"]),  # never found
            {"detector": "deps", "file": "requirements.txt", "line": 1, "package": "rsa"},
        ],
        clean=["clean.py"],
    )
    res = run_benchmark(tmp_path)
    assert res["corpus"] == {
        "path": tmp_path.name,
        "items": 1,
        "labels": 5,
        "files": 3,
        "label_policy_versions": [default_classifier().rules_version],
    }
    src = res["per_detector"]["source"]
    assert (src["tp"], src["fp"], src["fn"]) == (3, 1, 1)  # FP = sha1 in the clean file
    assert res["per_detector"]["deps"] == {
        "tp": 1, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0,
    }  # fmt: skip
    assert res["overall"]["tp"] == 4
    assert res["clean_file_false_positives"] == 1
    assert [m["expected"] for m in res["misses"]] == ["pbkdf2"]
    assert res["misses"][0]["reason"] == "not detected"
    assert res["per_tag"]["no-rule"]["recall"] == 0.0
    assert res["key_size_accuracy"] == {"correct": 1, "total": 2, "accuracy": 0.5}
    assert res["risk_mismatches"] == []
    risk = res["per_risk_class"]
    assert (risk["BROKEN_CLASSICAL"]["tp"], risk["BROKEN_CLASSICAL"]["fp"]) == (2, 1)
    assert (risk["QUANTUM_VULNERABLE"]["tp"], risk["UNKNOWN"]["fn"]) == (1, 1)
    assert res["label_policy_drift"] == []
    assert res["items"]["a"]["labels"] == 5


def test_risk_mismatch_counts_fp_and_fn_per_class(tmp_path: Path) -> None:
    # The true key is 1024 bits (BROKEN); JANUS cannot resolve `bits` -> QUANTUM_VULNERABLE.
    _item(tmp_path, "m", {"app.py": PY}, [
        _label(line=5, rule_id="rsa", key_size=1024, risk="BROKEN_CLASSICAL"),
    ])  # fmt: skip
    res = run_benchmark(tmp_path)
    mismatch = res["risk_mismatches"][0]
    assert (mismatch["risk"], mismatch["got_risk"]) == ("BROKEN_CLASSICAL", "QUANTUM_VULNERABLE")
    assert res["per_risk_class"]["BROKEN_CLASSICAL"]["fn"] == 1
    assert res["per_risk_class"]["QUANTUM_VULNERABLE"]["fp"] == 1
    assert res["per_detector"]["source"]["tp"] == 1  # still a detection


def test_wrong_rule_on_right_line_is_fp_plus_fn(tmp_path: Path) -> None:
    _item(tmp_path, "b", {"app.py": PY}, [_label(line=11, rule_id="sha1", risk="BROKEN_CLASSICAL")])
    res = run_benchmark(tmp_path)
    assert res["misses"][0]["reason"] == "detected as md5"
    assert res["per_detector"]["source"]["fp"] == 3  # md5 + both rsa lines unlabelled


def test_policy_drift_is_reported(tmp_path: Path) -> None:
    _item(tmp_path, "c", {"app.py": PY}, [_label(line=11, rule_id="md5", risk="PQC_SAFE")])
    drift = run_benchmark(tmp_path)["label_policy_drift"]
    assert [(d["label"], d["policy_risk"]) for d in drift] == [("c-1", "BROKEN_CLASSICAL")]


def test_counts_handle_zero_denominators() -> None:
    assert Counts().as_dict() == {
        "tp": 0, "fp": 0, "fn": 0, "precision": None, "recall": None, "f1": None,
    }  # fmt: skip
    assert Counts(tp=0, fp=2, fn=1).as_dict()["f1"] is None
    assert Counts(tp=1, fp=1, fn=0).as_dict()["precision"] == 0.5


def test_matching_prefers_exact_key_size() -> None:
    from janus.benchmark import Prediction

    labels = [
        Label(id="l1", detector="source", file="f", line=1, rule_id="rsa", key_size=2048,
              risk="QUANTUM_VULNERABLE"),
        Label(id="l2", detector="source", file="f", line=1, rule_id="rsa", key_size=1024,
              risk="BROKEN_CLASSICAL"),
    ]  # fmt: skip
    preds = [
        Prediction(0, "source", "f", 1, "rsa", "rsa", 1024, None, None),
        Prediction(1, "source", "f", 1, "rsa", "rsa", 2048, None, None),
    ]
    pairs = match(labels, preds)
    assert (pairs["l1"].index, pairs["l2"].index) == (1, 0)


@pytest.mark.parametrize(
    ("label", "message"),
    [
        ({"detector": "deps", "file": "f"}, "need 'package'"),
        ({"detector": "source", "file": "f", "risk": "UNKNOWN"}, "exactly one"),
        ({"detector": "source", "file": "f", "rule_id": "x", "name": "y", "risk": "UNKNOWN"},
         "exactly one"),
        ({"detector": "source", "file": "f", "rule_id": "md5"}, "need 'risk'"),
    ],
)  # fmt: skip
def test_label_validation(label: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Label.model_validate({"id": "x", **label})


def test_duplicate_label_ids_rejected() -> None:
    lb = {"id": "dup", "detector": "deps", "file": "f", "package": "p"}
    with pytest.raises(ValidationError, match="duplicate label ids"):
        LabelFile.model_validate(
            {"schema_version": 1, "item": "i", "policy_version": "v", "description": "d",
             "labels": [lb, lb]}
        )  # fmt: skip


# ------------------------------------------------------------------ real corpus integrity


@pytest.mark.parametrize("root", [CORPUS, HOLDOUT], ids=["dev", "holdout"])
def test_real_corpus_labels_are_well_formed(root: Path) -> None:
    files = sorted(root.glob("*/labels.yaml"))
    assert len(files) >= 6
    clf = default_classifier()
    for path in files:
        doc = load_labels(path)
        assert doc.item == path.parent.name
        for clean in doc.clean_files:
            if clean.startswith("artifacts/"):
                assert Path(clean).name in MANIFEST, clean
            else:
                assert (path.parent / clean).is_file(), clean
        for lb in doc.labels:
            target = path.parent / lb.file
            if lb.file.startswith("artifacts/"):
                # built reproducibly, gitignored: must be in the committed SHA-256 manifest
                assert target.name in MANIFEST, (lb.id, lb.file)
            else:
                assert target.is_file(), (lb.id, lb.file)
                n_lines = len(target.read_text(encoding="utf-8").splitlines())
                assert all(1 <= ln <= n_lines for ln in (lb.lines or ())), lb.id
            if lb.kind == "linked-library":
                continue
            if lb.detector == "deps":
                assert lb.package in target.read_text(encoding="utf-8"), lb.id
                continue
            if lb.rule_id is None and lb.name is None:  # pragma: no cover - validator guards
                continue
            c = clf.classify(
                lb.rule_id or lb.name,
                key_size=lb.key_size,
                parameter_set=lb.parameter_set,
                usage=Primitive(lb.usage) if lb.usage else None,
            )
            assert (c.rule_id, c.quantum_risk) == (lb.rule_id, lb.risk), lb.id


def _texts(root: Path) -> set[bytes]:
    return {p.read_bytes() for p in root.rglob("*") if p.is_file() and p.name != "labels.yaml"}


def test_corpora_are_independent_of_fixtures_and_each_other() -> None:
    fixtures = _texts(Path(__file__).parent / "fixtures")
    dev, holdout = _texts(CORPUS), _texts(HOLDOUT)
    assert dev
    assert holdout
    assert not dev & fixtures
    assert not holdout & (fixtures | dev)


def test_holdout_has_enough_labels_and_the_hard_case_tags() -> None:
    labels = [lb for p in HOLDOUT.glob("*/labels.yaml") for lb in load_labels(p).labels]
    assert len(labels) >= 60
    tags = {t for lb in labels for t in lb.tags}
    assert {"cross-function", "wrapper", "alias", "constant", "mixed-config", "no-rule"} <= tags
    assert all(load_labels(p).clean_files for p in HOLDOUT.glob("*/labels.yaml"))


def test_binary_labels_cover_the_requested_build_variety() -> None:
    tags = {
        t
        for p in (CORPUS / "bin-dev" / "labels.yaml", HOLDOUT / "bin-holdout" / "labels.yaml")
        for lb in load_labels(p).labels
        for t in lb.tags
    }
    assert {"O0", "O2", "Os", "static", "dynamic", "stripped"} <= tags
    holdout_files = {lb.file for lb in load_labels(HOLDOUT / "bin-holdout" / "labels.yaml").labels}
    dev_files = {lb.file for lb in load_labels(CORPUS / "bin-dev" / "labels.yaml").labels}
    assert not holdout_files & dev_files  # different programs/artifacts


# ------------------------------------------------------------------ holdout v2 (ADR-0017)

HOLDOUT_V2 = BENCH / "holdout-v2"
HOLDOUT_V3 = BENCH / "holdout-v3"
_PERMISSIVE = {"MIT", "BSD-3-Clause", "Apache-2.0"}
# real-code sets (ADR-0017 rules): directory, the ADR listing their pins
REAL_SETS = {
    "holdout-v2": (HOLDOUT_V2, "0017-holdout-v2-real-code.md"),
    "holdout-v3": (HOLDOUT_V3, "0021-holdout-v3-real-code.md"),
}


def _v2_items(base: Path = HOLDOUT_V2) -> list[Path]:
    return sorted(p.parent for p in base.glob("*/labels.yaml"))


@pytest.mark.parametrize("name", sorted(REAL_SETS))
def test_holdout_v2_sources_are_pinned_licensed_and_in_the_adr(name: str) -> None:
    base, adr_name = REAL_SETS[name]
    adr = (ROOT / "docs" / "adr" / adr_name).read_text(encoding="utf-8")
    items = _v2_items(base)
    assert 5 <= len(items) <= 8
    for item in items:
        src = yaml.safe_load((item / "sources.yaml").read_text(encoding="utf-8"))
        assert src["item"] == item.name
        assert re.fullmatch(r"[0-9a-f]{40}", src["commit"]), item.name
        assert src["license"] in _PERMISSIVE, item.name
        assert f"`{src['commit']}`" in adr, item.name
        assert src["repo"] in adr, item.name
        assert all(re.fullmatch(r"[0-9a-f]{64}", f["sha256"]) for f in src["files"]), item.name


@pytest.mark.parametrize("name", sorted(REAL_SETS))
def test_holdout_v2_labels_follow_the_policy_and_the_manifest(name: str) -> None:
    clf = default_classifier()
    total = 0
    for item in _v2_items(REAL_SETS[name][0]):
        doc = load_labels(item / "labels.yaml")
        manifest = {f["path"] for f in yaml.safe_load((item / "sources.yaml").read_text())["files"]}
        assert doc.item == item.name
        assert set(doc.clean_files) <= manifest
        assert not set(doc.clean_files) & {lb.file for lb in doc.labels}
        for lb in doc.labels:
            assert lb.file in manifest, lb.id
            total += 1
            if lb.detector == "deps":
                continue
            c = clf.classify(
                lb.rule_id or lb.name or "",
                key_size=lb.key_size,
                parameter_set=lb.parameter_set,
                usage=Primitive(lb.usage) if lb.usage else None,
            )
            assert (c.rule_id, c.quantum_risk) == (lb.rule_id, lb.risk), lb.id
    assert total >= 150


@pytest.mark.parametrize("name", sorted(REAL_SETS))
def test_holdout_v2_line_numbers_when_fetched(name: str) -> None:
    items = _v2_items(REAL_SETS[name][0])
    if not all((i / f["path"]).is_file() for i in items
               for f in yaml.safe_load((i / "sources.yaml").read_text())["files"]):  # fmt: skip
        pytest.skip(f"run `make {name}-fetch` to check {name} line numbers")
    for item in items:
        for lb in load_labels(item / "labels.yaml").labels:
            lines = (item / lb.file).read_text(encoding="utf-8").splitlines()
            assert lb.lines, lb.id  # every v2 label points at code
            assert all(1 <= ln <= len(lines) for ln in lb.lines), lb.id
            assert lb.anchor, lb.id
            assert any(lb.anchor in lines[ln - 1] for ln in lb.lines), lb.id


def test_static_dynamic_split_and_recall_only_subsets(tmp_path: Path) -> None:
    d = _item(
        tmp_path,
        "s",
        {"app.py": PY},
        [
            _label(line=11, rule_id="md5", risk="BROKEN_CLASSICAL"),  # static, detected
            _label(line=5, rule_id="rsa", risk="QUANTUM_VULNERABLE", tags=["dynamic"]),  # found
            _label(line=11, name="pbkdf2", risk="UNKNOWN", tags=["dynamic", "no-rule"]),  # missed
        ],
    )
    (d / "sources.yaml").write_text("repo: o/r\ncommit: rsa md5 sha1\n", encoding="utf-8")
    res = run_benchmark(tmp_path)
    assert res["corpus"]["files"] == 1  # labels.yaml and sources.yaml are not inputs
    assert res["per_resolution"] == {
        "static": {"tp": 1, "fn": 0, "recall": 1.0, "precision": None, "f1": None},
        "dynamic": {"tp": 1, "fn": 1, "recall": 0.5, "precision": None, "f1": None},
    }
    # a false positive matches no label, so subsets never report a (fake 100 %) precision
    assert all(v["precision"] is None and v["f1"] is None for v in res["per_tag"].values())
    assert res["per_tag"]["dynamic"]["recall"] == 0.5


def test_holdout_v3_shares_no_project_with_v2() -> None:
    def repos(base: Path) -> set[str]:
        return {
            yaml.safe_load((i / "sources.yaml").read_text(encoding="utf-8"))["repo"].lower()
            for i in _v2_items(base)
        }

    v2, v3 = repos(HOLDOUT_V2), repos(HOLDOUT_V3)
    assert len(v3) >= 6
    assert not v2 & v3


def test_holdout_v3_baseline_is_sealed_totals_only() -> None:
    path = BENCH / "holdout-v3-baseline.json"
    if not path.exists():
        pytest.skip("baseline not scored yet")
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["ref"] == "v0.9.0"
    assert doc["janus_version"] == "0.9.0"
    allowed = {
        "schema_version",
        "set",
        "note",
        "ref",
        "git_commit",
        "generated_at",
        "overall",
        "per_resolution",
        "per_detector",
        "corpus",
        "rules_version",
        "janus_version",
    }
    assert set(doc) <= allowed  # no misses / false_positives / per-item / per-label data
    assert set(doc["corpus"]) == {"items", "labels", "files"}


def test_holdout_v3_results_hold_aggregates_only() -> None:
    path = BENCH / "holdout-v3-results.json"
    if not path.exists():
        pytest.skip("v3 not scored yet")
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["set"] == "holdout-v3"
    for key in ("misses", "false_positives", "risk_mismatches", "label_policy_drift"):
        assert key not in doc, key  # no label-level data (ADR-0020)
    for item in doc.get("items", {}).values():
        assert set(item) <= {"labels", "findings", "overall", "per_detector"}
