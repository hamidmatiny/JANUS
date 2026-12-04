"""History (SQLite) and diff by stable finding id (ADR-0014)."""

import json
import random
from pathlib import Path

import pytest
from typer.testing import CliRunner

from janus.cli import app
from janus.core.models import QuantumRisk, ScanResult
from janus.diff import diff_json, diff_markdown, diff_scans
from janus.engine import scan
from janus.history import HistoryError, listing, load, save
from tests.conftest import FIXTURES

runner = CliRunner()


def _pair(tmp_path: Path) -> tuple[ScanResult, ScanResult]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text(
        "import hashlib\nhashlib.md5(b'x')\nhashlib.sha1(b'y')\n", encoding="utf-8"
    )
    (repo / "b.py").write_text("import hashlib\nhashlib.sha256(b'z')\n", encoding="utf-8")
    base = scan(repo)
    (repo / "a.py").write_text(
        "import hashlib\nhashlib.md5(b'x')\nhashlib.sha384(b'y')\n", encoding="utf-8"
    )
    (repo / "c.py").write_text("import hashlib\nhashlib.sha1(b'q')\n", encoding="utf-8")
    return base, scan(repo)


def test_new_fixed_changed(tmp_path: Path) -> None:
    base, head = _pair(tmp_path)
    d = diff_scans(base, head)
    assert [(e.location, e.algorithm) for e in d.new] == [
        ("a.py:3", "SHA-384"),
        ("c.py:2", "SHA-1"),
    ]
    assert [(e.location, e.algorithm) for e in d.fixed] == [("a.py:3", "SHA-1")]
    assert d.changed == []
    assert d.unchanged == 2  # md5 in a.py, sha256 in b.py
    assert [e.location for e in d.new_needing_action] == ["c.py:2"]  # SHA-384 is CNSA-compliant


def test_changed_classification_is_reported(tmp_path: Path) -> None:
    base, _ = _pair(tmp_path)
    f = base.findings[0]
    new_cls = f.classification.model_copy(
        update={"quantum_risk": QuantumRisk.UNKNOWN, "replacement": None}
    )
    reclassified = f.model_copy(update={"classification": new_cls})
    head = base.model_copy(update={"findings": [reclassified, *base.findings[1:]],
                                   "rules_version": "2099.01.0"})  # fmt: skip
    d = diff_scans(base, head)
    [c] = d.changed
    assert c.id == f.id
    assert c.changes["quantum_risk"] == (f.quantum_risk.value, "UNKNOWN")
    assert "replacement" in c.changes
    assert (d.base_rules_version, d.head_rules_version) == (base.rules_version, "2099.01.0")
    assert "quantum_risk: BROKEN_CLASSICAL → UNKNOWN" in diff_markdown(d)


def test_diff_is_deterministic_under_input_order(tmp_path: Path) -> None:
    base, head = _pair(tmp_path)
    reference = diff_json(diff_scans(base, head))
    rng = random.Random(3)  # noqa: S311 - shuffling test input, not crypto
    for _ in range(5):
        b, h = base.findings[:], head.findings[:]
        rng.shuffle(b)
        rng.shuffle(h)
        shuffled = diff_scans(base.model_copy(update={"findings": b}),
                              head.model_copy(update={"findings": h}))  # fmt: skip
        assert diff_json(shuffled) == reference


def test_identical_scans_have_no_differences() -> None:
    s = scan(FIXTURES / "config")
    d = diff_scans(s, s)
    assert (d.new, d.fixed, d.changed, d.unchanged) == ([], [], [], len(s.findings))


def test_history_round_trip(tmp_path: Path) -> None:
    db = tmp_path / "h.db"
    base, head = _pair(tmp_path)
    assert (save(db, base), save(db, head)) == (1, 2)
    assert load(db, 1).model_dump() == base.model_dump()
    assert [row[0] for row in listing(db)] == [1, 2]
    with pytest.raises(HistoryError, match="not found"):
        load(db, 9)
    with pytest.raises(HistoryError, match="does not exist"):
        load(tmp_path / "missing.db", 1)
    assert listing(tmp_path / "missing.db") == []


def test_cli_scan_history_and_diff(tmp_path: Path) -> None:
    db, repo = tmp_path / "h.db", tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
    assert (
        runner.invoke(app, ["scan", str(repo), "-f", "none", "--history", str(db)]).exit_code == 0
    )
    (repo / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    assert (
        runner.invoke(app, ["scan", str(repo), "-f", "none", "--history", str(db)]).exit_code == 0
    )
    r = runner.invoke(app, ["diff", "1", "2", "--history", str(db), "-f", "json"])
    assert r.exit_code == 0, r.output
    doc = json.loads(r.output)
    assert ([e["algorithm"] for e in doc["new"]], [e["algorithm"] for e in doc["fixed"]]) == (
        ["MD5"], ["SHA-256"],
    )  # fmt: skip
    gate = runner.invoke(app, ["diff", "1", "2", "--history", str(db), "--fail-on-new"])
    assert gate.exit_code == 1
    assert "# JANUS scan diff" in gate.output
    assert runner.invoke(app, ["diff", "1", "9", "--history", str(db)]).exit_code == 2
    assert runner.invoke(app, ["diff", "nope.json", "1"]).exit_code == 2
    assert runner.invoke(app, ["diff", "1", "2", "--history", str(db), "-f", "xml"]).exit_code == 2


def test_cli_diff_of_json_files(tmp_path: Path) -> None:
    base, head = _pair(tmp_path)
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(base.model_dump_json(), encoding="utf-8")
    b.write_text(head.model_dump_json(), encoding="utf-8")
    r = runner.invoke(app, ["diff", str(a), str(b), "-o", str(tmp_path / "d.md")])
    assert r.exit_code == 0
    assert "**new:** 2 (1 need action)" in (tmp_path / "d.md").read_text(encoding="utf-8")
