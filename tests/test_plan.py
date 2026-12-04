"""Migration plan: grouping, ordering, determinism, snapshot, clock discipline, CLI."""

import ast
import json
import os
import random
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from janus.cli import app
from janus.core.classifier import default_classifier
from janus.core.models import (
    Asset,
    AssetKind,
    CryptoAsset,
    Finding,
    Location,
    Primitive,
    QuantumRisk,
    ScanResult,
)
from janus.engine import scan
from janus.risk.assets import load_assets
from janus.risk.plan import build_plan
from janus.risk.render import plan_json, plan_markdown
from tests.conftest import plain

ROOT = Path(__file__).parent.parent
CORPUS = ROOT / "benchmarks" / "corpus"
ASSETS = Path(__file__).parent / "fixtures" / "plan" / "janus-assets.yaml"
SNAPSHOT = Path(__file__).parent / "snapshots" / "plan-corpus.json"
AS_OF = date(2026, 12, 4)
runner = CliRunner()


def _f(
    path: str,
    name: str,
    *,
    asset: str = "src",
    ks: int | None = None,
    usage: Primitive | None = None,
    kind: str | None = None,
    line: int = 1,
) -> Finding:
    props = {"evidence_kind": kind} if kind else {}
    crypto = CryptoAsset(name=name, key_size=ks, primitive=usage or Primitive.UNKNOWN,
                         properties=props, library="OpenSSL" if kind else None)  # fmt: skip
    return Finding(
        detector="source",
        asset_id=asset,
        crypto_asset=crypto,
        location=Location(path=path, line=line),
        classification=default_classifier().classify_asset(crypto),
    )


def _result(findings: list[Finding]) -> ScanResult:
    return ScanResult(
        janus_version="0",
        rules_version="x",
        target="/home/someone/repo",
        assets=[
            Asset(id="src", name="repo (source_code)", kind=AssetKind.SOURCE_CODE),
            Asset(id="bin", name="repo (service_binary)", kind=AssetKind.SERVICE_BINARY),
        ],
        findings=findings,
    )


FINDINGS = [
    _f("a.py", "RSA", line=3),  # size unknown -> worst case BROKEN, needs review
    _f("b.py", "RSA", line=9),  # same item as a.py
    _f("a.py", "RSA", ks=3072, line=5),
    _f("a.py", "MD5", line=7),
    _f("a.py", "AES", ks=256, line=8),  # CNSA 2.0 compliant: no action
    _f("c.py", "ML-KEM-768"),  # PQC_SAFE but not CNSA: still an item
    _f("bin/x", "libcrypto.so.3", asset="bin", kind="linked-library"),
    _f("bin/x", "SHA-256", asset="bin", kind="constant"),
]


def test_plan_items_grouping_and_ordering() -> None:
    plan, graph = build_plan(_result(FINDINGS), as_of=AS_OF)
    [group] = plan.groups
    assert group.deadline == date(2031, 12, 31)
    rows = [
        (i.rank, i.algorithm, i.effective_risk, i.occurrences, i.needs_review) for i in group.items
    ]
    assert rows[0][1:] in {("RSA", QuantumRisk.BROKEN_CLASSICAL, 2, True),
                           ("MD5", QuantumRisk.BROKEN_CLASSICAL, 1, False)}  # fmt: skip
    assert [r[0] for r in rows] == list(range(1, len(rows) + 1))
    prios = [i.priority for i in group.items]
    assert prios == sorted(prios, reverse=True)
    by_algo = {i.algorithm: i for i in group.items}
    assert by_algo["RSA"].review_reasons
    assert by_algo["RSA"].classified_risk is QuantumRisk.QUANTUM_VULNERABLE
    assert by_algo["RSA (3072-bit)"].needs_review is False
    assert "ML-KEM-768" in by_algo  # non-CNSA PQC is still an item
    assert by_algo["SHA-256 (implementation present)"].evidence_kind == "constant"
    assert plan.summary == {
        "items": 5, "needs_review": 1, "findings_in_plan": 6,
        "no_action_cnsa2_compliant": 1, "linked_libraries": 1,
    }  # fmt: skip
    assert [x.soname for x in plan.linked_libraries] == ["libcrypto.so.3"]
    assert plan.target == "repo"  # no absolute paths in the plan
    assert plan.as_of == AS_OF
    assert any(n["id"] == "asset:repo (source_code)" for n in graph["nodes"])


def test_high_impact_assets_go_to_the_2030_group(tmp_path: Path) -> None:
    f = tmp_path / "a.yaml"
    f.write_text("schema_version: 1\nassets: [{name: core, paths: ['a.py'], high_impact: true}]\n",
                 encoding="utf-8")  # fmt: skip
    plan, _ = build_plan(_result(FINDINGS), as_of=AS_OF, assets=load_assets(f))
    assert [g.deadline for g in plan.groups] == [date(2030, 12, 31), date(2031, 12, 31)]
    assert {i.asset for i in plan.groups[0].items} == {"core"}
    assert plan.groups[0].items[0].score.D > plan.groups[1].items[0].score.D


def test_plan_is_deterministic_under_input_order() -> None:
    reference = plan_json(build_plan(_result(FINDINGS), as_of=AS_OF)[0])
    rng = random.Random(7)  # noqa: S311 - shuffling test input, not crypto
    for _ in range(5):
        shuffled = FINDINGS[:]
        rng.shuffle(shuffled)
        assert plan_json(build_plan(_result(shuffled), as_of=AS_OF)[0]) == reference


def test_as_of_changes_deadline_pressure_only() -> None:
    early = build_plan(_result(FINDINGS), as_of=date(2026, 1, 1))[0]
    late = build_plan(_result(FINDINGS), as_of=date(2031, 6, 1))[0]
    e, lt = early.groups[0].items[0], late.groups[0].items[0]
    assert (e.score.R, e.score.E, e.score.H) == (lt.score.R, lt.score.E, lt.score.H)
    assert lt.score.D > e.score.D
    assert lt.priority > e.priority


def test_markdown_render() -> None:
    md = plan_markdown(build_plan(_result(FINDINGS), as_of=AS_OF)[0])
    assert md.startswith("# JANUS PQC migration plan")
    assert "as of:** 2026-12-04" in md
    assert "## Deadline 2031-12-31" in md
    assert "## Needs review" in md
    assert "Dynamically linked crypto libraries" in md
    assert "⚠" in md


# ------------------------------------------------------------------ snapshot on the corpus


def _corpus_plan() -> str:
    result = scan(CORPUS, exclude=frozenset({"artifacts"}))  # built binaries are not in git
    plan, _ = build_plan(result, as_of=AS_OF, assets=load_assets(ASSETS))
    return plan_json(plan)


def test_plan_on_corpus_matches_snapshot() -> None:
    """`janus plan` on the dev corpus is deterministic and sorted (Phase 5 acceptance)."""
    got = _corpus_plan()
    if os.environ.get("JANUS_UPDATE_SNAPSHOTS") == "1":
        SNAPSHOT.write_text(got, encoding="utf-8")
    assert got == SNAPSHOT.read_text(encoding="utf-8"), "run with JANUS_UPDATE_SNAPSHOTS=1"
    assert got == _corpus_plan()
    doc = json.loads(got)
    for group in doc["groups"]:
        keys = [(-i["priority"], i["asset"], i["algorithm"], i["usage"]) for i in group["items"]]
        assert keys == sorted(keys)


# ------------------------------------------------------------------ clock discipline

FORBIDDEN = {("datetime", "now"), ("datetime", "utcnow"), ("date", "today"), ("time", "time"),
             ("time", "time_ns"), ("datetime", "today")}  # fmt: skip


def _clock_calls(path: Path) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            base = node.func.value
            name = base.id if isinstance(base, ast.Name) else getattr(base, "attr", "")
            if (name, node.func.attr) in FORBIDDEN:
                found.append(f"{path.name}:{node.lineno} {name}.{node.func.attr}()")
    return found


def test_no_wall_clock_reads_in_src_except_cli() -> None:
    src = ROOT / "src" / "janus"
    offenders = [
        c for p in sorted(src.rglob("*.py")) if p.name != "cli.py" for c in _clock_calls(p)
    ]
    assert offenders == []
    assert _clock_calls(src / "cli.py")  # the CLI default is the single, intended read


# ------------------------------------------------------------------ CLI


def test_cli_plan_json_and_graph(tmp_path: Path) -> None:
    out, graph = tmp_path / "plan.json", tmp_path / "graph.json"
    r = runner.invoke(app, ["plan", str(CORPUS / "infra"), "--as-of", "2026-12-04",
                            "-f", "json", "-o", str(out), "--graph", str(graph)])  # fmt: skip
    assert r.exit_code == 0, r.output
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["as_of"] == "2026-12-04"
    assert doc["summary"]["items"] > 0
    assert json.loads(graph.read_text(encoding="utf-8"))["nodes"]


def test_cli_plan_from_scan_json_and_markdown(tmp_path: Path) -> None:
    s = tmp_path / "scan.json"
    assert (
        runner.invoke(app, ["scan", str(CORPUS / "infra"), "-f", "none", "-o", str(s)]).exit_code
        == 0
    )
    r = runner.invoke(app, ["plan", str(s), "--as-of", "2030-01-01", "--assets", str(ASSETS)])
    assert r.exit_code == 0, r.output
    assert "as of:** 2030-01-01" in r.output


def test_cli_plan_defaults_to_today_and_records_it() -> None:
    r = runner.invoke(app, ["plan", str(CORPUS / "infra"), "-f", "json"])
    assert r.exit_code == 0, r.output
    assert date.fromisoformat(json.loads(r.output)["as_of"])  # the CLI's single clock read


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--as-of", "04/12/2026"], "YYYY-MM-DD"),
        (["-f", "xml"], "markdown, json"),
        (["--risk-config", "/definitely/not/here.yaml"], "cannot read risk model"),
        (["--assets", "/definitely/not/here.yaml"], "invalid assets file"),
    ],
)
def test_cli_plan_rejects_bad_input(args: list[str], message: str) -> None:
    r = runner.invoke(app, ["plan", str(CORPUS / "infra"), *args])
    assert r.exit_code == 2
    assert message in plain(r.output)
