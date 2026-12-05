"""ADR-0022 fix 2: crypto calls with an unresolved algorithm are listed for review in every
output, and never become findings, assets, risk counts or plan items."""

import json
from datetime import date
from pathlib import Path

from janus.cbom.builder import to_cbom
from janus.core.models import ScanResult
from janus.engine import scan
from janus.report.html import render_html
from janus.report.markdown import render_markdown
from janus.report.sarif import UNRESOLVED_RULE, to_sarif
from janus.risk.plan import build_plan

CODE = (
    "import hashlib, hmac\n"
    "def f(alg, key):\n"
    "    return hmac.new(key, b'', alg)\n"  # line 3: unresolved
    "x = hashlib.sha256(b'')\n"  # line 4: a finding
)


def _scan(tmp_path: Path) -> ScanResult:
    (tmp_path / "app.py").write_text(CODE, encoding="utf-8")
    return scan(tmp_path)


def test_unresolved_call_is_a_site_not_a_finding(tmp_path: Path) -> None:
    result = _scan(tmp_path)
    assert [(u.path, u.line, u.api) for u in result.unresolved] == [("app.py", 3, "hmac.new")]
    assert [f.location.line for f in result.findings] == [4]
    assert all("unresolved" not in f.crypto_asset.name for f in result.findings)


def test_only_unresolved_sites_create_no_asset(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.new(pick())\n", encoding="utf-8")
    result = scan(tmp_path)
    assert result.findings == []
    assert result.assets == []
    assert len(result.unresolved) == 1


def test_every_report_lists_unresolved_sites(tmp_path: Path) -> None:
    result = _scan(tmp_path)
    md = render_markdown(result)
    assert "## Needs review: crypto calls with an unresolved algorithm" in md
    assert "`app.py:3` | `hmac.new`" in md
    html = render_html(result, as_of=date(2026, 12, 5))
    assert 'id="unresolved"' in html
    assert "<code>hmac.new</code>" in html
    sarif = to_sarif(result)["runs"][0]["results"]
    notes = [r for r in sarif if r["ruleId"] == UNRESOLVED_RULE]
    assert [
        (n["level"], n["locations"][0]["physicalLocation"]["region"]["startLine"]) for n in notes
    ] == [("note", 3)]
    props = to_cbom(result)["metadata"]["properties"]
    assert {"name": "janus:unresolved", "value": "app.py:3 hmac.new"} in props


def test_plan_ignores_unresolved_sites(tmp_path: Path) -> None:
    plan, _ = build_plan(_scan(tmp_path), as_of=date(2026, 12, 5))
    items = [i for g in plan.groups for i in g.items]
    assert all("hmac.new" not in loc for i in items for loc in i.locations)


def test_schema_v1_files_still_load(tmp_path: Path) -> None:
    doc = json.loads(_scan(tmp_path).model_dump_json())
    assert doc["schema_version"] == 2
    doc["schema_version"] = 1
    del doc["unresolved"]
    old = ScanResult.model_validate(doc)
    assert old.unresolved == []
