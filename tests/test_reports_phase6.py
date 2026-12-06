"""SARIF 2.1.0 and HTML reports (ADR-0013): schema validity, relative paths, escaping, CSP."""

import copy
import json
import re
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from janus.cli import app
from janus.core.models import ScanResult
from janus.engine import scan
from janus.report import render
from janus.report.html import render_html
from janus.report.sarif import (
    SARIF_SCHEMA_SHA256,
    UNRESOLVED_RULE,
    schema_sha256,
    to_sarif,
    validation_errors,
)
from tests.conftest import FIXTURES

ADR = Path(__file__).parent.parent / "docs" / "adr" / "0013-sarif-and-html-reports.md"
AS_OF = date(2026, 12, 4)
runner = CliRunner()
# directory + file so the scanned *path* reads <script>alert(1)</script>... (no '/' in names)
EVIL_DIR = "<script>alert(1)<"
EVIL_NAME = 'script>" onmouseover="alert(2)" x=".py'
EVIL_CODE = (
    "import hashlib\n"
    "hashlib.md5(b'x')  # </td><script>alert(3)</script><img src=x onerror=alert(4)>"
    ' <a href="https://evil.example/x">click</a>\n'
)


# ------------------------------------------------------------------ SARIF


def test_sarif_schema_is_pinned_and_recorded() -> None:
    assert schema_sha256() == SARIF_SCHEMA_SHA256
    assert f"`{SARIF_SCHEMA_SHA256}`" in ADR.read_text(encoding="utf-8")


@pytest.mark.parametrize("sub", ["source", "config", "deps", "."])
def test_sarif_validates_and_uses_relative_paths(sub: str) -> None:
    result = scan(FIXTURES / sub)
    assert Path(result.target).is_absolute()  # the scan itself records an absolute root
    doc = to_sarif(result)
    assert validation_errors(doc) == []
    results = doc["runs"][0]["results"]
    assert results
    for r in results:
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert not uri.startswith("/")
        assert ".." not in uri.split("/")
        assert "\\" not in uri
        key = "janusUnresolvedId/v1" if r["ruleId"] == UNRESOLVED_RULE else "janusFindingId/v1"
        assert r["partialFingerprints"][key]  # every result is tracked across runs
    rule_ids = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in results} <= rule_ids


def test_sarif_levels_and_exclusions() -> None:
    result = scan(FIXTURES / "source" / "python")
    doc = to_sarif(result)
    by_rule = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
    assert by_rule["JANUS.md5"] == "error"
    assert by_rule["JANUS.sha256"] == "warning"
    compliant = {f.id for f in result.findings if f.cnsa2_compliant}
    reported = {r["partialFingerprints"]["janusFindingId/v1"] for r in doc["runs"][0]["results"]}
    assert compliant
    assert not compliant & reported  # nothing to migrate -> not a code-scanning alert


def test_sarif_validator_rejects_broken_documents() -> None:
    doc = to_sarif(scan(FIXTURES / "config" / "nginx.conf"))
    bad = copy.deepcopy(doc)
    bad["runs"][0]["results"][0]["level"] = "catastrophic"
    assert validation_errors(bad)
    bad2 = copy.deepcopy(doc)
    del bad2["version"]
    assert validation_errors(bad2)


def test_sarif_never_emits_absolute_or_escaping_paths() -> None:
    result = scan(FIXTURES / "config" / "nginx.conf")
    f = result.findings[0]
    evil = [
        f.model_copy(update={"location": f.location.model_copy(update={"path": p}), "id": str(i)})
        for i, p in enumerate(["/etc/passwd", "../outside.conf", "ok/fw.bin!/etc/x.conf"])
    ]
    doc = to_sarif(result.model_copy(update={"findings": evil}))
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in doc["runs"][0]["results"]]  # fmt: skip
    assert uris == ["ok/fw.bin"]
    assert "in etc/x.conf" in doc["runs"][0]["results"][0]["message"]["text"]


# ------------------------------------------------------------------ HTML


class _Audit(HTMLParser):
    """Collects tags, attributes and every URL-bearing attribute."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str, str | None]] = []
        self.meta: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attrs += [(tag, k, v) for k, v in attrs]
        if tag == "meta":
            self.meta.append(dict(attrs))


URL_ATTRS = {"src", "href", "action", "formaction", "srcset", "poster", "data", "xlink:href"}


def audit(html: str) -> _Audit:
    a = _Audit()
    a.feed(html)
    return a


def external_urls(html: str) -> list[str]:
    a = audit(html)
    found = [v or "" for tag, k, v in a.attrs if k in URL_ATTRS and v]
    found += [t for t in a.tags if t == "link"]
    found += re.findall(r"url\(\s*['\"]?(?!#)[^)]*\)", html, flags=re.I)
    found += re.findall(r"@import", html, flags=re.I)
    return found


def _evil_scan(tmp_path: Path) -> ScanResult:
    (tmp_path / EVIL_DIR).mkdir()
    (tmp_path / EVIL_DIR / EVIL_NAME).write_text(EVIL_CODE, encoding="utf-8")
    return scan(tmp_path)


def test_html_escapes_hostile_file_names_and_evidence(tmp_path: Path) -> None:
    result = _evil_scan(tmp_path)
    assert result.findings  # the hostile file really produced findings
    html = render_html(result, as_of=AS_OF)
    a = audit(html)
    assert "script" not in a.tags
    assert "img" not in a.tags
    assert "a" not in a.tags
    assert not [k for _, k, _ in a.attrs if k.startswith("on")]  # no event handlers at all
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html  # shown, but inert
    assert "onerror=alert(4)" in html.replace("&#34;", '"')  # as text only


def test_html_is_self_contained_with_csp(tmp_path: Path) -> None:
    html = render_html(_evil_scan(tmp_path), as_of=AS_OF)
    csp = [m for m in audit(html).meta if (m.get("http-equiv") or "").lower()
           == "content-security-policy"]  # fmt: skip
    assert len(csp) == 1
    assert csp[0]["content"] == "default-src 'none'; style-src 'unsafe-inline'"
    assert external_urls(html) == []


def test_external_url_detector_catches_each_form() -> None:
    """The guard itself must not be blind (otherwise the test above proves nothing)."""
    for snippet in ('<img src="https://x.example/a.png">', '<a href="http://x.example">x</a>',
                    '<link rel="stylesheet" href="//cdn.example/x.css">',
                    "<style>body{background:url(https://x.example/b.png)}</style>",
                    "<style>@import 'https://x.example/c.css';</style>"):  # fmt: skip
        assert external_urls(f"<html><body>{snippet}</body></html>"), snippet


def test_html_sections_and_determinism() -> None:
    result = scan(FIXTURES / "source")
    html = render_html(result, as_of=AS_OF)
    sections = (
        ("summary", "Summary by quantum risk"),
        ("priorities", "Top priorities"),
        ("deadlines", "Deadlines"),
        ("assets", "Assets"),
    )
    for anchor, heading in sections:
        assert f'<h2 id="{anchor}">{heading}</h2>' in html  # anchors: in-page links, screenshots
    assert "as of 2026-12-04" in html
    assert "<details" in html
    assert html == render_html(result, as_of=AS_OF)
    with pytest.raises(ValueError, match="as-of"):
        render(result, "html")


# ------------------------------------------------------------------ CLI


def test_cli_report_sarif_and_html(tmp_path: Path) -> None:
    s = tmp_path / "scan.json"
    assert (
        runner.invoke(app, ["scan", str(FIXTURES / "config"), "-f", "none", "-o", str(s)]).exit_code
        == 0
    )
    sarif, html = tmp_path / "r.sarif", tmp_path / "r.html"
    r1 = runner.invoke(app, ["report", str(s), "-f", "sarif", "-o", str(sarif)])
    r2 = runner.invoke(
        app, ["report", str(s), "-f", "html", "--as-of", "2026-12-04", "-o", str(html)]
    )
    assert (r1.exit_code, r2.exit_code) == (0, 0), r1.output + r2.output
    doc: dict[str, Any] = json.loads(sarif.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert validation_errors(doc) == []
    assert "Content-Security-Policy" in html.read_text(encoding="utf-8")
    assert (
        runner.invoke(app, ["report", str(s), "-f", "html", "--as-of", "12/04/2026"]).exit_code == 2
    )
    assert runner.invoke(app, ["report", str(s), "-f", "pdf"]).exit_code == 2


def test_html_always_shows_both_deadlines_and_all_four_sections() -> None:
    """Spec: summary by risk class, top priorities, per-asset drill-down, 2030/2031 view."""
    html = render_html(scan(FIXTURES / "source"), as_of=AS_OF)  # no high-impact assets here
    assert re.findall(r"<h2[^>]*>([^<]+)</h2>", html)[:4] == [
        "Summary by quantum risk", "Top priorities", "Deadlines", "Assets",
    ]  # fmt: skip
    deadlines = re.findall(r"<summary>(\d{4}-\d{2}-\d{2}): (.+?) \((\d+) items\)", html)
    assert [(d, n == "0") for d, _, n in deadlines] == [("2030-12-31", True), ("2031-12-31", False)]
    assert "No plan items for this deadline." in html
    assert re.search(r"<details>\s*<summary>[^<]*findings, \d+ plan items", html)  # drill-down
    assert html.count('<tr><td class="BROKEN_CLASSICAL">') == 1  # summary row per class


def test_unmatched_rule_description_is_not_a_finding_name(tmp_path: Path) -> None:
    """One SARIF rule serves every unclassified finding; its description must describe the
    class, not borrow the name of whichever finding came first."""
    (tmp_path / "requirements.txt").write_text("cryptography==44.0\n", encoding="utf-8")
    (tmp_path / "a.py").write_text(
        "import hashlib\nhashlib.new('nonexistent-hash')\n", encoding="utf-8"
    )
    doc = to_sarif(scan(tmp_path))
    [rule] = [r for r in doc["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "JANUS.unmatched"]
    assert rule["shortDescription"]["text"] == (
        "Cryptography with no classification rule: quantum risk UNKNOWN"
    )
    texts = [
        r["message"]["text"] for r in doc["runs"][0]["results"] if r["ruleId"] == "JANUS.unmatched"
    ]
    assert any("nonexistent" in m for m in texts)
    assert any("cryptography" in m.lower() for m in texts)
