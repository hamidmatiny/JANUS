"""Markdown report tests."""

import re

from janus.core.models import Finding, ScanError, ScanResult
from janus.engine import scan
from janus.report import render
from janus.report.markdown import RISK_ORDER, render_markdown
from tests.conftest import FIXTURES


def test_markdown_sections_and_counts() -> None:
    result = scan(FIXTURES / "source")
    md = render_markdown(result)
    for heading in (
        "# JANUS cryptographic inventory",
        "## Summary by quantum risk",
        "## CNSA 2.0 readiness",
        "## Inventory",
        "## Findings by risk class",
    ):
        assert heading in md
    summary = dict(re.findall(r"^\| `([A-Z_]+)` \| (\d+) \|", md, flags=re.MULTILINE))
    assert sum(map(int, summary.values())) == len(result.findings)
    assert list(summary) == [r.value for r in RISK_ORDER]
    assert "2030-12-31" in md
    assert "2031-12-31" in md
    findings_md = md.split("## Needs review", 1)[0]  # the review list has its own rows
    rows = re.findall(r"^\| `[^`]+:\d+` \|", findings_md, flags=re.MULTILINE)
    assert len(rows) == len(result.findings)
    assert render(result, "markdown") == md


def test_markdown_escapes_cells_and_lists_errors() -> None:
    result = scan(FIXTURES / "config" / "nginx.conf")
    f = result.findings[0]
    noisy: Finding = f.model_copy(update={"evidence": "a | b `c` " + "x" * 200})
    errored = result.model_copy(
        update={
            "findings": [noisy],
            "errors": [ScanError(detector="certs", path="bad|file.pem", message="boom")],
        }
    )
    md = render_markdown(errored)
    assert "a \\| b 'c'" in md
    assert "…" in md
    assert "## Scan errors" in md
    assert "bad\\|file.pem" in md


def test_markdown_empty_scan() -> None:
    md = render_markdown(ScanResult(janus_version="0", rules_version="x", target="t"))
    assert "**Findings:** 0" in md
    assert "## Scan errors" not in md
