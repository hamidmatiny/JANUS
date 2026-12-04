"""Report renderers: CycloneDX 1.6 CBOM, Markdown, SARIF 2.1.0 and HTML (ADR-0007, ADR-0013)."""

import json
from datetime import date
from typing import Literal

from janus.cbom import to_cbom
from janus.core.models import ScanResult
from janus.report.markdown import render_markdown
from janus.risk.assets import AssetsFile

ReportFormat = Literal["cyclonedx", "markdown", "sarif", "html"]
REPORT_FORMATS: tuple[ReportFormat, ...] = ("cyclonedx", "markdown", "sarif", "html")


def render(
    result: ScanResult,
    fmt: ReportFormat,
    *,
    as_of: date | None = None,
    assets: AssetsFile | None = None,
) -> str:
    """Render a scan. CycloneDX and SARIF are schema-validated; HTML needs ``as_of``."""
    if fmt == "cyclonedx":
        return json.dumps(to_cbom(result), indent=2) + "\n"
    if fmt == "sarif":
        from janus.report.sarif import to_sarif

        return json.dumps(to_sarif(result), indent=2, sort_keys=True) + "\n"
    if fmt == "html":
        from janus.report.html import render_html

        if as_of is None:
            raise ValueError("the HTML report needs an as-of date (deadline pressure)")
        return render_html(result, as_of=as_of, assets=assets)
    return render_markdown(result)


__all__ = ["REPORT_FORMATS", "ReportFormat", "render", "render_markdown"]
