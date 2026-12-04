"""Report renderers: CycloneDX 1.6 CBOM (janus.cbom) and Markdown."""

import json
from typing import Literal

from janus.cbom import to_cbom
from janus.core.models import ScanResult
from janus.report.markdown import render_markdown

ReportFormat = Literal["cyclonedx", "markdown"]
REPORT_FORMATS: tuple[ReportFormat, ...] = ("cyclonedx", "markdown")


def render(result: ScanResult, fmt: ReportFormat) -> str:
    """Render a scan in one of ``REPORT_FORMATS``. CycloneDX output is schema-validated."""
    if fmt == "cyclonedx":
        return json.dumps(to_cbom(result), indent=2) + "\n"
    return render_markdown(result)


__all__ = ["REPORT_FORMATS", "ReportFormat", "render", "render_markdown"]
