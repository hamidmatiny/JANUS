"""CLI surface tests (Phase 1: command stubs)."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from janus import __version__
from janus.cli import EXIT_NOT_IMPLEMENTED, app
from janus.core.rules import load_ruleset
from tests.conftest import FIXTURES

runner = CliRunner()


def test_help_lists_four_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("scan", "report", "plan", "diff"):
        assert command in result.output


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "scan" in result.output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output
    assert load_ruleset().version in result.output


@pytest.mark.parametrize(
    ("args", "phase"),
    [
        (["report", "scan.json", "-f", "sarif"], 6),
        (["report", "scan.json", "-f", "html"], 6),
        (["plan", "scan.json"], 5),
        (["diff", "a.json", "b.json"], 6),
    ],
)
def test_stub_commands_exit_not_implemented(args: list[str], phase: int) -> None:
    result = runner.invoke(app, args)
    assert result.exit_code == EXIT_NOT_IMPLEMENTED
    assert f"Phase {phase}" in result.output


def test_scan_table_output() -> None:
    result = runner.invoke(app, ["scan", str(FIXTURES / "source" / "python")])
    assert result.exit_code == 0, result.output
    assert "crypto_usage.py:20" in result.output
    assert "BROKEN_CLASSICAL" in result.output
    assert "findings (" in result.output


def test_scan_json_and_output_file(tmp_path: Path) -> None:
    out = tmp_path / "scan.json"
    result = runner.invoke(app, ["scan", str(FIXTURES / "config"), "-f", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text())
    assert data["findings"]
    assert data["rules_version"] == load_ruleset().version
    assert json.loads(result.output)["target"] == data["target"]


def test_scan_quiet_format_none(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(FIXTURES / "deps"), "-f", "none"])
    assert result.exit_code == 0
    assert result.output == ""


def test_scan_rejects_bad_format() -> None:
    result = runner.invoke(app, ["scan", ".", "-f", "xml"])
    assert result.exit_code == 2


def test_scan_missing_target() -> None:
    result = runner.invoke(app, ["scan", "/definitely/not/here"])
    assert result.exit_code == 2
    assert "does not exist" in result.output


def _scan_json(tmp_path: Path, target: Path) -> Path:
    out = tmp_path / "scan.json"
    assert runner.invoke(app, ["scan", str(target), "-f", "none", "-o", str(out)]).exit_code == 0
    return out


def test_report_cyclonedx_from_scan_json(tmp_path: Path) -> None:
    scan_json = _scan_json(tmp_path, FIXTURES / "config")
    cbom = tmp_path / "cbom.cdx.json"
    result = runner.invoke(app, ["report", str(scan_json), "-o", str(cbom)])
    assert result.exit_code == 0, result.output
    doc = json.loads(cbom.read_text(encoding="utf-8"))
    n_findings = len(json.loads(scan_json.read_text(encoding="utf-8"))["findings"])
    occurrences = sum(len(c["evidence"]["occurrences"]) for c in doc["components"])
    assert (doc["bomFormat"], doc["specVersion"], occurrences) == ("CycloneDX", "1.6", n_findings)


def test_report_markdown_from_directory() -> None:
    result = runner.invoke(app, ["report", str(FIXTURES / "source" / "go"), "-f", "markdown"])
    assert result.exit_code == 0, result.output
    assert result.output.startswith("# JANUS cryptographic inventory")
    assert "## Summary by quantum risk" in result.output


@pytest.mark.parametrize("fmt", ["cyclonedx", "markdown"])
def test_scan_report_formats_to_stdout(fmt: str) -> None:
    result = runner.invoke(app, ["scan", str(FIXTURES / "config" / "nginx.conf"), "-f", fmt])
    assert result.exit_code == 0, result.output
    if fmt == "cyclonedx":
        assert json.loads(result.output)["specVersion"] == "1.6"
    else:
        assert "JANUS cryptographic inventory" in result.output


def test_report_rejects_bad_format_and_bad_json(tmp_path: Path) -> None:
    assert runner.invoke(app, ["report", ".", "-f", "xml"]).exit_code == 2
    bogus = tmp_path / "bogus.json"
    bogus.write_text('{"not": "a scan"}', encoding="utf-8")
    result = runner.invoke(app, ["report", str(bogus)])
    assert result.exit_code == 2
    assert "not a JANUS ScanResult" in result.output


def test_report_missing_target() -> None:
    assert runner.invoke(app, ["report", "/definitely/not/here"]).exit_code == 2
