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
        (["report", "scan.json"], 3),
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
