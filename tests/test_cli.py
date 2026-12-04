"""CLI surface tests (Phase 1: command stubs)."""

import pytest
from typer.testing import CliRunner

from janus import __version__
from janus.cli import EXIT_NOT_IMPLEMENTED, app
from janus.core.rules import load_ruleset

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
        (["scan", "."], 2),
        (["report", "scan.json"], 3),
        (["plan", "scan.json"], 5),
        (["diff", "a.json", "b.json"], 6),
    ],
)
def test_stub_commands_exit_not_implemented(args: list[str], phase: int) -> None:
    result = runner.invoke(app, args)
    assert result.exit_code == EXIT_NOT_IMPLEMENTED
    assert f"Phase {phase}" in result.output
