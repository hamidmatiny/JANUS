"""JANUS command-line interface.

Thin shell over the engine (ADR-0001): no detection or classification logic lives here.
Phase 1 provides the command surface; commands are implemented in later phases.
"""

from pathlib import Path
from typing import Annotated, NoReturn

import typer

from janus import __version__
from janus.core.rules import load_ruleset

EXIT_NOT_IMPLEMENTED = 3

app = typer.Typer(
    name="janus",
    help=(
        "JANUS: find every piece of cryptography, classify its quantum risk, emit a "
        "CycloneDX 1.6 CBOM and a CNSA 2.0 migration plan. Defensive use only."
    ),
    no_args_is_help=True,
    add_completion=False,
)


def _not_implemented(command: str, phase: int) -> NoReturn:
    typer.echo(f"janus {command}: not implemented yet (planned for Phase {phase}).", err=True)
    raise typer.Exit(code=EXIT_NOT_IMPLEMENTED)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"janus {__version__} (rules {load_ruleset().version})")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show JANUS and rules versions, then exit.",
        ),
    ] = False,
) -> None:
    """JANUS: two faces, classical and post-quantum."""


@app.command()
def scan(
    target: Annotated[Path, typer.Argument(help="Directory, file, binary or firmware image.")],
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the ScanResult JSON here.")
    ] = None,
) -> None:
    """Scan a target for cryptography and classify every finding by quantum risk."""
    _not_implemented("scan", 2)


@app.command()
def report(
    scan_file: Annotated[Path, typer.Argument(help="ScanResult JSON produced by `janus scan`.")],
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="cyclonedx | markdown | sarif | html")
    ] = "cyclonedx",
) -> None:
    """Render a scan as a CycloneDX 1.6 CBOM, Markdown, SARIF or HTML report."""
    _not_implemented("report", 3)


@app.command()
def plan(
    scan_file: Annotated[Path, typer.Argument(help="ScanResult JSON produced by `janus scan`.")],
    assets: Annotated[
        Path | None, typer.Option("--assets", help="Asset metadata (janus-assets.yaml).")
    ] = None,
) -> None:
    """Produce a prioritised PQC migration plan grouped by DoW deadline (2030 / 2031)."""
    _not_implemented("plan", 5)


@app.command()
def diff(
    scan_a: Annotated[Path, typer.Argument(help="Baseline ScanResult JSON or history id.")],
    scan_b: Annotated[Path, typer.Argument(help="Newer ScanResult JSON or history id.")],
) -> None:
    """Compare two scans: new, fixed and changed findings."""
    _not_implemented("diff", 6)


if __name__ == "__main__":  # pragma: no cover
    app()
