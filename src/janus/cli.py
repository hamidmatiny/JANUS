"""JANUS command-line interface.

Thin shell over the engine (ADR-0001): no detection or classification logic lives here.
Phase 1 provides the command surface; commands are implemented in later phases.
"""

from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.table import Table

from janus import __version__
from janus.core.models import QuantumRisk, ScanResult
from janus.core.rules import load_ruleset
from janus.engine import scan as run_scan

EXIT_USAGE = 2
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


_RISK_STYLE = {
    QuantumRisk.BROKEN_CLASSICAL: "bold red",
    QuantumRisk.QUANTUM_VULNERABLE: "red",
    QuantumRisk.QUANTUM_WEAKENED: "yellow",
    QuantumRisk.PQC_SAFE: "green",
    QuantumRisk.HYBRID: "cyan",
    QuantumRisk.UNKNOWN: "magenta",
}


def _print_table(result: ScanResult, console: Console) -> None:
    table = Table(title=f"JANUS scan: {result.target}", show_lines=False)
    for col in ("Location", "Algorithm", "Key size", "Risk", "CNSA 2.0", "Detector"):
        table.add_column(col, overflow="fold")
    for f in result.findings:
        loc = f.location.path or f.location.endpoint or ""
        if f.location.line:
            loc += f":{f.location.line}"
        risk = f.quantum_risk
        table.add_row(
            loc,
            f.classification.display_name,
            str(f.classification.key_size or "-"),
            f"[{_RISK_STYLE[risk]}]{risk.value}[/]",
            "yes" if f.cnsa2_compliant else "no",
            f.detector,
        )
    console.print(table)
    counts = ", ".join(f"{risk.value}={n}" for risk, n in result.counts_by_risk().items())
    console.print(f"{len(result.findings)} findings ({counts}); rules {result.rules_version}")
    for err in result.errors:
        console.print(f"[yellow]warning[/]: {err.detector} {err.path}: {err.message}")


@app.command()
def scan(
    target: Annotated[
        Path, typer.Argument(help="Directory or file to scan (source, manifests, certs, configs).")
    ],
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the ScanResult JSON here.")
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="Console output: table | json | none")
    ] = "table",
) -> None:
    """Scan a target for cryptography and classify every finding by quantum risk."""
    if fmt not in ("table", "json", "none"):
        raise typer.BadParameter("must be one of: table, json, none", param_hint="--format")
    try:
        result = run_scan(target)
    except FileNotFoundError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_USAGE) from exc
    if output is not None:
        output.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if fmt == "json":
        typer.echo(result.model_dump_json(indent=2))
    elif fmt == "table":
        _print_table(result, Console(width=200))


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
