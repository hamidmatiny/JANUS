"""JANUS command-line interface.

Thin shell over the engine (ADR-0001): no detection or classification logic lives here.
Commands not built yet exit with code 3 and name the phase that adds them.
"""

import json
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from janus import __version__
from janus.cbom import CbomValidationError
from janus.core.models import Finding, QuantumRisk, ScanResult
from janus.core.rules import load_ruleset
from janus.detectors.firmware.safe_extract import ExtractionLimits
from janus.engine import scan as run_scan
from janus.report import REPORT_FORMATS, ReportFormat, render
from janus.risk.assets import load_assets
from janus.risk.config import RiskConfigError, default_risk_model, load_risk_model
from janus.risk.plan import build_plan
from janus.risk.render import plan_json, plan_markdown

IMPLEMENTATION_KINDS = frozenset({"constant", "string", "static-symbol"})
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_NOT_IMPLEMENTED = 3
SCAN_FORMATS = ("table", "json", *REPORT_FORMATS, "none")
LATER_REPORT_FORMATS = {"sarif": 6, "html": 6}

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


def _evidence_kind(f: Finding) -> str:
    return f.crypto_asset.properties.get("evidence_kind", "")


def _print_table(result: ScanResult, console: Console) -> None:
    linked = [f for f in result.findings if _evidence_kind(f) == "linked-library"]
    findings = [f for f in result.findings if _evidence_kind(f) != "linked-library"]
    table = Table(title=f"JANUS scan: {result.target}", show_lines=False)
    for col in ("Location", "Algorithm", "Key size", "Risk", "CNSA 2.0", "Detector"):
        table.add_column(col, overflow="fold")
    for f in findings:
        loc = f.location.path or f.location.endpoint or ""
        if f.location.line:
            loc += f":{f.location.line}"
        risk = f.quantum_risk
        algo = f.classification.display_name
        if _evidence_kind(f) in IMPLEMENTATION_KINDS:
            algo += " (implementation present)"
        table.add_row(
            loc,
            algo,
            str(f.classification.key_size or "-"),
            f"[{_RISK_STYLE[risk]}]{risk.value}[/]",
            "yes" if f.cnsa2_compliant else "no",
            f.detector,
        )
    console.print(table)
    counts = Counter(f.quantum_risk for f in findings)
    summary = ", ".join(f"{r.value}={counts.get(r, 0)}" for r in QuantumRisk)
    console.print(f"{len(findings)} findings ({summary}); rules {result.rules_version}")
    if linked:
        libs = Table(title="Dynamically linked crypto libraries (DT_NEEDED)")
        for col in ("Binary", "Library", "Soname"):
            libs.add_column(col, overflow="fold")
        for f in linked:
            libs.add_row(f.location.path or "", f.crypto_asset.library or "", f.crypto_asset.name)
        console.print(libs)
        console.print(f"{len(linked)} linked crypto libraries (reported separately, not usage)")
    for err in result.errors:
        console.print(f"[yellow]warning[/]: {err.detector} {err.path}: {err.message}")


def _now() -> datetime:
    """The only wall-clock read in JANUS (ADR-0010): scan timestamps and the plan's as-of."""
    return datetime.now(UTC)


def _run_scan(target: Path, *, extract_firmware: bool = False) -> ScanResult:
    try:
        result = run_scan(
            target,
            extract_firmware=ExtractionLimits() if extract_firmware else None,
            started_at=_now(),
        )
        return result.model_copy(update={"finished_at": _now()})
    except FileNotFoundError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_USAGE) from exc


def _emit(text: str, output: Path | None) -> None:
    if output is None:
        typer.echo(text, nl=not text.endswith("\n"))
    else:
        output.write_text(text, encoding="utf-8")


def _render(result: ScanResult, fmt: ReportFormat) -> str:
    try:
        return render(result, fmt)
    except CbomValidationError as exc:  # pragma: no cover - guarded by round-trip tests
        typer.echo(f"error: refusing to write an invalid CBOM: {exc}", err=True)
        raise typer.Exit(code=EXIT_FAILURE) from exc


@app.command()
def scan(
    target: Annotated[
        Path, typer.Argument(help="Directory or file to scan (source, manifests, certs, configs).")
    ],
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the ScanResult JSON here.")
    ] = None,
    fmt: Annotated[
        str,
        typer.Option(
            "--format", "-f", help="Console output: table | json | cyclonedx | markdown | none"
        ),
    ] = "table",
    extract_firmware: Annotated[
        bool,
        typer.Option(
            "--extract-firmware",
            help="Unpack firmware images with unblob inside a locked-down Docker container "
            "(ADR-0009). Without it, firmware is only scanned as raw bytes.",
        ),
    ] = False,
) -> None:
    """Scan a target for cryptography and classify every finding by quantum risk."""
    if fmt not in SCAN_FORMATS:
        raise typer.BadParameter(
            f"must be one of: {', '.join(SCAN_FORMATS)}", param_hint="--format"
        )
    result = _run_scan(target, extract_firmware=extract_firmware)
    if output is not None:
        output.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if fmt == "json":
        typer.echo(result.model_dump_json(indent=2))
    elif fmt == "table":
        _print_table(result, Console(width=200))
    elif fmt in REPORT_FORMATS:
        _emit(_render(result, fmt), None)


@app.command()
def report(
    source: Annotated[
        Path,
        typer.Argument(help="ScanResult JSON from `janus scan -o`, or a directory/file to scan."),
    ],
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="cyclonedx | markdown | sarif | html")
    ] = "cyclonedx",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report here (default stdout).")
    ] = None,
) -> None:
    """Render a scan as a CycloneDX 1.6 CBOM or a Markdown report."""
    if fmt in LATER_REPORT_FORMATS:
        _not_implemented(f"report --format {fmt}", LATER_REPORT_FORMATS[fmt])
    if fmt not in REPORT_FORMATS:
        allowed = ", ".join((*REPORT_FORMATS, *LATER_REPORT_FORMATS))
        raise typer.BadParameter(f"must be one of: {allowed}", param_hint="--format")
    result = _load_scan(source)
    _emit(_render(result, fmt), output)


def _load_scan(source: Path, *, extract_firmware: bool = False) -> ScanResult:
    if source.is_file() and source.suffix == ".json":
        try:
            return ScanResult.model_validate_json(source.read_text(encoding="utf-8"))
        except ValidationError as exc:
            typer.echo(f"error: {source} is not a JANUS ScanResult: {exc}", err=True)
            raise typer.Exit(code=EXIT_USAGE) from exc
    return _run_scan(source, extract_firmware=extract_firmware)


@app.command()
def plan(
    source: Annotated[
        Path,
        typer.Argument(help="ScanResult JSON from `janus scan -o`, or a directory/file to scan."),
    ],
    assets: Annotated[
        Path | None, typer.Option("--assets", help="Asset metadata (janus-assets.yaml).")
    ] = None,
    as_of: Annotated[
        str | None,
        typer.Option(
            "--as-of", help="Plan date YYYY-MM-DD for deadline pressure (default: today)."
        ),
    ] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="markdown | json")] = "markdown",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the plan here (default stdout).")
    ] = None,
    risk_config: Annotated[
        Path | None,
        typer.Option(
            "--risk-config", help="Override risk-model YAML (validated like the default)."
        ),
    ] = None,
    graph: Annotated[
        Path | None, typer.Option("--graph", help="Also write the asset graph (node-link JSON).")
    ] = None,
) -> None:
    """Produce a prioritised PQC migration plan grouped by DoW deadline (2030 / 2031)."""
    if fmt not in ("markdown", "json"):
        raise typer.BadParameter("must be one of: markdown, json", param_hint="--format")
    try:
        when = date.fromisoformat(as_of) if as_of is not None else _now().date()
    except ValueError as exc:
        raise typer.BadParameter("expected YYYY-MM-DD", param_hint="--as-of") from exc
    try:
        model = load_risk_model(risk_config) if risk_config is not None else default_risk_model()
        asset_file = load_assets(assets)
    except RiskConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_USAGE) from exc
    result = _load_scan(source)
    migration_plan, graph_data = build_plan(result, as_of=when, assets=asset_file, model=model)
    _emit(plan_json(migration_plan) if fmt == "json" else plan_markdown(migration_plan), output)
    if graph is not None:
        graph.write_text(json.dumps(graph_data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@app.command()
def diff(
    scan_a: Annotated[Path, typer.Argument(help="Baseline ScanResult JSON or history id.")],
    scan_b: Annotated[Path, typer.Argument(help="Newer ScanResult JSON or history id.")],
) -> None:
    """Compare two scans: new, fixed and changed findings."""
    _not_implemented("diff", 6)


if __name__ == "__main__":  # pragma: no cover
    app()
