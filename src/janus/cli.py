"""JANUS command-line interface.

Thin shell over the engine (ADR-0001): no detection or classification logic lives here.
Commands not built yet exit with code 3 and name the phase that adds them.
"""

import json
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from janus import __version__
from janus.cbom import CbomValidationError
from janus.core.evidence import possible_suffix
from janus.core.models import Finding, QuantumRisk, ScanResult
from janus.core.rules import load_ruleset
from janus.detectors.firmware.safe_extract import ExtractionLimits
from janus.diff import diff_json, diff_markdown, diff_scans
from janus.engine import merge, scan_tls
from janus.engine import scan as run_scan
from janus.history import HistoryError
from janus.history import load as load_history
from janus.history import save as save_history
from janus.report import REPORT_FORMATS, ReportFormat, render
from janus.report.sarif import SarifValidationError
from janus.risk.assets import AssetsFile, load_assets
from janus.risk.config import RiskConfigError, default_risk_model, load_risk_model
from janus.risk.plan import build_plan
from janus.risk.render import plan_json, plan_markdown
from janus.tls.allowlist import RefusedError, load_allowlist
from janus.tls.probe import Prober, TLSProbeError
from janus.tls.scanner import preflight

IMPLEMENTATION_KINDS = frozenset({"constant", "string", "static-symbol"})
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_REFUSED = 4  # a TLS target was not allowlisted; nothing was probed (ADR-0012)
SCAN_FORMATS = ("table", "json", "cyclonedx", "markdown", "sarif", "none")

app = typer.Typer(
    name="janus",
    help=(
        "JANUS: find every piece of cryptography, classify its quantum risk, emit a "
        "CycloneDX 1.6 CBOM and a CNSA 2.0 migration plan. Defensive use only."
    ),
    no_args_is_help=True,
    add_completion=False,
)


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
        algo += possible_suffix(f)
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
    if result.unresolved:
        console.print(
            f"{len(result.unresolved)} crypto call(s) with an unresolved algorithm "
            "(needs review; not counted as findings): see `janus report -f md`"
        )
    for err in result.errors:
        console.print(f"[yellow]warning[/]: {err.detector} {err.path}: {err.message}")


def _now() -> datetime:
    """The only wall-clock read in JANUS (ADR-0010): scan timestamps and the plan's as-of."""
    return datetime.now(UTC)


def _exclude_paths(values: list[str]) -> frozenset[str]:
    """Relative POSIX paths only: absolute paths and '..' are refused (ADR-0018)."""
    out: set[str] = set()
    for raw in values:
        for value in (v.strip() for v in raw.splitlines()):
            if not value:
                continue
            p = PurePosixPath(value.replace("\\", "/"))
            if p.is_absolute() or ".." in p.parts or value.startswith("~"):
                raise typer.BadParameter(
                    f"{value!r}: must be relative to TARGET", param_hint="--exclude"
                )
            norm = p.as_posix().removeprefix("./").rstrip("/")
            if norm and norm != ".":
                out.add(norm)
    return frozenset(out)


def _risk_classes(value: str | None) -> frozenset[QuantumRisk]:
    if not value or not value.strip():
        return frozenset()
    names = [n.strip().upper() for n in value.split(",") if n.strip()]
    valid = {r.value for r in QuantumRisk}
    bad = [n for n in names if n not in valid]
    if bad:
        raise typer.BadParameter(
            f"unknown risk class {', '.join(bad)}; use {', '.join(r.value for r in QuantumRisk)}",
            param_hint="--fail-on",
        )
    return frozenset(QuantumRisk(n) for n in names)


def _run_scan(
    target: Path, *, extract_firmware: bool = False, exclude_paths: frozenset[str] = frozenset()
) -> ScanResult:
    try:
        result = run_scan(
            target,
            extract_firmware=ExtractionLimits() if extract_firmware else None,
            started_at=_now(),
            exclude_paths=exclude_paths,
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


def _render(
    result: ScanResult,
    fmt: ReportFormat,
    *,
    as_of: date | None = None,
    assets: AssetsFile | None = None,
) -> str:
    try:
        return render(result, fmt, as_of=as_of, assets=assets)
    except (CbomValidationError, SarifValidationError) as exc:  # pragma: no cover - tested
        typer.echo(f"error: refusing to write an invalid {fmt} document: {exc}", err=True)
        raise typer.Exit(code=EXIT_FAILURE) from exc


def _as_of(text: str | None) -> date:
    try:
        return date.fromisoformat(text) if text is not None else _now().date()
    except ValueError as exc:
        raise typer.BadParameter("expected YYYY-MM-DD", param_hint="--as-of") from exc


def _tls_scan(endpoints: list[str], targets: Path | None, network: str | None) -> ScanResult:
    try:
        allowlist = load_allowlist(targets)
        preflight(endpoints, allowlist)  # refuse before any DNS query or handshake
        result = scan_tls(
            endpoints, allowlist=allowlist, prober=Prober(network=network), started_at=_now()
        )
    except RefusedError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_REFUSED) from exc
    except TLSProbeError as exc:
        typer.echo(f"error: TLS probing unavailable: {exc}", err=True)
        raise typer.Exit(code=EXIT_FAILURE) from exc
    return result.model_copy(update={"finished_at": _now()})


@app.command()
def scan(
    target: Annotated[
        Path | None,
        typer.Argument(
            help="Directory or file to scan (source, manifests, certs, configs, ELF, firmware)."
        ),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the ScanResult JSON here.")
    ] = None,
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Console output: table | json | cyclonedx | markdown | sarif | none",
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
    tls: Annotated[
        list[str] | None,
        typer.Option("--tls", help="Probe a TLS endpoint host[:port] (allowlist-gated, ADR-0012)."),
    ] = None,
    targets: Annotated[
        Path | None,
        typer.Option("--targets", help="TLS allowlist (janus-targets.yaml); default: local only."),
    ] = None,
    tls_network: Annotated[
        str | None,
        typer.Option("--tls-network", help="Docker network to resolve and probe TLS targets in."),
    ] = None,
    history: Annotated[
        Path | None, typer.Option("--history", help="Append this scan to a SQLite history DB.")
    ] = None,
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            help="Skip this path, relative to TARGET (repeatable); a directory is pruned.",
        ),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit 1 if any finding has one of these risk classes (comma-separated), "
            "e.g. BROKEN_CLASSICAL,QUANTUM_VULNERABLE.",
        ),
    ] = None,
) -> None:
    """Scan files and/or allowlisted TLS endpoints and classify every finding by quantum risk."""
    if fmt not in SCAN_FORMATS:
        raise typer.BadParameter(
            f"must be one of: {', '.join(SCAN_FORMATS)}", param_hint="--format"
        )
    if target is None and not tls:
        raise typer.BadParameter("give a TARGET path and/or --tls endpoints", param_hint="TARGET")
    excluded = _exclude_paths(exclude or [])
    gate = _risk_classes(fail_on)
    result = _tls_scan(tls, targets, tls_network) if tls else None
    if target is not None:
        files = _run_scan(target, extract_firmware=extract_firmware, exclude_paths=excluded)
        result = files if result is None else merge(files, result)
    assert result is not None  # noqa: S101 - guaranteed by the argument check above
    if history is not None:
        typer.echo(f"history: saved scan {save_history(history, result)} to {history}", err=True)
    if output is not None:
        output.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if fmt == "json":
        typer.echo(result.model_dump_json(indent=2))
    elif fmt == "table":
        _print_table(result, Console(width=200))
    elif fmt in ("cyclonedx", "markdown", "sarif"):
        _emit(_render(result, fmt), None)  # type: ignore[arg-type]
    hits = sum(1 for f in result.findings if f.quantum_risk in gate)
    if hits:
        names = ", ".join(sorted(r.value for r in gate))
        typer.echo(f"fail-on: {hits} finding(s) with risk in {{{names}}}", err=True)
        raise typer.Exit(code=EXIT_FAILURE)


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
    as_of: Annotated[
        str | None,
        typer.Option("--as-of", help="HTML: plan date YYYY-MM-DD (default: today)."),
    ] = None,
    assets: Annotated[
        Path | None, typer.Option("--assets", help="HTML: asset metadata (janus-assets.yaml).")
    ] = None,
) -> None:
    """Render a scan as a CycloneDX 1.6 CBOM, Markdown, SARIF 2.1.0 or HTML report."""
    if fmt not in REPORT_FORMATS:
        raise typer.BadParameter(
            f"must be one of: {', '.join(REPORT_FORMATS)}", param_hint="--format"
        )
    when = _as_of(as_of) if fmt == "html" else None
    try:
        asset_file = load_assets(assets) if fmt == "html" else None
    except RiskConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_USAGE) from exc
    result = _load_scan(source)
    _emit(_render(result, fmt, as_of=when, assets=asset_file), output)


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
    when = _as_of(as_of)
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


def _load_side(ref: str, history: Path | None) -> ScanResult:
    if ref.isdigit() and history is not None:
        try:
            return load_history(history, int(ref))
        except HistoryError as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(code=EXIT_USAGE) from exc
    path = Path(ref)
    if not path.is_file():
        typer.echo(f"error: {ref} is not a ScanResult JSON file or history id", err=True)
        raise typer.Exit(code=EXIT_USAGE)
    return _load_scan(path)


@app.command()
def diff(
    scan_a: Annotated[str, typer.Argument(help="Baseline ScanResult JSON or history id.")],
    scan_b: Annotated[str, typer.Argument(help="Newer ScanResult JSON or history id.")],
    history: Annotated[
        Path | None, typer.Option("--history", help="SQLite history DB for numeric ids.")
    ] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="markdown | json")] = "markdown",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the diff here (default stdout).")
    ] = None,
    fail_on_new: Annotated[
        bool, typer.Option("--fail-on-new", help="Exit 1 if B has new findings needing action.")
    ] = False,
) -> None:
    """Compare two scans by stable finding id: new, fixed and changed findings (ADR-0014)."""
    if fmt not in ("markdown", "json"):
        raise typer.BadParameter("must be one of: markdown, json", param_hint="--format")
    d = diff_scans(_load_side(scan_a, history), _load_side(scan_b, history))
    _emit(diff_json(d) if fmt == "json" else diff_markdown(d), output)
    if fail_on_new and d.new_needing_action:
        raise typer.Exit(code=EXIT_FAILURE)


if __name__ == "__main__":  # pragma: no cover
    app()
