"""CLI surface tests (Phase 1: command stubs)."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from janus import __version__
from janus.cli import app
from janus.core.rules import load_ruleset
from tests.conftest import FIXTURES, plain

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


def test_scan_table_output() -> None:
    result = runner.invoke(app, ["scan", str(FIXTURES / "source" / "python")])
    assert result.exit_code == 0, result.output
    out = plain(result.output)
    assert "crypto_usage.py:20" in out
    assert "BROKEN_CLASSICAL" in out
    assert "findings (" in out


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


# ------------------------------------------------------------- --exclude / --fail-on (ADR-0018)


def _tree(root: Path) -> Path:
    (root / "vendor").mkdir(parents=True)
    (root / "sub").mkdir()
    (root / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    (root / "vendor" / "lib.py").write_text(
        "import hashlib\nhashlib.sha1(b'x')\n", encoding="utf-8"
    )
    (root / "sub" / "keep.py").write_text(
        "import hashlib\nhashlib.sha512(b'x')\n", encoding="utf-8"
    )
    (root / "sub" / "skip.py").write_text(
        "import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8"
    )
    return root


def _paths(root: Path, *args: str) -> set[str]:
    out = root.parent / "out.json"
    r = runner.invoke(app, ["scan", str(root), "-f", "none", "-o", str(out), *args])
    assert r.exit_code == 0, r.output
    doc = json.loads(out.read_text(encoding="utf-8"))
    return {f["location"]["path"] for f in doc["findings"]}


def test_exclude_prunes_relative_directories_and_files(tmp_path: Path) -> None:
    root = _tree(tmp_path / "t")
    assert _paths(root) == {"app.py", "vendor/lib.py", "sub/keep.py", "sub/skip.py"}
    assert _paths(root, "--exclude", "vendor", "--exclude", "./sub/skip.py") == {
        "app.py", "sub/keep.py",
    }  # fmt: skip
    # newline-separated values (how the GitHub Action passes its `exclude` input)
    assert _paths(root, "--exclude", "vendor/\nsub/skip.py\n") == {"app.py", "sub/keep.py"}


@pytest.mark.parametrize("bad", ["/etc", "../outside", "sub/../../x", "~/secrets"])
def test_exclude_refuses_paths_outside_the_target(tmp_path: Path, bad: str) -> None:
    root = _tree(tmp_path / "t")
    r = runner.invoke(app, ["scan", str(root), "-f", "none", "--exclude", bad])
    assert r.exit_code == 2
    assert "must be relative to TARGET" in plain(r.output)


def test_fail_on_exits_1_only_for_listed_risk_classes(tmp_path: Path) -> None:
    root = _tree(tmp_path / "t")
    hit = runner.invoke(
        app, ["scan", str(root), "-f", "none", "--fail-on", "hybrid,BROKEN_CLASSICAL"]
    )
    assert hit.exit_code == 1
    assert "fail-on: 2 finding(s) with risk in {BROKEN_CLASSICAL, HYBRID}" in plain(hit.output)
    miss = runner.invoke(app, ["scan", str(root), "-f", "none", "--fail-on", "HYBRID"])
    assert miss.exit_code == 0, miss.output
    empty = runner.invoke(app, ["scan", str(root), "-f", "none", "--fail-on", " "])
    assert empty.exit_code == 0, empty.output
    bad = runner.invoke(app, ["scan", str(root), "-f", "none", "--fail-on", "BROKEN"])
    assert bad.exit_code == 2
    assert "unknown risk class BROKEN" in plain(bad.output)
