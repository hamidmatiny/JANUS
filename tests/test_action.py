"""Composite GitHub Action (ADR-0018): pinned dependencies, no script injection, documented."""

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parent.parent
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
ADR = (ROOT / "docs" / "adr" / "0018-release-and-distribution.md").read_text(encoding="utf-8")


def _steps() -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = ACTION["runs"]["steps"]
    return steps


def test_composite_action_with_documented_inputs() -> None:
    assert ACTION["runs"]["using"] == "composite"
    assert set(ACTION["inputs"]) == {
        "path",
        "exclude",
        "sarif-file",
        "upload-sarif",
        "fail-on",
        "category",
    }
    for name, spec in ACTION["inputs"].items():
        assert spec["description"], name
        assert f"`{name}`" in ADR, name


def test_third_party_actions_are_pinned_by_full_commit_sha_listed_in_the_adr() -> None:
    uses = [s["uses"] for s in _steps() if "uses" in s]
    assert uses
    for ref in uses:
        name, _, sha = ref.partition("@")
        assert re.fullmatch(r"[0-9a-f]{40}", sha), ref
        assert sha in ADR, ref
        assert name.split("/")[0] in ADR, ref


def test_inputs_never_interpolated_into_shell() -> None:
    for step in _steps():
        if "run" in step:
            assert "${{" not in step["run"], step.get("name")
            assert step["shell"] == "bash"


def test_runs_the_locked_project_from_the_action_checkout() -> None:
    scan = next(s for s in _steps() if s.get("id") == "scan")
    assert '--project "$JANUS_ACTION_PATH" --locked --no-dev' in scan["run"]
    assert scan["env"]["JANUS_ACTION_PATH"] == "${{ github.action_path }}"


def test_dogfood_excludes_trees_that_use_crypto_on_purpose() -> None:
    """ADR-0018: tests/, lab/ and benchmarks/ hold intended crypto; dogfooding them buries
    real findings under deliberate ones."""
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    [step] = [s for s in ci["jobs"]["dogfood"]["steps"] if s.get("uses") == "./"]
    assert set(step["with"]["exclude"].split()) == {"tests", "lab", "benchmarks"}
    assert "`lab/`" in ADR
    assert '"won\'t fix"' in ADR
