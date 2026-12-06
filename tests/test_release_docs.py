"""Release documentation stays consistent with the code (ADR-0018)."""

import re
from pathlib import Path

import yaml

from janus import __version__

ROOT = Path(__file__).parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_changelog_has_an_entry_for_this_version() -> None:
    assert re.search(
        rf"^## \[{re.escape(__version__)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", CHANGELOG, re.M
    )
    assert f"[{__version__}]: " in CHANGELOG


def test_readme_has_the_required_release_sections() -> None:
    for heading in ("## Quickstart", "## Screenshots", "## Architecture", "## Metrics",
                    "## Limitations"):  # fmt: skip
        assert f"\n{heading}\n" in README, heading
    assert "```mermaid\nflowchart" in README
    limitations = README.split("## Limitations", 1)[1].split("\n## ", 1)[0]
    for must in (
        "Not FIPS-validated",
        "not a certified compliance tool",
        "blind spots",
        "Holdout v3",
    ):
        assert must in limitations, must


def test_every_generated_block_has_its_markers() -> None:
    for name in ("metrics", "benchmark", "lab"):
        assert README.count(f"<!-- {name}:start -->") == 1, name
        assert README.count(f"<!-- {name}:end -->") == 1, name


def test_readme_images_exist() -> None:
    images = re.findall(r"!\[[^\]]*\]\(([^)]+)\)", README)
    assert images
    for rel in images:
        assert (ROOT / rel).is_file(), rel


def test_action_inputs_documented_in_the_readme_match_action_yml() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    table = README.split("| Input | Default | Meaning |", 1)[1].split("\n\n", 1)[0]
    documented = set(re.findall(r"^\| `([a-z-]+)` \|", table, re.M))
    assert documented == set(action["inputs"])
