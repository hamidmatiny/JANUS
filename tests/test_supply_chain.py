"""Supply-chain hygiene: every action reference is SHA-pinned (so Dependabot updates keep the
pin), Dependabot covers actions and uv weekly, and SECURITY.md says how to report."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent
WORKFLOW_FILES = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")), ROOT / "action.yml"]


def test_every_action_reference_is_pinned_by_full_commit_sha() -> None:
    refs = []
    for path in WORKFLOW_FILES:
        refs += re.findall(r"^\s*-?\s*uses:\s*(\S+)", path.read_text(encoding="utf-8"), re.M)
    assert refs
    for ref in refs:
        if ref.startswith("./"):
            continue  # this repository's own action (dogfood)
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), ref


def test_dependabot_updates_actions_and_uv_weekly() -> None:
    cfg = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    eco = {u["package-ecosystem"]: u for u in cfg["updates"]}
    assert set(eco) == {"github-actions", "uv"}
    assert all(u["schedule"]["interval"] == "weekly" for u in cfg["updates"])


def test_security_policy_points_to_private_reporting() -> None:
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "latest 0.x" in text
    assert "private vulnerability reporting" in text
    assert "security/advisories/new" in text
    assert "within 7 days" in text
    assert "## Benchmark manifests are not dependencies" in text
