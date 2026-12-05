"""Tag-only image release (ADR-0019): pinned actions, least privilege, version checks."""

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parent.parent
TEXT = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
WORKFLOW = yaml.safe_load(TEXT)
ADR = (ROOT / "docs" / "adr" / "0019-container-publishing-and-github-release.md").read_text(
    encoding="utf-8"
)


def _job() -> dict[str, Any]:
    job: dict[str, Any] = WORKFLOW["jobs"]["image"]
    return job


def test_runs_only_on_version_tags() -> None:
    on = WORKFLOW[True]  # PyYAML reads the bare key `on` as boolean True
    assert on == {"push": {"tags": ["v*"]}}


def test_every_action_is_pinned_by_full_commit_sha_listed_in_the_adr() -> None:
    uses = [s["uses"] for s in _job()["steps"] if "uses" in s]
    assert len(uses) == 6
    for ref in uses:
        _, _, sha = ref.partition("@")
        assert re.fullmatch(r"[0-9a-f]{40}", sha), ref
        assert sha in ADR, ref


def test_least_privilege_permissions() -> None:
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert _job()["permissions"] == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }
    checkout = _job()["steps"][0]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"]["persist-credentials"] is False


def test_multi_arch_push_with_sbom_provenance_and_attestation() -> None:
    [build] = [s for s in _job()["steps"] if s.get("id") == "build"]
    assert build["with"]["platforms"] == "linux/amd64,linux/arm64"
    assert build["with"]["push"] is True
    assert build["with"]["sbom"] is True
    tags = build["with"]["tags"].splitlines()
    assert tags == [
        "${{ env.IMAGE }}:${{ steps.version.outputs.version }}",
        "${{ env.IMAGE }}:latest",
    ]
    assert WORKFLOW["env"]["IMAGE"] == "ghcr.io/hamidmatiny/janus"
    [attest] = [s for s in _job()["steps"] if s.get("id") == "attest"]
    assert attest["uses"].startswith("actions/attest-build-provenance@")
    assert attest["with"]["subject-digest"] == "${{ steps.build.outputs.digest }}"


def test_tag_is_checked_against_package_version_and_image_label() -> None:
    [check] = [s for s in _job()["steps"] if s.get("id") == "version"]
    assert 'test "$tag" = "$pkg" && test "$tag" = "$label"' in check["run"]


def test_no_expression_interpolation_inside_run_scripts() -> None:
    for step in _job()["steps"]:
        assert "${{" not in step.get("run", ""), step.get("name")


def test_image_source_label_links_the_package_to_the_repository() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'org.opencontainers.image.source="https://github.com/hamidmatiny/JANUS"' in dockerfile
