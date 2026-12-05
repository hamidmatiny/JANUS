"""Container image definition (ADR-0018): digest-pinned bases, non-root, no Docker socket."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
ADR = (ROOT / "docs" / "adr" / "0018-release-and-distribution.md").read_text(encoding="utf-8")
CODE = [ln for ln in DOCKERFILE.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def test_every_base_image_is_pinned_by_digest_and_listed_in_the_adr() -> None:
    froms = [ln.split()[1] for ln in CODE if ln.startswith("FROM ")]
    assert len(froms) == 3
    for image in froms:
        assert re.fullmatch(r"[\w./:-]+@sha256:[0-9a-f]{64}", image), image
        assert image.split("@")[1] in ADR, image


def test_runtime_stage_is_non_root_and_runs_janus() -> None:
    runtime = DOCKERFILE.split("\nFROM ")[-1]
    users = re.findall(r"^USER (\S+)$", runtime, re.MULTILINE)
    assert users == ["10001:10001"]
    assert 'ENTRYPOINT ["janus"]' in runtime


def test_installs_from_the_lockfile_without_dev_dependencies() -> None:
    assert "uv sync --locked --no-dev --no-editable" in DOCKERFILE


def test_never_uses_the_docker_socket() -> None:
    assert not any("docker.sock" in ln for ln in CODE)


def test_image_version_label_matches_the_package_version() -> None:
    from janus import __version__

    labels = re.findall(r'org\.opencontainers\.image\.version="([^"]+)"', DOCKERFILE)
    assert labels == [__version__]
