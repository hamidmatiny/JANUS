# ADR-0019: Publishing the container image to GHCR and the GitHub Release

- Status: accepted (amends ADR-0018: "never pushed" and "no GitHub Release")
- Date: 2026-12-05

## Context

ADR-0018 kept the image local and allowed no GitHub Release until the user approved one. For
v0.9.0 the user approved:
- a GitHub Release, with the CHANGELOG 0.9.0 section as its notes;
- a multi-arch image (linux/amd64 and linux/arm64) pushed to `ghcr.io/hamidmatiny/janus`;
- build-provenance attestation and an SBOM for the image.

Constraints:
- **Zero cost.** GHCR storage and Actions minutes are free for public repositories and public
  packages.
- **Supply chain.** Every third-party action is pinned by full commit SHA. The workflow pushes
  only from tags, and never from pull requests.
- **Still no PyPI.** Publishing the action to GitHub Marketplace is a checkbox the user ticks in
  the web UI; Claude does not do it.

## Options

**Building arm64:**
1. **Native arm64 runners** plus a manifest-merge job. Faster, but needs two build jobs and a
   merge step that handles digests.
2. **QEMU emulation in one buildx job.** Slower, but it's one job and one digest, and the build
   only runs `uv sync` (pure-Python wheels plus prebuilt tree-sitter wheels for both
   architectures).

**SBOM:**
1. A separate syft step and `actions/attest-sbom`. That adds two more third-party actions.
2. **BuildKit's own SBOM generator** (`sbom: true` in `docker/build-push-action`). It attaches
   an SPDX SBOM to the image index as an attestation manifest, so it travels with the image.

## Decision

**`.github/workflows/release.yml`,** triggered on `push: tags: ["v*"]`:

1. Check out the tag without persisting credentials.
2. **Refuse a mismatched tag.** The tag minus its leading `v` must equal
   `janus.__version__`, and must equal the Dockerfile's `org.opencontainers.image.version` label.
3. Set up QEMU and buildx, and log in to GHCR with `GITHUB_TOKEN`. The job's permissions are
   `contents: read`, `packages: write`, `id-token: write` and `attestations: write`; the
   workflow default is `contents: read`.
4. Build `linux/amd64,linux/arm64` and push the tags `<version>` and `latest`, with
   `sbom: true` and `provenance: mode=max`.
5. Run `actions/attest-build-provenance` on the pushed digest with `push-to-registry: true`.
   This creates a Sigstore-signed GitHub attestation, which `gh attestation verify` can check.
6. **Smoke-test the pushed digest:** `--version` reports the tag's version, the image runs as
   uid 10001, and both platforms are present in the index.

**Pinned actions:**

| Action | Version | Commit |
|---|---|---|
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `docker/setup-qemu-action` | v4.4.0 | `99012661954931238ded8c8b007157a8430204e1` |
| `docker/setup-buildx-action` | v4.4.1 | `f87e5991a6d7451dcb8d9637bfbc97413f497069` |
| `docker/login-action` | v4.8.0 | `8aa5831fb8d48d8f76594c7ddde61ae58019f550` |
| `docker/build-push-action` | v7.4.0 | `c3c9e263c25d99ce0380d002d59b67737d91b0dc` |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` |

**The image's `org.opencontainers.image.source` label** links the GHCR package to this
repository.

**The GitHub Release** is created with `gh release create vX.Y.Z`, using that version's
CHANGELOG section as its notes, after the user approves the tag.

## Consequences

- **A new package's visibility is private by default.** The user has to make it public once,
  in the package settings, before anonymous `docker pull` works.
- **`latest` always points to the most recent tag,** including a pre-1.0 one.
- **The emulated arm64 build is slow,** taking minutes. That's acceptable for a tag-only
  workflow.
- **The local `make image` build and the CI `image` job stay as they are** (amd64, never
  pushed).
