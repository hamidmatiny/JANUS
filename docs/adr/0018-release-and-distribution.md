# ADR-0018: Release and distribution (GitHub Action, container image, v0.9.0)

- Status: accepted; image publishing and the GitHub Release amended by
  [ADR-0019](0019-container-publishing-and-github-release.md)
- Date: 2026-12-05

## Context

Phase 8 makes JANUS usable outside this repository:
- in CI, through a GitHub Action that uploads SARIF to code scanning;
- as a container image;
- with documentation and a first release tag (v0.9.0).

Constraints:
- **Zero cost.** Code-scanning upload is free for public repositories, and this repository is
  public.
- **Nothing is published to a registry.** No PyPI, no image registry, and no GitHub Release
  without the user's explicit approval.
- **Everything stays defensive and deny-by-default.**

## Options

**Action:**
1. **A Docker container action.** It needs a published image, which a registry would host;
   this is ruled out.
2. **A JavaScript action.** It adds a Node toolchain to a Python project.
3. **A composite action** that installs JANUS from the action's own checkout with uv. No
   registry is needed, and the code that runs is exactly the code at the referenced tag or
   SHA.

**Image base:**
1. **distroless.** No shell, but Python wheels and libmagic-style tools are harder.
2. **`python:3.12-slim-bookworm` pinned by digest,** with uv copied from its own
   digest-pinned image.

## Decision

### Composite action (`action.yml`)

**Inputs:**

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan. SARIF URIs are relative to it, so for code scanning it should be the repository root. |
| `exclude` | (empty) | Newline-separated paths, relative to `path`, to skip (planted fixtures, vendored code). |
| `sarif-file` | `janus.sarif` | Where the SARIF is written. |
| `upload-sarif` | `true` | Upload to GitHub code scanning (needs `security-events: write`). |
| `fail-on` | (empty) | Comma-separated risk classes. The step fails if any finding has one of them, for example `BROKEN_CLASSICAL,QUANTUM_VULNERABLE`. Empty never fails. |
| `category` | `janus` | Code-scanning category. |

**Steps:**
1. `astral-sh/setup-uv`, pinned by commit SHA.
2. `uv run --project "$GITHUB_ACTION_PATH" --locked janus scan …`. This uses `uv.lock` from
   the action's own tree, so the dependency versions are exactly the tested ones.
3. `janus report … -f sarif`.
4. `github/codeql-action/upload-sarif`, pinned by SHA.

**Pinned third-party actions:**

| Action | Version | Commit |
|---|---|---|
| `astral-sh/setup-uv` | v10.4.2 | `36300bab3f61b84e19f32b6bd26b7897f3c7e951` |
| `github/codeql-action/upload-sarif` | v4.39.5 | `915412ff23e8b7659517e607487dbeae018f2934` |

**Inputs reach the shell only through environment variables,** never `${{ }}` interpolation
inside `run:` scripts, to avoid script injection.

**The action scans files only.** TLS probing and firmware extraction need Docker and an
allowlist, and stay explicit CLI features. The action does not expose them.

**Two new CLI options support the action:**
- `janus scan --exclude PATH` (repeatable). The path is relative to the target, and absolute
  paths and `..` are refused. A matching directory is pruned.
- `janus scan --fail-on CLASSES`. Exit 1 when any finding's risk class is in the list. An
  unknown class name is a usage error (exit 2).

**Dogfooding.** A `dogfood` CI job runs `uses: ./` on this repository. It uploads the SARIF
under category `janus-dogfood` and uses `fail-on: ""` (informational).

It excludes three trees that use cryptography on purpose:
- `tests/`: planted fixtures and generated test certificates;
- `lab/`: the PQC lab harness, which generates RSA, ECDSA, ML-DSA and SLH-DSA keys to measure
  them;
- `benchmarks/`: the labelled corpora.

Scanning them reports intended crypto as alerts and buries real findings. *(Amended in 0.10.1:
before that release only `tests/fixtures` and `benchmarks` were excluded.)*

**SHA-256 inside `src/`** is used only for identifiers and integrity pins:
- stable finding IDs (`core/models.py`, `finding_id`);
- CBOM `bom-ref` short IDs (`cbom/builder.py`);
- unresolved-site fingerprints (`report/sarif.py`);
- pins on the vendored CycloneDX and SARIF schemas (`cbom/validate.py`, `report/sarif.py`).

These are not migrated. Changing the hash would change every finding ID, which `janus diff`
and code scanning rely on, and the schema pins are part of ADR-0007 and ADR-0013. Their
code-scanning alerts are dismissed as "won't fix", with this reason.

### Container image (`Dockerfile`)

- **Base:** `python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64`
  (Python 3.12.16).
- **uv:** copied from `ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af`.
- **Install:** `uv sync --locked --no-dev --no-editable` into `/opt/janus`.
- **Labels:** OCI labels including `org.opencontainers.image.version`, which a test keeps
  equal to `janus.__version__`.
- **Runtime:**
  - a non-root user, `janus` (uid 10001);
  - `WORKDIR /scan`;
  - `ENTRYPOINT ["janus"]`.
- **Recommended run:** `docker run --rm --read-only --network none -v "$PWD:/scan:ro" janus scan /scan`.
- **TLS probing and firmware extraction are not supported inside the image.** They need the
  host's Docker. Mounting the Docker socket into a scanner would give it root on the host, so
  the documentation says to run those modes from the host CLI instead.
- **The image is built locally and in CI;** it is never pushed. A CI job builds it for
  linux/amd64, runs it non-root, read-only and offline against `tests/fixtures/source`, and
  checks that findings are produced.

### Screenshots

The README screenshots are made by `make screenshots`:
1. JANUS scans the dev corpus.
2. It renders the HTML report with a fixed `--as-of`.
3. Headless Chromium renders the page in `docs/screenshots/Dockerfile`. That image is the
   same pinned Debian base and snapshot date as the benchmark build image, and Chromium runs
   offline (`--network none`) and read-only.

The PNGs are committed. They illustrate the report and are not a source of numbers; the README
numbers come from `make metrics`. The minimal `chromedp/headless-shell` image was tried
first and rejected: it hung on every headless command, even `--dump-dom about:blank`.

### Versioning and release

- **The first release is v0.9.0, not v1.0.0.** Holdout v2 (real open-source code, ADR-0017)
  measured recall at 12 %, which does not support a stable label. 1.0.0 is gated on an
  accuracy round measured on a new, independent holdout: detectors are improved against
  fixtures and the dev set, then a fresh holdout is labelled, committed before any run and
  scored once.
- **SemVer.** Before 1.0.0, a minor version may change public interfaces; the CHANGELOG
  says so when it does. Public interfaces covered by SemVer:
  - the CLI commands and options;
  - the ScanResult JSON (`schema_version`);
  - the rule file formats (`schema_version`).
  The **policy** (`algorithms.yaml` `version`) is versioned separately, by CalVer.
- **`CHANGELOG.md`** follows Keep a Changelog.
- **The tag is created only after the user verifies the release commit.** No GitHub Release,
  no PyPI upload and no image push without explicit approval.

## Consequences

- **Consumers reference the action by tag or SHA.** The action's code and lockfile are what
  runs, so a SHA pin is fully reproducible.
- **The first `uv run` in a consumer job resolves from `uv.lock`,** which costs a little
  time. setup-uv's cache helps.
- **Code scanning shows JANUS findings in this repository.** They are informational
  inventory, not vulnerabilities in JANUS. The README explains how to read them.
