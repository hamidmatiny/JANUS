# Changelog

All notable changes to JANUS are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the CLI, the ScanResult JSON
(`schema_version`) and the rule file formats.

The classification **policy** (`src/janus/rules/algorithms.yaml` `version`) is versioned
separately, by CalVer: a policy change can alter results without a JANUS version change.

## [Unreleased]

## [0.9.0] - 2026-12-05

First public release, deliberately **not** 1.0. Policy `2026.12.4`. Every planned phase is
complete, but holdout v2 (real open-source code) measures recall at 12 %, which does not support
a stable label. **1.0.0 is gated on an accuracy round measured on a new, independent holdout**
(labels committed before any run; v2 is not reused for tuning).

### Added

- **Detectors** ([ADR-0004](docs/adr/0004-tree-sitter-source-detection.md),
  [ADR-0005](docs/adr/0005-detector-interface.md)):
  - source code: Python, Java, Go, C/C++, JavaScript/TypeScript, using tree-sitter with
    import-aware API matching;
  - dependency manifests and lockfiles;
  - certificates and keys (never decrypted, never stored);
  - configs: sshd/ssh, nginx, Apache, openssl.cnf, java.security, Terraform.
- **Binaries and firmware:** an ELF detector that reports linked libraries, imported or
  defined symbols, constants and banners as separate evidence kinds. Firmware extraction uses
  unblob, opt-in only, inside a locked-down, digest-pinned container with enforced limits
  ([ADR-0008](docs/adr/0008-binary-detection.md),
  [ADR-0009](docs/adr/0009-firmware-extraction-sandbox.md)).
- **Classification:**
  - one versioned policy file with a source note per entry;
  - six quantum-risk classes and a separate CNSA 2.0 flag
    ([ADR-0002](docs/adr/0002-algorithm-rules-as-versioned-data.md)).
- **Outputs:**
  - a CycloneDX 1.6 CBOM, validated against the vendored, SHA-pinned schema
    ([ADR-0007](docs/adr/0007-cyclonedx-cbom-mapping.md));
  - Markdown reports;
  - SARIF 2.1.0, schema-validated with relative URIs;
  - a self-contained HTML report: autoescaped, no JavaScript, CSP `default-src 'none'`
    ([ADR-0013](docs/adr/0013-sarif-and-html-reports.md)).
- **`janus plan`:**
  - a multiplicative risk model (risk, exposure, Mosca's inequality, deadline pressure), with
    an explicit `--as-of` date and worst-case scoring for unknown parameters;
  - a migration map to CNSA 2.0 replacements with transition options;
  - grouping by the DoW deadlines, 2030-12-31 and 2031-12-31
    ([ADR-0010](docs/adr/0010-risk-model.md), [ADR-0011](docs/adr/0011-migration-map.md)).
- **TLS scanning** (`janus scan --tls`): deny-by-default allowlist. The hostname is checked
  before DNS, every resolved IP is checked, JANUS connects to the verified IP, and there are at
  most three normal handshakes from a digest-pinned OpenSSL 3.5 container
  ([ADR-0012](docs/adr/0012-tls-probing.md)).
- **Scan history** in SQLite, and `janus diff` with new, fixed and changed findings by stable
  id ([ADR-0014](docs/adr/0014-history-and-diff.md)).
- **PQC verification lab:**
  - ML-KEM-1024, ML-DSA-87 and SLH-DSA-SHA2-256s on pinned OpenSSL 3.5.9: round trips,
    tamper tests, NIST ACVP known-answer vectors, and sizes against the FIPS 203/204/205
    tables;
  - `make lab-bench` timings (median and IQR, one machine, native only);
  - a test that following the plan moves a TLS endpoint from QUANTUM_VULNERABLE to HYBRID
    ([ADR-0015](docs/adr/0015-pqc-verification-lab.md),
    [ADR-0016](docs/adr/0016-lab-benchmark-methodology.md)).
- **Benchmarks:**
  - a dev set and holdout v1 (hand-written);
  - holdout v2: 7 real open-source projects, pinned by commit and SHA-256 and fetched at
    benchmark time, with labels committed before any run and spot-checked by an independent
    reviewer ([ADR-0006](docs/adr/0006-benchmark-methodology.md),
    [ADR-0017](docs/adr/0017-holdout-v2-real-code.md)).
- **Distribution** ([ADR-0018](docs/adr/0018-release-and-distribution.md)):
  - a composite GitHub Action (`action.yml`) that scans, writes SARIF and uploads to code
    scanning, with an optional `fail-on` gate; its dependencies are pinned by SHA and this
    repository dogfoods it;
  - a container image built from digest-pinned bases, running as a non-root user and offline,
    published as `ghcr.io/hamidmatiny/janus` (linux/amd64 and linux/arm64) with an SBOM and a
    signed build-provenance attestation
    ([ADR-0019](docs/adr/0019-container-publishing-and-github-release.md));
  - `janus scan --exclude PATH` and `janus scan --fail-on CLASSES`.
- **Quality gates:**
  - `make mutation`, where every safety-relevant test must fail when its check is broken;
  - `make metrics`, which generates every number in the README.

### Known limitations

See the README's [Limitations](README.md#limitations): JANUS is not FIPS-validated and is not a
certified compliance tool. Holdout v2 recall shows the main detection gaps: algorithms chosen
at run time, algorithms named in data, library defaults and wrappers.

[Unreleased]: https://github.com/hamidmatiny/JANUS/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/hamidmatiny/JANUS/releases/tag/v0.9.0
