# Changelog

All notable changes to JANUS are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the CLI, the ScanResult JSON
(`schema_version`) and the rule file formats.

The classification **policy** (`src/janus/rules/algorithms.yaml` `version`) is versioned
separately, by CalVer: a policy change can alter results without a JANUS version change.

## [Unreleased]

## [0.10.1] - 2026-12-06

Patch release. Detection scores are unchanged on every benchmark set.

### Fixed

- **A project function's result is no longer reported as an algorithm.** For example,
  `EVP_DigestSignInit_ex(ctx, NULL, digest_for(alg), ...)` produced a finding named
  `digest_for`. A call's result now names an algorithm only when the call is a recognised API
  object; otherwise the call is listed as an unresolved review item. This affected C and Java.
- **SARIF:** the shared `JANUS.unmatched` rule took its description from the first
  unclassified finding, which mislabelled unrelated alerts (for example, dependency findings
  appeared as "digest_for"). It now describes the class. Unresolved-site notes now carry a
  stable fingerprint.

### Changed

- **The dogfood scan excludes `tests/` and `lab/`**, as well as `benchmarks/`, because they
  use cryptography on purpose (ADR-0018). The SHA-256 uses in `src/` (finding IDs, CBOM
  references, schema pins) are documented as identifiers, not migration targets.
- **Every action reference in `ci.yml` is pinned by full commit SHA,** like `release.yml` and
  `action.yml`. A test enforces this for all workflows.

### Added

- **`SECURITY.md`:** supported versions, private vulnerability reporting and response times.
- **`.github/dependabot.yml`:** weekly updates for GitHub Actions and uv.

## [0.10.0] - 2026-12-05

Phase 9 accuracy round ([ADR-0020](docs/adr/0020-release-gate-1.0.0.md),
[ADR-0021](docs/adr/0021-holdout-v3-real-code.md),
[ADR-0022](docs/adr/0022-phase9-analysis-and-candidates.md)). Policy `2026.12.5`. The 1.0.0
gate was **not met**: on the new holdout v3, recall and precision stayed far below the gate
(see the README's Metrics), so this release is 0.10.0 as ADR-0020 prescribes. The fixes
raised the dev sets much more than holdout v3.

### Added

- **Holdout v3:** 7 new real open-source projects, scored once with v0.9.0 (sealed baseline)
  and once with this code. It is now the headline set; holdout v1 and holdout v2 ("dev set 2")
  are dev sets (ADR-0006 amendment 2).
- **Complete API families:** Go crypto/rsa, crypto/ecdsa, crypto/ed25519, crypto/mldsa and
  crypto/x509 PKCS #1 / SEC 1 encodings; Go `crypto.Hash` constants used as values; Node
  `crypto.sign`/`verify`/`scrypt`; Python `hashlib.scrypt`/`file_digest`; the OpenSSL 3
  name-string APIs (fetch, raw keys, decoders, DigestSign/VerifyInit_ex, OSSL_PARAM digests).
- **OpenSSL cipher-string family keywords** (`EECDH+AES`) are expanded with a table generated
  from the pinned OpenSSL 3.5.9.
- **Same-file analysis:** constant propagation, defaults, Go struct tables read through a
  field, and finite string concatenation in JavaScript. Results that may be one of several
  algorithms are **candidate** findings, shown as possible in every output.
- **Policy 2026.12.5:** ARIA, SEED, LEA, Kuznyechik and Magma.
- **`jwk-to-pem`** is recognised as a crypto library.

### Changed

- **ScanResult `schema_version` 2:** crypto calls whose algorithm cannot be resolved are now
  `unresolved` review items (reported in Markdown, HTML, SARIF as notes, and CBOM metadata)
  instead of placeholder findings named `<api>(<dynamic>)`. Version 1 files still load.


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

[Unreleased]: https://github.com/hamidmatiny/JANUS/compare/v0.10.1...HEAD
[0.10.1]: https://github.com/hamidmatiny/JANUS/releases/tag/v0.10.1
[0.10.0]: https://github.com/hamidmatiny/JANUS/releases/tag/v0.10.0
[0.9.0]: https://github.com/hamidmatiny/JANUS/releases/tag/v0.9.0
