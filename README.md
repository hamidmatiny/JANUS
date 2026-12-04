# JANUS

> Janus, the two-faced Roman god, looks at classical and post-quantum cryptography at the same time.

**JANUS** is a free, open-source, **defensive** cryptographic inventory tool. It finds the
cryptography in source code, dependencies, ELF binaries, firmware images, certificate stores,
configuration files and (allowlisted) TLS endpoints. It classifies every finding by quantum
risk, emits a **CycloneDX 1.6 CBOM**, and produces a prioritised **post-quantum migration plan**
aligned to the US Department of War PQC deadlines and **NSA CNSA 2.0**.

> **Status:** Phase 3 of 8. `janus scan` works for source code (Python, Java, Go, C/C++,
> JavaScript/TypeScript), dependency manifests, certificates/keys and configuration files.
> `janus report` emits a schema-validated CycloneDX 1.6 CBOM or a Markdown report.
> `plan` and `diff` arrive in later phases.

## Why

- **Shor's algorithm** running on a cryptographically relevant quantum computer (CRQC) breaks
  RSA, DSA, Diffie-Hellman, ECDH, ECDSA and EdDSA. **Grover's algorithm** roughly halves the
  effective strength of symmetric keys and hash functions.
- **Harvest now, decrypt later:** adversaries can record encrypted traffic today and decrypt it
  once a CRQC exists, so long-lived secrets are already exposed.
- The DoW PQC strategy and the related executive order / OMB guidance make a **cryptographic
  inventory the mandatory first step**: high-impact systems must migrate by 2030-12-31 and all
  systems by 2031-12-31. Inventory is the bottleneck. Legacy estates are undocumented, and
  **embedded firmware**, which dominates defence platforms, is poorly served by commercial tools.
- Defence contractors face upcoming CMMC / FAR requirements tied to quantum-resistant algorithms.

JANUS targets that gap with a free, auditable, CI-friendly inventory and planning tool that has
first-class firmware/binary support.

## Classification model

Every finding gets exactly one `quantum_risk` class, plus a separate `cnsa2_compliant` flag.

| Class | Meaning | Examples |
|---|---|---|
| `BROKEN_CLASSICAL` | Already unsafe today | MD5, SHA-1 (signatures), DES, 3DES, RC4, RSA < 2048, export ciphers |
| `QUANTUM_VULNERABLE` | Broken by Shor | RSA, DSA, DH/FFDHE, ECDH, ECDSA, EdDSA, X25519/X448 alone |
| `QUANTUM_WEAKENED` | Grover-reduced, below CNSA 2.0 | AES-128/192, SHA-256 |
| `PQC_SAFE` | NIST PQC / quantum-adequate | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, AES-256, SHA-384/512 |
| `HYBRID` | Classical + PQC combined | X25519MLKEM768, composite ML-DSA signatures |
| `UNKNOWN` | Crypto found, parameters unknown | needs manual review |

`cnsa2_compliant` is true only for the CNSA 2.0 suite: ML-KEM-1024, ML-DSA-87, AES-256,
SHA-384/512, and LMS/XMSS (firmware signing).

All mappings live in one versioned data file, [`src/janus/rules/algorithms.yaml`](src/janus/rules/algorithms.yaml),
with a source note per entry ([ADR-0002](docs/adr/0002-algorithm-rules-as-versioned-data.md)).

## Architecture

See [ADR-0001](docs/adr/0001-architecture.md).

```mermaid
flowchart LR
    T[Target: path / image / endpoint] --> D[Detectors<br/>source · deps · certs · config<br/>binary · firmware · tls]
    D -->|observations| C[Classifier<br/>rules/algorithms.yaml]
    C --> R[Risk engine<br/>Mosca + priority]
    R --> G[Graph<br/>networkx]
    G --> O[Outputs<br/>CycloneDX 1.6 · SARIF · HTML · Markdown · plan]
```

## Usage

```bash
uv run janus scan ./path/to/repo              # table of findings
uv run janus scan ./path/to/repo -o scan.json # also write the ScanResult JSON
uv run janus scan ./path/to/repo -f json      # JSON to stdout
uv run janus report scan.json -o cbom.cdx.json           # CycloneDX 1.6 CBOM (schema-validated)
uv run janus report scan.json -f markdown -o report.md   # Markdown report
uv run janus report ./path/to/repo -f markdown           # scan and render in one step
```

The CBOM has one `cryptographic-asset` component per distinct algorithm, certificate, key or
protocol, and one `evidence.occurrences[]` entry per finding. Quantum-risk class, CNSA 2.0 flag
and replacement hint travel as `janus:` properties
([ADR-0007](docs/adr/0007-cyclonedx-cbom-mapping.md)).

What `scan` looks at today:

| Detector | Inputs |
|---|---|
| `source` | tree-sitter parsing of `.py .java .go .c .h .cpp .js .ts .tsx …`; import-aware API matching ([ADR-0004](docs/adr/0004-tree-sitter-source-detection.md)) |
| `deps` | requirements*.txt, pyproject.toml, poetry/uv/Pipfile locks, package(-lock).json, go.mod, pom.xml, build.gradle, Cargo.toml/lock, conanfile.txt, vcpkg.json, CMakeLists.txt |
| `certs` | PEM/DER X.509, CSRs, PKCS#8/PKCS#1/SEC1 keys, PKCS#12, DH params, OpenSSH keys, authorized_keys. Never decrypts, never stores key material |
| `config` | sshd/ssh_config, nginx, Apache mod_ssl, openssl.cnf, java.security, Terraform KMS/key resources |

## Development

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12.

```bash
make install        # uv sync
make ci             # ruff, ruff format --check, mypy --strict, pytest (coverage >= 85 %)
uv run janus --help
make benchmark      # scores the detectors on benchmarks/corpus -> benchmarks/results.json
make metrics        # regenerates metrics/metrics.json (tests, coverage, benchmark) from real runs
```

Distribution name: `janus-pqc` (import name `janus`).

## Metrics

Every number published here is generated by `make metrics` from real runs. Nothing is written by
hand.

### Detection benchmark

Scored on `benchmarks/corpus/` ([ADR-0006](docs/adr/0006-benchmark-methodology.md)): new
mini-projects, separate from the test fixtures, whose labels were committed before JANUS first
ran on them. The corpus is small, so treat these numbers as indicative. Hard cases are included
on purpose: key sizes passed through function parameters, crypto behind wrappers, aliased
imports, mixed-strength configs and files with no crypto. Every miss is listed in
`benchmarks/results.json`.

<!-- benchmark:start -->
Corpus v1: 6 items, 115 labels (rules 2026.12.2, JANUS 0.1.0, commit 8459d8c). Generated by `make benchmark`; do not edit by hand.

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| **overall** | 83 | 9 | 32 | 90.2% | 72.2% | 80.2% |
| detector `certs` | 6 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `config` | 28 | 2 | 5 | 93.3% | 84.9% | 88.9% |
| detector `deps` | 8 | 2 | 4 | 80.0% | 66.7% | 72.7% |
| detector `source` | 41 | 5 | 23 | 89.1% | 64.1% | 74.6% |

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `BROKEN_CLASSICAL` | 8 | 3 | 2 | 72.7% | 80.0% | 76.2% |
| `QUANTUM_VULNERABLE` | 27 | 5 | 14 | 84.4% | 65.8% | 74.0% |
| `QUANTUM_WEAKENED` | 11 | 0 | 11 | 100.0% | 50.0% | 66.7% |
| `PQC_SAFE` | 19 | 1 | 1 | 95.0% | 95.0% | 95.0% |
| `HYBRID` | 2 | 0 | 1 | 100.0% | 66.7% | 80.0% |
| `UNKNOWN` | 4 | 2 | 3 | 66.7% | 57.1% | 61.5% |

Key-size accuracy on matched labels: 23/28 (82.1%). False positives in no-crypto files: 0. Misses: 32 (listed in `benchmarks/results.json`).
<!-- benchmark:end -->

## Phases

1. Skeleton and core model ✅ (verified 2026-12-04)
2. Source, dependency, cert and config detectors ✅
3. Benchmark corpus v1, CycloneDX 1.6 CBOM and Markdown report ✅
4. Binary and firmware detectors
5. Risk engine, graph and migration plan
6. TLS scanner (allowlist-gated), SARIF, HTML report and history
7. PQC migration verification lab
8. Packaging, GitHub Action, docs, v1.0.0

## Roadmap (out of scope for v1)

- Blockchain module: scan smart contracts / wallet addresses for exposed public keys;
  Bitcoin BIP-360 (P2MR) migration helpers.
- Windows PE / Mach-O binaries (v1 is ELF only).
- Web UI beyond the static HTML report.
- Automated code rewriting / auto-remediation.

## Responsible use

JANUS only observes and reports. The TLS scanner refuses any host that is not explicitly listed
in `janus-targets.yaml`. By default only localhost and docker-compose service names are allowed.

## License

MIT. See [LICENSE](LICENSE).
