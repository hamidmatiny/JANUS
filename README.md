# JANUS

> Janus, the two-faced Roman god, looks at classical and post-quantum cryptography at the same time.

**JANUS** is a free, open-source, **defensive** cryptographic inventory tool. It finds the
cryptography in source code, dependencies, ELF binaries, firmware images, certificate stores,
configuration files and (allowlisted) TLS endpoints. It classifies every finding by quantum
risk, emits a **CycloneDX 1.6 CBOM**, and produces a prioritised **post-quantum migration plan**
aligned to the US Department of War PQC deadlines and **NSA CNSA 2.0**.

> **Status:** Phase 7 of 8. `janus scan` works for source code (Python, Java, Go, C/C++,
> JavaScript/TypeScript), dependency manifests, certificates/keys, configuration files, ELF
> binaries and firmware images (unpacked only in a locked-down container, opt-in).
> `janus report` emits a schema-validated CycloneDX 1.6 CBOM or a Markdown report, and
> `janus plan` a prioritised migration plan grouped by DoW deadline. `janus scan --tls` probes
> allowlisted TLS endpoints; reports also come as SARIF 2.1.0 and self-contained HTML; `janus diff`
> compares scans by stable finding id.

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
uv run janus scan ./firmware.bin --extract-firmware      # unpack with unblob in a sandbox (Docker)
```

### PQC migration verification lab

`JANUS_LAB_TESTS=1 uv run pytest tests/test_lab.py` checks the recommended replacements on the
pinned OpenSSL 3.5.9 ([ADR-0015](docs/adr/0015-pqc-verification-lab.md)):
- round trips;
- tampered ciphertext, message or signature;
- NIST ACVP known-answer vectors, where public and private keys must match;
- sizes against the FIPS 203/204/205 tables.

`make lab-bench` measures timings on this machine
([ADR-0016](docs/adr/0016-lab-benchmark-methodology.md)), natively, never emulated.

<!-- lab:start -->
Measured on **Apple M3 Max** (aarch64, Darwin 25.6.0), container aarch64, OpenSSL 3.5.9 29 Sep 2026 (`alpine/openssl@sha256:2d53620f4d0fa19feef21e3695a44d063e6aa8f33f51c861d3eafa19aaa8215a`), 2026-12-05. Generated by `make lab-bench`. **Only compare numbers within this table; numbers from another machine are not comparable.**

| Algorithm | Operation | Median (µs) | IQR (µs) | ops/s | Iterations (warm-up) |
|---|---|---:|---:|---:|---:|
| ML-KEM-1024 | keygen | 62.6 | 3.9 | 15,968 | 2000 (100) |
| ML-KEM-1024 | encaps | 46.0 | 3.5 | 21,720 | 2000 (100) |
| ML-KEM-1024 | decaps | 68.2 | 5.0 | 14,652 | 2000 (100) |
| ML-DSA-87 | keygen | 240.1 | 18.6 | 4,165 | 300 (20) |
| ML-DSA-87 | sign | 886.2 | 620.9 | 1,128 | 300 (20) |
| ML-DSA-87 | verify | 265.6 | 13.1 | 3,765 | 1000 (50) |
| SLH-DSA-SHA2-256s | keygen | 29,707 | 139.3 | 33.7 | 10 (2) |
| SLH-DSA-SHA2-256s | sign | 419,394 | 922.5 | 2.4 | 10 (1) |
| SLH-DSA-SHA2-256s | verify | 563.2 | 5.8 | 1,776 | 200 (10) |
| ECDSA-P384 | keygen | 609.7 | 11.5 | 1,640 | 1000 (50) |
| ECDSA-P384 | sign | 632.2 | 11.1 | 1,582 | 1000 (50) |
| ECDSA-P384 | verify | 543.1 | 12.0 | 1,841 | 1000 (50) |
| RSA-3072 | keygen | 115,358 | 93,642 | 8.7 | 20 (2) |
| RSA-3072 | sign | 1,649 | 10.0 | 606.5 | 300 (20) |
| RSA-3072 | verify | 33.4 | 0.1 | 29,963 | 2000 (100) |

| Algorithm | Public key (raw / SPKI) | Private key (raw) | Ciphertext or signature |
|---|---:|---:|---:|
| ML-KEM-1024 | 1568 / 1590 | 3168 | 1568 (ct) |
| ML-DSA-87 | 2592 / 2614 | 4896 | 4627 (sig) |
| SLH-DSA-SHA2-256s | 64 / 82 | 128 | 29792 (sig) |
| ECDSA-P384 | 97 / 120 | 48 | 96 (sig, r‖s; DER length varies) |
| RSA-3072 | n/a / 422 | n/a | 384 (sig) |
<!-- lab:end -->

### TLS endpoints, SARIF, HTML and diff

```bash
docker compose -f docker/tls-compose.yaml up -d --wait      # classic + hybrid test servers
uv run janus scan --tls tls-classic:4433 --tls tls-hybrid:4433 --tls-network janus-tls_default
uv run janus scan ./repo -f none -o scan.json --history janus-history.db
uv run janus report scan.json -f sarif -o janus.sarif        # GitHub code scanning
uv run janus report scan.json -f html -o report.html         # self-contained, no JS, CSP
uv run janus diff 1 2 --history janus-history.db --fail-on-new
```

**TLS probing is deny-by-default** ([ADR-0012](docs/adr/0012-tls-probing.md)).
- **What is allowed.** Only hosts in `janus-targets.yaml` are probed. Without a file, that
  means localhost, loopback, and JANUS's own compose test services.
- **Two checks.** The hostname is checked before any DNS query. Then **every** resolved
  address must be in the entry's networks, and JANUS connects to that verified address, so
  DNS rebinding cannot redirect it.
- **Normal handshakes only.** There are at most three per host (default, classical-only and
  PQC-only groups), all from a digest-pinned OpenSSL 3.5 container. There are no downgrade
  or attack probes.
- **Refusal.** A refused target exits with code 4 before anything is sent.

```yaml
schema_version: 1
targets:
  - host: api.internal
    ports: [443]
    networks: ["10.20.0.0/16"]
```

### Migration plan

```bash
uv run janus plan ./path/to/repo --as-of 2026-12-04 --assets janus-assets.yaml   # Markdown
uv run janus plan scan.json -f json -o plan.json --graph graph.json               # JSON + graph
```

Every non-compliant finding gets a priority from 0 to 100, from four terms:
- **R:** risk class;
- **E:** exposure;
- **H:** Mosca's inequality, `X + Y > Z`;
- **D:** deadline pressure.

Items are grouped by DoW deadline: 2030-12-31 for high-impact assets, 2031-12-31 otherwise.
Each item names its CNSA 2.0 replacement, a transition option and an effort tier. Every
formula and default is in [docs/risk-model.md](docs/risk-model.md) (ADR-0010, ADR-0011).

- **As-of date:** `--as-of` defaults to today and is recorded in the plan; nothing else reads
  the clock.
- **Unknown key sizes or parameter sets** are scored as the worst case for that algorithm and
  marked ⚠ needs review.
- **Asset metadata** comes from an optional `janus-assets.yaml`:

```yaml
schema_version: 1
assets:
  - name: payments-api
    paths: ["services/payments/*", "infra/nginx/api.conf"]
    exposure: network_facing      # network_facing | internal | offline
    shelf_life_years: 25          # X: how long the data must stay secret
    high_impact: true             # deadline 2030-12-31 instead of 2031-12-31
```

Binary findings say what kind of evidence they are (ADR-0008):

- An imported crypto API counts as **usage**.
- A constant table, a library banner or a defined library symbol means an **implementation is
  present**. That is not the same as being used.
- Libraries the binary links against at run time (`DT_NEEDED`) are listed **separately**.

Firmware is only unpacked with `--extract-firmware`. unblob then runs in a container with no
network, a read-only root, no capabilities and a non-root user, writing to a tmpfs capped by
size and file count. The host re-checks the unpacked files against its own limits: total
size, file count, file size, depth and time. Path traversal, links and device files are
refused (ADR-0009).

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
| `binary` | ELF files (any name): `DT_NEEDED` crypto libraries, imported/defined crypto API symbols, constant tables (AES, SHA-1/2, MD5, ChaCha20, DES, Blowfish, Keccak, P-256), library banners ([ADR-0008](docs/adr/0008-binary-detection.md)) |
| `firmware` | squashfs, cpio, uImage, UBI, JFFS2, TRX, gzip/xz/zstd/bzip2/tar images: raw-byte scan, or sandboxed unblob extraction plus all detectors inside ([ADR-0009](docs/adr/0009-firmware-extraction-sandbox.md)) |

## Development

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12.

```bash
make install        # uv sync
make ci             # ruff, ruff format --check, mypy --strict, pytest (coverage >= 85 %)
uv run janus --help
make binaries       # rebuilds benchmark binaries/firmware in a pinned container, verifies SHA-256
make benchmark      # scores the detectors on benchmarks/corpus -> benchmarks/results.json
JANUS_DOCKER_TESTS=1 uv run pytest tests/test_firmware_docker.py   # real sandbox tests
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
Generated by `make holdout` / `make benchmark`; do not edit by hand.

#### Holdout v2 (headline): real open-source code, `benchmarks/holdout-v2/`

**Overall: precision 55.6%, recall 12.0%, F1 19.7%** (7 projects, 209 labels). Split by how the algorithm is chosen:

| Labels | TP | FN | Recall |
|---|---:|---:|---:|
| statically resolvable | 22 | 105 | 17.3% |
| run-time-chosen (`dynamic`) | 3 | 79 | 3.7% |

7 items, 209 labels; rules 2026.12.4, JANUS 0.1.0, commit d6b761e.

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| **overall** | 25 | 20 | 184 | 55.6% | 12.0% | 19.7% |
| detector `config` | 8 | 0 | 24 | 100.0% | 25.0% | 40.0% |
| detector `deps` | 2 | 0 | 1 | 100.0% | 66.7% | 80.0% |
| detector `source` | 15 | 20 | 159 | 42.9% | 8.6% | 14.3% |

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `BROKEN_CLASSICAL` | 0 | 1 | 1 | 0.0% | 0.0% | n/a |
| `QUANTUM_VULNERABLE` | 13 | 1 | 63 | 92.9% | 17.1% | 28.9% |
| `QUANTUM_WEAKENED` | 3 | 0 | 43 | 100.0% | 6.5% | 12.2% |
| `PQC_SAFE` | 3 | 0 | 70 | 100.0% | 4.1% | 7.9% |
| `HYBRID` | 0 | 0 | 0 | n/a | n/a | n/a |
| `UNKNOWN` | 3 | 19 | 7 | 13.6% | 30.0% | 18.8% |

Key-size accuracy on matched labels: 6/9 (66.7%). False positives in no-crypto files: 0. Misses: 184.

Holdout v2 is 7 permissively licensed open-source projects pinned by commit (ADR-0017); the code is real, but the labels were written by the JANUS author from the code and `algorithms.yaml`. The user checked a seeded random sample of 20 labels before scoring (17 approved; the 3 issues were fixed in a separate commit, before any JANUS run). It is a small sample of the ecosystem, not a census. Run-time-chosen labels are call sites whose algorithm is not named there (e.g. `Signature.getInstance(algorithm)`); precision is only defined overall and per detector, because a false positive matches no label.

#### Holdout v1: `benchmarks/holdout/`

7 items, 125 labels; rules 2026.12.4, JANUS 0.1.0, commit d6b761e.

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| **overall** | 108 | 2 | 17 | 98.2% | 86.4% | 91.9% |
| detector `binary` | 12 | 0 | 2 | 100.0% | 85.7% | 92.3% |
| detector `certs` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `config` | 26 | 0 | 1 | 100.0% | 96.3% | 98.1% |
| detector `deps` | 10 | 0 | 3 | 100.0% | 76.9% | 87.0% |
| detector `firmware` | 15 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `source` | 41 | 2 | 11 | 95.3% | 78.8% | 86.3% |

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `BROKEN_CLASSICAL` | 15 | 1 | 4 | 93.8% | 79.0% | 85.7% |
| `QUANTUM_VULNERABLE` | 36 | 1 | 4 | 97.3% | 90.0% | 93.5% |
| `QUANTUM_WEAKENED` | 13 | 0 | 7 | 100.0% | 65.0% | 78.8% |
| `PQC_SAFE` | 12 | 0 | 2 | 100.0% | 85.7% | 92.3% |
| `HYBRID` | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `UNKNOWN` | 9 | 6 | 3 | 60.0% | 75.0% | 66.7% |

Key-size accuracy on matched labels: 19/28 (67.9%). False positives in no-crypto files: 0. Misses: 17.

Holdout v1 was written by the same author as the fixes, after the fix list was known; treat it as optimistic.

#### Dev set: `benchmarks/corpus/` (its misses guide fixes, so it is optimistic)

7 items, 142 labels; rules 2026.12.4, JANUS 0.1.0, commit d6b761e.

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| **overall** | 133 | 4 | 9 | 97.1% | 93.7% | 95.3% |
| detector `binary` | 13 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `certs` | 6 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `config` | 33 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `deps` | 12 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `firmware` | 14 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| detector `source` | 55 | 4 | 9 | 93.2% | 85.9% | 89.4% |

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `BROKEN_CLASSICAL` | 15 | 0 | 1 | 100.0% | 93.8% | 96.8% |
| `QUANTUM_VULNERABLE` | 46 | 2 | 2 | 95.8% | 95.8% | 95.8% |
| `QUANTUM_WEAKENED` | 23 | 0 | 6 | 100.0% | 79.3% | 88.5% |
| `PQC_SAFE` | 24 | 1 | 0 | 96.0% | 100.0% | 98.0% |
| `HYBRID` | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `UNKNOWN` | 5 | 3 | 2 | 62.5% | 71.4% | 66.7% |

Key-size accuracy on matched labels: 33/42 (78.6%). False positives in no-crypto files: 0. Misses: 9.

<!-- benchmark:end -->

## Phases

1. Skeleton and core model ✅ (verified 2026-12-04)
2. Source, dependency, cert and config detectors ✅
3. Benchmark corpus v1, CycloneDX 1.6 CBOM and Markdown report ✅
4. Binary and firmware detectors ✅
5. Risk engine, graph and migration plan ✅
6. TLS scanner (allowlist-gated), SARIF, HTML report and history ✅
7. PQC migration verification lab ✅
8. Packaging, GitHub Action, docs, v1.0.0

## Roadmap

After v1.0.0:

- **Policy gap: national block ciphers.** ARIA (holdout v2 has ARIA-256-CBC in the OpenSSL
  demos), SEED, LEA, Kuznyechik and Magma/GOST 28147-89 have no entry in `algorithms.yaml`,
  so they are reported as unmatched names with risk `UNKNOWN`. Camellia is covered, by key
  size: 128/192 is QUANTUM_WEAKENED and 256 is PQC_SAFE. Adding these entries is a policy
  change: version bump plus source notes (ADR-0002).
- **Holdout v2 recall** (12 % overall, 3.7 % on run-time-chosen algorithms) is the main
  detection gap. Improvements are made against `tests/fixtures/` and the dev set, never v2
  (ADR-0017). A new holdout is written before v2 details are used for any fix.

Out of scope for v1:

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
