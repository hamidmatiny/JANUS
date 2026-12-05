# ADR-0015: PQC migration verification lab

- Status: accepted
- Date: 2026-12-04

## Context

JANUS recommends replacements: ML-KEM-1024, ML-DSA-87, LMS/XMSS or SLH-DSA, and hybrid
X25519MLKEM768 as the transition (ADR-0011). Phase 7 proves those recommendations work on
real, pinned tooling:

- **Correct:** round trips, negative tests, and official known-answer vectors.
- **The sizes the standards say.**
- **Fast enough,** and by how much.
- **Visible in JANUS itself:** following a plan recommendation must change what JANUS
  reports.

## Options

1. **liboqs / liboqs-python.** Broad algorithm coverage, but a second implementation that
   production TLS stacks do not use, plus a native build.
2. **OpenSSL ≥ 3.5,** already pinned for TLS probing (ADR-0012). It ships ML-KEM, ML-DSA and
   SLH-DSA in the default provider.
3. **Python `cryptography`.** Its bundled OpenSSL version is outside our control.

## Decision

Option 2. **liboqs is not used.** A probe of the pinned image showed that OpenSSL 3.5.9
supports everything the lab needs:
- seed-based (deterministic) keygen for all three algorithms (`genpkey -pkeyopt hexseed:`);
- `pkeyutl -encap/-decap`;
- `-sign/-verify -rawin`, including `deterministic:1`;
- raw key components in `pkey -text`.

### Images

| Use | Platform | Image |
|---|---|---|
| Lab and benchmarks on Apple Silicon (native) | `linux/arm64` | `alpine/openssl@sha256:2d53620f4d0fa19feef21e3695a44d063e6aa8f33f51c861d3eafa19aaa8215a` |
| CI and x86-64 hosts (native) | `linux/amd64` | `alpine/openssl@sha256:b88b166efaaeab6b7652cc85dbfcaf4882de16ac77a920f64561aefea6ea9d73` |

Both are the per-platform manifests of the index pinned in ADR-0012
(`sha256:b5d60ce9…53ed9`), OpenSSL 3.5.9. The lab always uses the variant matching the host
CPU. It refuses to run if the container reports a different architecture, because emulated
timings are invalid (ADR-0016).

### Parameter sets

| Algorithm | Parameter set | Why |
|---|---|---|
| ML-KEM | ML-KEM-1024 | CNSA 2.0 key establishment |
| ML-DSA | ML-DSA-87 | CNSA 2.0 signatures |
| SLH-DSA | **SLH-DSA-SHA2-256s** | See below |

**Why SLH-DSA-SHA2-256s:**
- **Category 5,** the same strength as ML-KEM-1024 and ML-DSA-87, so the lab compares like
  with like.
- **The "s" (small) variant:** 29 792-byte signatures versus 49 856 for "f". It is meant for
  code and firmware signing, where signing is rare and signatures are stored and shipped
  many times, so slower signing is acceptable.
- **The SHA-2 instantiation** reuses the SHA-2 that CNSA 2.0 infrastructure (SHA-384/512,
  LMS) and hardware already accelerate.

SLH-DSA is not a CNSA 2.0 algorithm. It is measured as the conservative hash-based option
named in the migration map.

### Correctness first (`tests/test_lab.py`, `JANUS_LAB_TESTS=1`)

- **Round trips.** ML-KEM-1024 encapsulate → decapsulate gives equal 32-byte secrets.
  ML-DSA-87 and SLH-DSA-SHA2-256s sign → verify succeeds.
- **Negative tests:**
  - **Tampered ciphertext** (one bit flipped) → decapsulation yields a **different** secret,
    by FIPS 203 implicit rejection; it is never the original.
  - **Tampered message** → verification fails.
  - **Tampered signature** → verification fails.
  - Each tamper is checked to have actually changed the bytes, so a no-op tamper cannot pass.
- **Known-answer tests.** NIST ACVP keyGen vectors, from usnistgov/ACVP-Server at commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, `gen-val/json-files/<dir>/internalProjection.json`:

  | Algorithm | Directory | File SHA-256 | Group / test |
  |---|---|---|---|
  | ML-KEM-1024 | `ML-KEM-keyGen-FIPS203` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` | tgId 3, tcId 51 |
  | ML-DSA-87 | `ML-DSA-keyGen-FIPS204` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` | tgId 3, tcId 51 |
  | SLH-DSA-SHA2-256s | `SLH-DSA-keyGen-FIPS205` | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` | tgId 9, tcId 81 |

  The selected vectors are committed in `lab/kat/*.json` with this provenance. A test checks
  they are byte-identical to the corresponding entries in the upstream file whenever that
  file is present locally (`JANUS_ACVP_DIR`). OpenSSL keygen from the vector's seed
  (`d‖z` for ML-KEM, `ξ` for ML-DSA, `SK.seed‖SK.prf‖PK.seed` for SLH-DSA) must reproduce
  **both** the expected public key and the expected private key exactly.
- **Sizes from real outputs,** asserted against the standards. The expected values are
  transcribed from the documents, with the table cited:

  | Standard (SHA-256 of the NIST PDF) | Where | Values |
  |---|---|---|
  | FIPS 203 (`fe1f12f3…3b6cac`) | Table 3, PDF p. 48 | ML-KEM-1024: encapsulation key 1568, decapsulation key 3168, ciphertext 1568, shared secret 32 |
  | FIPS 204 (`57239b9f…d46b6b`) | Table 2, PDF p. 26 | ML-DSA-87: private key 4896, public key 2592, signature 4627 |
  | FIPS 205 (`8ef34228…d8f13d`) | Table 2, PDF p. 53; §3.1, PDF p. 19 | SLH-DSA-SHA2-256s: n = 32, public key 64 (2n), signature 29 792; private key 4n = 128 |

  Measured values come from the raw components in `openssl pkey -text` (`ek`, `dk`, `pub`,
  `priv`) and from the ciphertext, secret and signature files.

### Key material

All keys are generated at runtime inside a container, in a host temporary directory that is
deleted when the session ends (`test_private_keys_do_not_outlive_the_session`). No private
key is ever written to the repository: `test_no_private_key_is_present_in_the_repository`
scans every file for PEM private-key blocks and runs in the quality job. ACVP vectors
(including their expected private keys, as raw hex) are public NIST test data.

### Closing the loop with JANUS (`tests/test_tls_docker.py`, TLS CI job)

A `tls-migrate` compose service starts with classical groups only. The test:
1. Scans it with JANUS.
2. Builds the plan and reads the key-exchange item's recommended transition group
   (`X25519MLKEM768`) from the migration map.
3. Restarts the **same** service with that group.
4. Scans again.
5. Runs `janus diff`: the classical X25519 finding (QUANTUM_VULNERABLE) is **fixed**, and an
   X25519MLKEM768 finding (HYBRID) at the same endpoint is **new**.

## Consequences

- **The recommendations JANUS prints are demonstrated** on the same OpenSSL build that does
  its TLS probing, against official NIST vectors.
- **liboqs stays out** of the dependency tree. Adding FN-DSA or HQC later would need
  revisiting this.
- **Docker is required.** The lab tests are gated (`JANUS_LAB_TESTS=1`), and `make mutation`
  sets that variable for the lab mutations.
