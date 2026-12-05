# ADR-0016: Lab benchmark methodology (`make lab-bench`)

- Status: accepted
- Date: 2026-12-04

## Context

The README will show sizes and operation timings for:
- RSA-3072;
- ECDSA-P384;
- ML-DSA-87;
- ML-KEM-1024;
- SLH-DSA-SHA2-256s.

Timing numbers are easy to get wrong:
- process start-up dominates single CLI calls;
- emulation distorts everything;
- one run hides variance;
- numbers from different machines get compared as if they were comparable.

The "no invented numbers" rule requires the table to come from a reproducible command.

## Options

1. **Time `openssl pkeyutl` invocations.** Mostly measures process start-up, so no.
2. **`openssl speed`.** Duration-based, so iteration counts are not fixed, and it does not
   report spread.
3. **A small C harness** linked against the image's libcrypto. It times each operation
   individually (`CLOCK_MONOTONIC`) with a warm-up and a fixed iteration count, and prints
   raw samples. Python computes the statistics.

## Decision

Option 3.

**Build.** `lab/bench/harness.c` is built in `lab/bench/Dockerfile` in two stages:
1. A **build** stage, `FROM` the pinned per-platform OpenSSL image, runs
   `apk add gcc musl-dev openssl-dev` and compiles the harness.
2. The **runtime** stage is the **unmodified pinned image**, plus the harness binary.

A first single-stage build showed why this matters: `apk add openssl-dev` upgraded the
runtime libcrypto from the pinned 3.5.9 to the repository's 3.5.10. With two stages the
harness runs against the pinned 3.5.9; it is ABI-compatible within 3.5.x. The harness reports
`OpenSSL_version()` at runtime, that value goes into the results, and the lab tooling refuses
a results file whose version differs from the pinned image's.

**Operations.** All through the EVP API, default provider:

| Algorithm | Operations |
|---|---|
| ML-KEM-1024 | keygen, encapsulate, decapsulate |
| ML-DSA-87, SLH-DSA-SHA2-256s | keygen, sign, verify (pure, empty context, 32-byte message) |
| ECDSA-P384 | keygen, sign, verify (SHA-384) |
| RSA-3072 | keygen, sign, verify (PKCS#1 v1.5, SHA-256) |

**Iterations.** They are fixed per operation in `src/janus/lab/bench.py` and recorded with the
results. Each operation runs untimed warm-up iterations first, then N timed iterations. Slow
operations (RSA-3072 keygen, SLH-DSA sign) get small N, and fast ones get large N, so the
whole run takes minutes, not hours.

**Statistics, per operation:**
- median, 25th and 75th percentiles, and IQR (p75 − p25), all in microseconds;
- operations per second, computed as 1 / median.

There are no means: they are skewed by scheduler noise.

**Sizes** come from the harness's real outputs: public and private key encodings (raw where
the algorithm defines raw keys), ciphertext, shared secret and signature lengths.

The README sizes table must not change between re-runs. ECDSA's DER signature length varies
per signature: runs on this machine produced 102, 103 and 104 bytes. So the README shows ECDSA-P384's fixed
r‖s size, 2 × the order length = 96 bytes, which the harness computes from the key, and notes
that the DER length varies. `results.json` keeps the measured DER length.
`test_readme_sizes_do_not_depend_on_the_variable_der_length` enforces this.

**`lab/results.json`** records:
- `generated_at` (date);
- the host's CPU model, architecture and OS;
- the container's architecture and kernel;
- the OpenSSL version and image digest;
- warm-up and iteration counts;
- the raw sample count and the statistics.

**Native only.** `make lab-bench` refuses to run when the container architecture differs from
the host (emulation). It checks both `uname -m` inside the container and the selected
platform digest.

**README.** The table is generated from `lab/results.json` by the script, under a heading
that states the hardware line. It is never combined with numbers from another machine:
- `results.json` holds exactly one machine;
- the renderer refuses a file without hardware metadata;
- the text says comparisons across machines are invalid.

Relative statements (for example, "ML-DSA-87 verify is N× faster than RSA-3072 sign") are
only made within the one table.

## Consequences

- **Reproducible method, machine-specific numbers.** Anyone can re-run `make lab-bench`; the
  numbers depend on the machine, and the README says which one.
- **Container overhead is excluded,** because each operation is timed inside one process.
  Noise is visible through the IQR.
- **A harness build is needed,** which needs network access once, for `apk` in the build
  stage. It is the only networked step in the lab, and it is not used for correctness tests.
