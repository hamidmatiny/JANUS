# CLAUDE.md: working rules for JANUS

These rules are binding in every session. Read them before doing anything.

## What JANUS is
An open-source, **defensive** tool that finds every piece of cryptography in source code,
dependencies, binaries, firmware, certificate stores, configs and TLS endpoints. It classifies
each finding by quantum risk, emits a CycloneDX 1.6 CBOM, and produces a prioritised PQC
migration plan aligned to the DoW PQC deadlines (high-impact systems by 2030-12-31, all
systems by 2031-12-31) and NSA CNSA 2.0.

## Hard constraints
1. **Zero cost.** Free/open-source tools only, run locally or in Docker. No paid APIs, no cloud
   resources, no LLM API calls, no quantum hardware.
2. **Stage-by-stage.** Build exactly one phase at a time (see README "Phases"). At the end of a
   phase: STOP, print the exact verification commands, and wait for the user to paste back real
   output. Do not start the next phase until the user confirms.
3. **Never claim** a test passed or a number was achieved without seeing the real output.
   Every "Expected" value in a verification list must be copied from a command actually run in
   this session. Never write expected output from reasoning.
4. **No invented numbers.** Every metric in the README (precision/recall, test counts,
   coverage %, throughput, lab timings) must come from a command that was actually run and must
   be regenerable with `make metrics`. Generated files: `metrics/metrics.json`,
   `benchmarks/results.json` (Phase 3+), `lab/results.json` (Phase 7).
5. **ADR-driven.** Record every non-trivial decision in `docs/adr/NNNN-title.md`
   (Context → Options → Decision → Consequences). ADR-0001 is the overall architecture.
6. **Defensive only.** The TLS scanner refuses any host not listed in `janus-targets.yaml`.
   The default allowlist is localhost / 127.0.0.1 / docker-compose service names. JANUS never
   breaks, downgrades or exploits anything; it only observes and reports.
7. **Classification lives only in `src/janus/rules/algorithms.yaml`** (versioned, with a source
   note per entry). Detectors never hard-code risk classes. Bump `version` on any
   classification change.

## Quality bar
- Every new test must be shown to fail when the behaviour it checks is broken: break the code
  or invert the assertion, run it, restore. Mention this in the phase summary for non-trivial
  tests.
- Python 3.12, `uv` for dependencies (commit `uv.lock`).
- `ruff check` + `ruff format`, `mypy --strict src/`. Type-hint everything.
- `pytest`, ≥85 % line coverage on `src/janus/` (enforced via `--cov-fail-under=85`).
- CI: `.github/workflows/ci.yml` runs all of the above.

## Commands
```
make install     # uv sync
make ci          # lint + format check + mypy --strict + pytest (coverage gate)
make binaries    # rebuild benchmark binaries/firmware (pinned container) + verify SHA-256 manifest
make benchmark   # score detectors on benchmarks/corpus -> benchmarks/results.json + README block
make metrics     # regenerate metrics/metrics.json (runs benchmark too) from real runs
uv run janus --help
uv run janus scan ./tests/fixtures/source
```

## Data files (recognition vs. classification)
- `src/janus/rules/algorithms.yaml`: the ONLY place risk classes / CNSA flags live (ADR-0002).
- `src/janus/rules/source_apis.yaml`: API call → observation mapping (ADR-0004).
- `src/janus/rules/crypto_libraries.yaml`: package → crypto library mapping (ADR-0005).
- Fixtures use `expect: rule_id[:key_size]` comment markers; tests compare exact multisets.
- `src/janus/rules/binary_constants.yaml` / `binary_libraries.yaml`: constant tables and crypto
  sonames/banners for binaries (ADR-0008). Constant values are re-derived by tests.
- `src/janus/rules/risk_model.yaml`: R/E tables, Y per asset kind, X/Z defaults, deadlines,
  weights (sum to 1). `src/janus/rules/migration_map.yaml`: replacement / transition / effort
  per algorithm, usage and asset kind (ADR-0010, ADR-0011; formulas in docs/risk-model.md).
- `src/janus/cbom/schema/`: vendored CycloneDX 1.6.2 schemas, pinned by SHA-256 (ADR-0007).
  Never edit them; to upgrade, vendor new files and update the ADR table and `SCHEMA_SHA256`.
- Never commit private keys. Cert/key fixtures are generated in `tests/conftest.py`; only
  public certificates live in `tests/fixtures/certs/`.
```
```

## Binary / firmware rules (ADR-0008, ADR-0009)
- unblob runs ONLY inside the pinned container via `janus.detectors.firmware.sandbox`; never on
  the host. Extraction limits can be lowered, never raised. Every limit has a test.
- Binary evidence kinds are never merged: linked-library is reported separately; constants,
  banners and static symbols mean "implementation present", not usage.
- Benchmark binaries are our own code, built reproducibly (`benchmarks/binaries`, digest-pinned
  image, `--platform linux/amd64`, SOURCE_DATE_EPOCH). Only the SHA-256 manifest is committed.

## Risk / plan rules (ADR-0010)
- No wall-clock reads anywhere in `src/` except the CLI (`cli._now`); `janus plan --as-of`
  is recorded in the plan. A test walks the AST to enforce this.
- Missing key size / parameter set never lowers a priority (worst case + needs review).
- Plans are deterministic: no timestamps or absolute paths; snapshot test on the corpus
  (`JANUS_UPDATE_SNAPSHOTS=1` only after reviewing the diff).

## TLS / report rules (ADR-0012, ADR-0013, ADR-0014)
- TLS allowlist is deny-by-default: hostname checked before DNS, EVERY resolved IP checked,
  connect only to a verified IP. Only normal handshakes with the fixed group lists; at most 3
  per host; prober/resolver images pinned by digest. Never add downgrade or attack probes.
- HTML: Jinja2 autoescape always on, no `|safe` on scanned data, no JS, no external URLs,
  CSP `default-src 'none'`. SARIF: schema-validated, relative URIs only.
- Real-container tests: `JANUS_DOCKER_TESTS=1` (firmware), `JANUS_TLS_TESTS=1` (TLS);
  both run in CI jobs. `make mutation` must stay all-CAUGHT.

## Lab rules (ADR-0015, ADR-0016)
- Lab correctness/KATs/sizes run on the pinned OpenSSL 3.5.9 image for the NATIVE platform
  (`JANUS_LAB_TESTS=1`); emulated runs are refused. No liboqs unless OpenSSL cannot do it.
- Expected sizes come from the FIPS tables cited in ADR-0015; ACVP vectors keep provenance.
- `make lab-bench` writes lab/results.json for ONE machine; README numbers come only from it
  and are never compared across machines. Keys are generated at runtime, never committed.

## Benchmark rules (ADR-0006)
- `benchmarks/corpus/` is new code, never copied from `tests/fixtures/`.
- Labels are written from the code and the policy, and committed BEFORE JANUS runs on a new
  item. Never edit labels to match output; a real labelling mistake is fixed in its own
  commit that explains why.
- Do not tune detectors to the corpus inside the phase that adds it. Misses go to
  `benchmarks/results.json` for later phases.
- Tests never assert benchmark scores. README numbers come from `make benchmark`.
- Real-code sets (ADR-0017) commit only `sources.yaml` + `labels.yaml`; files are fetched at
  pinned commits and SHA-verified.
- Dev sets (ADR-0006 amendment 2): dev1 = `benchmarks/corpus/`, holdout-v1 =
  `benchmarks/holdout/`, dev2 = `benchmarks/holdout-v2/`. Their misses may guide fixes.
- Holdout v3 (`benchmarks/holdout-v3/`) was scored for v0.10.0 (sealed v0.9.0 baseline +
  Phase 9 final) and is now dev set 3 (ADR-0006 amendment 3). No accuracy round is open; a
  future round needs a new holdout v4 (labels committed before any run, reviewed sample,
  sealed baseline). No rule keys on benchmark file paths, project names or private identifiers.
- 1.0.0 gate: ADR-0020. If any criterion fails, the release is 0.10.0.

## Release rules (ADR-0018)
- `action.yml` is composite: third-party actions pinned by full commit SHA (listed in the ADR),
  inputs reach shell only via `env:`, JANUS runs from the action checkout with `uv run --locked`.
- Container image: digest-pinned bases, non-root (uid 10001), no Docker socket. Only
  `.github/workflows/release.yml` (tags `v*`) pushes it, to ghcr.io/hamidmatiny/janus, with
  SBOM + provenance attestation; actions pinned by SHA in ADR-0019.
- Never publish to PyPI, never push images by hand, never create a GitHub Release or a tag without the
  user's explicit approval. README numbers come only from generated blocks (`make metrics`).

## Phase status
- [x] Phase 1: skeleton, core models, rules (algorithms.yaml), classifier, CLI stubs, CI (verified 2026-12-04)
- [x] Phase 2: source / dependency / cert / config detectors (verified 2026-12-04)
- [x] Phase 3: benchmark corpus v1, CycloneDX 1.6 CBOM, Markdown report (verified 2026-12-04)
- [x] Phase 4: binary + firmware detectors (Docker) (verified 2026-12-04)
- [x] Phase 5: risk engine, graph, migration plan (verified 2026-12-04)
- [x] Phase 6: TLS scanner, SARIF, HTML report, history/diff (verified 2026-12-04)
- [x] Phase 7: PQC migration verification lab (verified 2026-12-05)
- [x] Phase 8: packaging, GitHub Action, docs, v0.9.0 (verified 2026-12-05; tagged v0.9.0)
- [x] Phase 9: accuracy round toward 1.0.0; gate not met, released as 0.10.0 (verified 2026-12-05)

1.0.0 is gated on an accuracy round measured on a new, independent holdout (not v2).
