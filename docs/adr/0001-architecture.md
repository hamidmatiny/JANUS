# ADR-0001: Overall architecture

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** JANUS maintainers

## Context

JANUS must inventory cryptography across very different inputs: source code (Python, Java, Go,
C/C++, JS/TS), dependency manifests, ELF binaries, firmware images, certificate/key stores,
configuration files and live TLS endpoints. It must classify every finding by quantum risk
(`BROKEN_CLASSICAL`, `QUANTUM_VULNERABLE`, `QUANTUM_WEAKENED`, `PQC_SAFE`, `HYBRID`, `UNKNOWN`),
flag CNSA 2.0 compliance, prioritise the work using Mosca's inequality and the DoW deadlines
(2030-12-31 for high-impact systems, 2031-12-31 for everything else), and emit a CycloneDX 1.6
CBOM, SARIF 2.1.0, Markdown/HTML reports and a migration plan.

Hard constraints:

- Zero cost: free/open-source only, running locally or in Docker. No paid APIs, no cloud, no LLM calls.
- Auditable: a reviewer must be able to see *why* something got its class.
- Defensive: observe and report only. Network probing is allowlist-gated.
- CI-friendly: deterministic output, non-zero exit codes on policy failure, SARIF for code scanning.
- Python 3.12, strict typing, ≥85 % line coverage.

## Options considered

**A. A separate scanner script per input type, each with its own classification logic.**
Quick to start. Classification would be duplicated and drift between scanners (e.g. one decides
RSA-1024 is "vulnerable", another says "broken"). Per-detector accuracy is hard to benchmark
because detection and judgement are tangled.

**B. A staged pipeline: detectors emit observations → one data-driven classifier → risk engine →
graph → output writers, behind a single engine used by both CLI and API.**
More up-front structure: a shared observation model and a rules file.

**C. Wrap existing scanners (commercial CBOM tools, proprietary rule packs) and normalise their output.**
Fastest route to broad coverage, but it breaks the zero-cost / no-proprietary-rules constraint,
puts the rules out of our control, and makes accuracy claims depend on someone else's corpus.

## Decision

**Option B.** The pipeline has the following stages. Each stage communicates only through the
Pydantic models in `janus.core.models`.

1. **Target resolution.** A path or allowlisted endpoint becomes one or more `Asset`s
   (kind, exposure, shelf life, high-impact tag). Metadata comes from the optional
   `janus-assets.yaml`, with documented defaults when it is absent.
2. **Detectors** (`janus.detectors.*`). These are independent and side-effect free. Input is a
   file, directory or endpoint plus its `Asset`. Output is a list of observations: algorithm
   name / OID, key size, parameter set, usage, location and evidence. **Detectors never decide
   risk.** The firmware detector extracts the image (unblob, sandboxed temp dir with size and
   depth limits) and re-dispatches extracted files to the other detectors.
3. **Classifier** (`janus.core.classifier`). This is the *sole* authority that turns an
   observation into a `Classification` (`quantum_risk`, `cnsa2_compliant`, matched rule,
   replacement hint). It is driven entirely by `src/janus/rules/algorithms.yaml` (see ADR-0002).
   The rules version is stamped into every result.
4. **Risk engine** (`janus.core.risk`, Phase 5). Applies Mosca's inequality and the 0–100
   priority score defined in `docs/risk-model.md`.
5. **Graph** (`janus.core.graph`, Phase 5). networkx relationships between assets, components
   and crypto assets. Neo4j is an optional export only.
6. **Outputs** (`janus.output.*`). CycloneDX 1.6 CBOM (schema-validated in tests), SARIF 2.1.0,
   Markdown, self-contained HTML, and SQLite history for `janus diff`.

The CLI (Typer) and API (FastAPI) are thin shells over the same engine functions and contain no
detection or classification logic. `ScanResult` is the JSON-serialisable unit that is written to
disk, stored in history, diffed and rendered.

Heavy system dependencies (unblob, OpenSSL ≥ 3.5, cross-compilers for the corpus) live in the
Docker image. A plain `uv` install supports source, dependency, cert and config scanning.

## Consequences

Positive:

- Classification is auditable in one place: one YAML file with a source note per entry.
  Changing a policy (e.g. "SHA-256 is acceptable") is a data change with a version bump, not a
  code hunt.
- Detectors can be tested and benchmarked in isolation, which lets `make benchmark` report
  per-detector precision/recall honestly.
- Adding a detector or output format does not touch classification. Adding an algorithm does not
  touch detectors.
- One engine behind CLI, API and the GitHub Action means identical results everywhere.

Negative / risks:

- The observation model has to be general enough for very different inputs. Input-specific
  details (e.g. TLS handshake transcript) go into free-form properties and may be lossy.
- Firmware recursion can be abused (zip bombs, deep nesting). Extraction needs hard size, depth
  and time limits, and runs in the container.
- Name-based classification depends on good alias/pattern coverage in the rules file. Unmatched
  names fall back to `UNKNOWN` (flagged for manual review), never to a guessed class.
- The two-tier install (host vs Docker) has to be explained clearly in the README.

## Follow-up ADRs

- ADR-0002: algorithm rules as a versioned data file
- ADR-0003: Python toolchain (uv, ruff, mypy --strict, pytest, Typer, Pydantic)
- Later: tree-sitter source detection, unblob extraction, binary signature strategy,
  OpenSSL-based TLS probing, graph backend, CycloneDX mapping, history store.
