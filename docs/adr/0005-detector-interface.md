# ADR-0005: Detector interface and scan engine

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

ADR-0001 separates detection from classification. Phase 2 adds four detector families
(source, deps, certs, config). Phases 4 and 6 add binary, firmware and TLS. We need one
contract that:

- keeps detectors ignorant of risk classes,
- lets each detector be tested and benchmarked alone,
- lets the firmware detector re-dispatch extracted files to the other detectors later, and
- gives the engine a single place for file walking, limits, error capture and classification.

## Options

1. Detectors return fully built `Finding`s (including `Classification`).
2. Detectors return `Observation`s (what/where/evidence only). The engine classifies them and
   builds `Finding`s.
3. A plugin system with entry points discovered at runtime.

## Decision

**Option 2**, with a static registry (entry points can come later without breaking the contract).

```python
@dataclass(frozen=True, slots=True)
class Observation:
    crypto: CryptoAsset  # name / oid / key_size / parameter_set / mode / primitive
    location: Location  # path relative to the scan root, 1-based line
    evidence: str | None = None  # short, never key material
    confidence: float = 1.0


class Detector(ABC):
    name: ClassVar[str]  # "source", "deps", "certs", "config"
    asset_kind: ClassVar[AssetKind]  # SOURCE_CODE, DEPENDENCY, CERTIFICATE_STORE, CONFIG

    def accepts(self, path: Path) -> bool: ...  # cheap: name/extension/size
    def detect(self, path: Path, rel: str) -> Iterable[Observation]: ...
```

Engine (`janus.engine.scan`) responsibilities:

- **Walk the target.** Symlinks are never followed. Default excludes: VCS directories,
  `node_modules`, virtualenvs and tool caches. Files over 5 MiB are skipped by text detectors.
- **Run every detector that `accepts` each file.** Exceptions become `ScanError`s, so one bad
  file never aborts a scan.
- **Classify each observation** through the single `Classifier` and build `Finding`s.
  Each finding gets a stable ID: detector + location + name + parameters. Identical
  observations at one location (e.g. `ECDHE` named by two suites of one cipher string) are
  separate occurrences: the n-th repeat (n ≥ 2) adds `#n` to the ID input, so they are never
  merged and the first occurrence keeps its plain ID (Phase 3.1).
- **Group findings into assets.** Phase 2 uses one asset per (scan target, detector asset
  kind), with id `"<kind>:<target name>"`. Phase 5 refines this with `janus-assets.yaml`
  path globs.
- **Return a `ScanResult`** stamped with the JANUS and rules versions.

Detector data files (`source_apis.yaml`, `crypto_libraries.yaml`) are *recognition* data.
They map an API, package or config directive to an algorithm name and parameters. They never
contain risk classes.

**Evidence rule.** Evidence is the trimmed source/config line, or for certs/keys a description
(subject, key type, PEM label). Private-key material is never copied into evidence. Encrypted
keys and stores are reported from their unencrypted metadata only. JANUS never tries a
password.

## Consequences

- Classification stays in one place. A detector bug cannot produce a wrong risk class, only a
  wrong or missing observation, and that is exactly what the benchmark measures per detector.
- Detectors are trivially unit-testable: give them a path and compare observations.
- Firmware recursion (Phase 4) reuses `accepts`/`detect` on extracted files unchanged.
- The asset granularity in Phase 2 is coarse. Risk scoring needs per-asset metadata, which is
  deferred to Phase 5 by design.
