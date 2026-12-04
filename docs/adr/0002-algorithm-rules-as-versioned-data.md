# ADR-0002: Algorithm classification rules as a versioned data file

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Every finding needs exactly one `quantum_risk` class and a separate `cnsa2_compliant` flag. The
mapping from algorithm to class depends on parameters: RSA < 2048 is `BROKEN_CLASSICAL` while
RSA ≥ 2048 is `QUANTUM_VULNERABLE`; AES-128 is `QUANTUM_WEAKENED` while AES-256 is `PQC_SAFE` and
CNSA 2.0 compliant; ML-KEM-768 is `PQC_SAFE` but only ML-KEM-1024 is CNSA 2.0. Policy also
changes over time (NIST IR 8547 transition dates, CNSA 2.0 updates). Detectors see names in
many spellings (`AES_256_GCM`, `aes-256-gcm`, `id-aes256-GCM`, `X25519MLKEM768`) or only OIDs.

## Options

1. Hard-code the classification in Python, either per detector or centrally.
2. Keep a central YAML data file validated by a Pydantic schema, plus a small generic
   interpreter (aliases, regex patterns with named groups, ordered parameter overrides).
3. Use a full policy language (OPA/Rego, CEL).

## Decision

Option 2. `src/janus/rules/algorithms.yaml` contains:

- `schema_version` (integer; bumped when the file *format* changes) and `version`
  (CalVer `YYYY.MM.N`; bumped whenever any classification changes). The version is stamped into
  every `Classification` and `ScanResult`.
- One entry per algorithm family with `id`, `name`, `primitive` (CycloneDX 1.6 vocabulary),
  `asset_type`, base `quantum_risk` and `cnsa2_compliant`, `aliases`, `patterns`, `oids`,
  optional `replacement` and a mandatory `source` note.
- `overrides`: an ordered list of `{when: {...}, quantum_risk?, cnsa2_compliant?, note?}`.
  The first override whose conditions all hold wins. Conditions are `key_size_lt`,
  `key_size_gte`, `key_size_in`, `parameter_set_in`, `parameter_set_lt` (numeric parameter
  sets only, e.g. BLAKE2b output bits; added in rules 2026.12.3) and `usage_in`.

- `usage_rules` per entry (added in rules 2026.12.4): report another rule when an algorithm is
  used as a given primitive. A named curve (`secp384r1`) used as a key-exchange group is ECDH,
  not "Elliptic-curve key". Targets must exist and may not redirect again.
- `usage_names` (added in rules 2026.12.2): a display-name template per base primitive and
  usage, e.g. `hash: {mac: "HMAC-{name}", kdf: "{name} (KDF)"}`. When an algorithm is used as
  a different primitive (SHA-1 inside HMAC), the classifier reports that name instead of the
  rule name. Reason: usage overrides can change the risk class, and one displayed name must
  never map to two risk classes (`SHA-1` BROKEN_CLASSICAL vs `HMAC-SHA-1` QUANTUM_WEAKENED).
  A fixture-wide test enforces that invariant; only a different key size may explain two
  classes under one name. Templates must contain exactly one `{name}` placeholder.

Lookup order: OID (if given) → exact normalised alias/id → patterns in file order (full match).
Names are normalised to lowercase, and runs of whitespace, `_` or `/` become `-`. Unmatched
input gets `UNKNOWN` with `rule_id = null` and is never guessed.

The loader enforces these invariants at load time, and tests exercise them:

- ids, normalised aliases and OIDs are unique across the file;
- patterns compile and only use the named groups `key_size`, `parameter_set` and `mode`;
- every condition block is non-empty;
- `cnsa2_compliant: true` is only possible together with `PQC_SAFE`, for the base entry and for
  every override.

## Consequences

- Classification is reviewable by non-programmers, and diffs to policy are explicit in git.
- A rules version lets two scans be compared knowing whether the *policy* or the *code* changed.
- The regex/override interpreter is deliberately small. Anything it cannot express
  (e.g. composite signature algorithm identifiers like `sha256WithRSAEncryption`) is
  decomposed by the detector into separate observations (hash + signature) before
  classification.
- OPA/CEL was rejected as an extra runtime dependency with a learning curve that buys nothing for
  a lookup table with thresholds.
