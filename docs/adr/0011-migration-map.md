# ADR-0011: Migration recommendations as a versioned data file

- Status: accepted
- Date: 2026-12-04

## Context

Each plan item must name what to migrate to. Examples:

- RSA-2048 signing → ML-DSA-87;
- ECDH key exchange → ML-KEM-1024, with hybrid X25519MLKEM768 as the transition;
- firmware signing → LMS/XMSS.

The right answer depends on the algorithm, on how it is used (signature vs key
establishment, hash vs MAC), and sometimes on the asset kind (code signing for firmware).
Like classification (ADR-0002), recommendations are policy. They change as NIST, NSA and the
IETF publish, and they must be reviewable without reading code.

## Options

1. A Python `dict` or `if` chain in the planner. Not reviewable, unversioned, and not
   validated.
2. Extend `algorithms.yaml` with richer `replacement` fields. That mixes "how bad is it" with
   "what do we do about it", and a single replacement string cannot express usage- or
   asset-dependent answers.
3. A separate versioned `migration_map.yaml`: ordered entries, first match wins, each with a
   source note, validated against `algorithms.yaml` at load time.

## Decision

Option 3: `src/janus/rules/migration_map.yaml`.

### Entry format

```yaml
- match: {rule_id: rsa, usage: [signature]}   # all keys optional, all must hold
  replacement: "ML-DSA-87"                    # CNSA 2.0 end state
  transition: "Composite ML-DSA-87 + RSA-3072 certificates, or dual certificates"
  effort: high                                # low | medium | high
  source: "CNSA 2.0 (2022/2024); FIPS 204"
```

- **Match keys:**
  - `rule_id`, or `rule_ids` (a list): ids from `algorithms.yaml`;
  - `usage`: primitives from the CycloneDX 1.6 vocabulary;
  - `asset_kind`: asset kinds, e.g. `embedded_firmware`;
  - `unmatched: true`: findings no rule matches.
- **Resolution:** entries are tried in file order and the first match wins. The final entry
  must be a catch-all (`match: {}`, "manual review"), so every finding gets a recommendation.

### Load-time validation

Like `algorithms.yaml`, the loader enforces:

- every `rule_id` exists in `algorithms.yaml`;
- every `usage` and `asset_kind` value is a known enum member;
- `effort` is one of `low`, `medium`, `high`;
- `source` is non-empty;
- the last entry is a catch-all;
- **coverage:** every rule that is not CNSA-compliant in every outcome has at least one
  non-catch-all entry that matches it. Adding an algorithm without a recommendation fails
  CI.

### Scope

Effort tiers are informational: an ordering hint for teams, not part of the priority score.
The score uses only the spec's terms (ADR-0010). `algorithms.yaml`'s short `replacement`
string remains the classification hint shown in scan output. The migration map is the
authority for the plan.

## Consequences

- **Reviewable changes.** Recommendation changes are one-line, source-noted diffs.
- **Usage- and asset-aware answers** without code changes. For example, ECDSA on
  `embedded_firmware` with signature usage maps to LMS/XMSS (CNSA 2.0 software/firmware
  signing), and everywhere else to ML-DSA-87.
- **Two short strings can disagree** (the classification hint and the plan recommendation).
  The plan is authoritative, and a test checks that both name the same CNSA family for the
  main algorithms.
