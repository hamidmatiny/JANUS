# ADR-0010: Risk model, priority score and migration plan

- Status: accepted
- Date: 2026-12-04

## Context

Phase 5 turns classified findings into an ordered PQC migration plan, grouped by the DoW
deadlines: high-impact systems by 2030-12-31, all systems by 2031-12-31. The project
specification (Section 3) fixes the shape of the model:

- Mosca's inequality decides harvest-now-decrypt-later exposure.
- A weighted priority score in 0–100 combines risk class, exposure, Mosca and deadline
  pressure.

Several properties are not in the formula itself, but a plan is useless without them:

- **Determinism.** The same scan, asset file, config and as-of date must give a
  byte-identical plan.
- **Conservatism under missing data.** Holdout key-size accuracy is 70.8% (Phase 3.1), so
  "key size unknown" is common. Missing information must never lower a priority.
- **Monotonicity.** Worse inputs must never produce a lower score.
- **Auditability.** Every number in the score must be traceable to a formula, a symbol and a
  default with a stated reason (`docs/risk-model.md`).

## Options

1. Hard-code the formula, tables and weights in Python. This is simple, but every tuning
   change becomes a code change, and nothing validates the weights.
2. A versioned data file for parameters (`risk_model.yaml`), validated at load time, plus a
   small pure-function engine. A run may supply an override file.
3. A general rules or policy engine. Overkill for one weighted sum (same reasoning as
   ADR-0002).

## Decision

Option 2.

### Parameters are data

`src/janus/rules/risk_model.yaml` is versioned and source-noted. It holds:

- the R table (risk class → value) and the E table (exposure → value);
- Y defaults per asset kind, and the default X;
- Z (`years_to_crqc`);
- the deadlines;
- the D horizon (72 months);
- the weights.

The loader refuses a file where:

- the weights do not sum to 1 (|Σw − 1| ≤ 1e-9);
- any weight is negative;
- any table value lies outside [0, 1];
- a table misses an enum member;
- the R table is not monotone in risk severity.

`janus plan --risk-config FILE` swaps in an override file, which passes the same validation.

### The formulas are implemented exactly as specified

`docs/risk-model.md` gives each one in math and Python. In summary:

```
H = 1 if X + Y > Z else 0
D = clamp(1 − months_remaining(as_of, deadline) / 72, 0, 1)
P = 100 · clamp(R · (w_r + w_e·E + w_h·H + w_d·D), 0, 1)   # amended, see Amendment 1
```

### As-of date, never the wall clock

`D` depends on an explicit `as_of: date` argument. `janus plan --as-of YYYY-MM-DD` defaults
to today, and **the CLI is the only place in `src/` that reads the clock**. The as-of date is
recorded in the plan output.

Scan timestamps follow the same rule: `engine.scan` takes `started_at`, and the CLI sets both
`started_at` and `finished_at`. A test walks the AST of `src/` and fails on any
`datetime.now`, `datetime.utcnow`, `date.today`, `time.time` or `time.time_ns` call outside
`cli.py`.

`months_remaining = (deadline − as_of).days / (365.2425 / 12)`. This uses fractional months
of the mean Gregorian length, so D changes smoothly and identically on every platform.

### Unknown parameters are scored as the worst case

R is computed from the finding's rule in `algorithms.yaml`. When the finding's
**strength is unknown**, every outcome the rule's key-size or parameter-set overrides allow
counts as possible. That includes overrides whose other conditions, such as `usage_in`,
match the finding. Strength is unknown when **neither** the key size **nor** the parameter
set is known: both encode the same strength (DH-2048 is group 14 and can never be group 1),
so knowing one settles the other.

- The effective risk class is the most severe of the classified class and those possible
  outcomes.
- The item is marked `needs_review`, with a reason.
- Examples:
  - RSA with no key size is classified QUANTUM_VULNERABLE, but `< 2048` would be BROKEN,
    so it is scored BROKEN and flagged for review.
  - BLAKE2b with no output size is PQC_SAFE by default, but `< 384` is QUANTUM_WEAKENED, so
    it is scored WEAKENED and flagged.
- Findings no rule matches are UNKNOWN (R = 0.5) and always `needs_review`.

Asset metadata that falls back to defaults (no entry in `janus-assets.yaml`) is reported as
`defaults used`. The defaults are documented choices, not guesses about a specific asset.

### Plan shape

- Findings map to assets: first match among the `janus-assets.yaml` path globs, otherwise the
  scan's per-kind asset.
- Findings are grouped into plan items by everything that affects the score or the
  recommendation:
  - asset;
  - rule (or name);
  - usage primitive;
  - key size;
  - parameter set;
  - evidence kind.
- Items are split by deadline group (2030-12-31 for high-impact assets, 2031-12-31
  otherwise).
- Within a group, items are sorted by priority descending, then by a total order on stable
  keys: asset, algorithm, usage, first finding id.
- The plan lists only findings that need action:
  - **listed:** not CNSA 2.0 compliant; this includes PQC_SAFE-but-non-CNSA items such as
    ML-KEM-768, which still need a parameter upgrade;
  - **counted, not listed:** CNSA-compliant findings, recorded as `no_action`;
  - **listed separately:** linked-library findings (ADR-0008), as context and not as items.
- Each item carries the CNSA 2.0 replacement, the transition option and the effort tier from
  the migration map (ADR-0011).

### Graph

A networkx `DiGraph` links asset → file → crypto asset. It drives the per-asset rollup in the
plan (finding count, item count, maximum priority), and `--graph` exports it as node-link
JSON with sorted keys. Neo4j stays an optional later export (ADR-0001).

## Consequences

- **Reproducible plans.** Identical inputs and as-of date give identical bytes, which the
  snapshot test checks.
- **Context scales risk.** A PQC_SAFE item scores 0 in any context, and Mosca matters only
  for breakable crypto (Amendment 1). Each risk class has a fixed score band
  (`docs/risk-model.md`).
- **More flagged review items.** The worst-case rule raises many priorities where key sizes
  are unknown, especially for binary findings. That is the intended trade-off: a false alarm
  costs a review, while a missed weak key costs a breach.
- **Config errors fail loudly at load time,** instead of producing a quietly wrong plan.

## Amendment 1 (2026-12-04): context scales with risk

**Context.** The specification's additive priority,
`P = 100·clamp(w_r·R + w_e·E + w_h·H + w_d·D, 0, 1)`, let the context terms contribute
independently of the algorithm. Two consequences were wrong for a migration plan:

- **Safe crypto still scored.** A PQC_SAFE (R = 0) finding could score up to
  100·(w_e + w_h + w_d) = 60 from context alone.
- **Mosca applied to unbreakable crypto.** Mosca's inequality is about data protected by
  *breakable* crypto being harvested now and decrypted later. The additive form gave its 25
  points to everything on a long-lived asset, including crypto a CRQC cannot break.

The specification's owner ruled the formula flawed (not the implementation) and specified
the replacement.

**Decision.** Same symbols, weights and defaults, multiplicative in R:

```
Math:   P = 100 · clamp( R · (w_r + w_e·E + w_h·H + w_d·D), 0, 1 )
Python: priority = 100 * min(max(R * (w_r + w_e*E + w_h*H + w_d*D), 0), 1)
```

The bracket is a context multiplier in [w_r, 1] = [0.40, 1].

**Consequences.**
- **R = 0 ⇒ P = 0.**
- **Within one context, a worse risk class never scores lower.**
- **Monotonicity is preserved,** because it is a product of non-negative, non-decreasing
  factors.
- **Every class has a fixed band:** BROKEN 40–100, VULNERABLE 32–80, UNKNOWN 20–50,
  WEAKENED 16–40, HYBRID 4–10, SAFE 0.
- **Unchanged for R = 1:** scores for BROKEN items are identical to the additive form. Lower
  classes drop proportionally. For example, AES-128 on a network-facing, high-impact,
  Mosca-exposed asset went from 65.8150 to 35.9260 as of 2026-12-04 (real run; worked
  examples in `docs/risk-model.md`).
- **Tests:** property tests cover R = 0 ⇒ P = 0, "worse class ≥ better class under identical
  context", and the score bands. `make mutation` includes a mutation that reverts to the
  additive form.
