# JANUS risk model

How `janus plan` turns findings into a prioritised PQC migration plan. Every formula is given
in math notation and in Python, exactly as implemented in `src/janus/risk/scoring.py`.
Parameters live in `src/janus/rules/risk_model.yaml` (versioned, validated at load time;
ADR-0010). Recommendations come from `src/janus/rules/migration_map.yaml` (ADR-0011).

## Symbols

| Symbol | Python | Meaning | Range / unit |
|---|---|---|---|
| X | `shelf_life_years` | How many years the data protected by this crypto must stay secret | years ≥ 0 |
| Y | `migration_years` | Estimated years to migrate the asset that holds this crypto | years > 0 |
| Z | `years_to_crqc` | Assumed years until a cryptographically relevant quantum computer (CRQC) | years ≥ 0 |
| H | `h` | 1 if Mosca's inequality holds (harvest-now-decrypt-later exposure), else 0 | {0, 1} |
| R | `r` | Value of the item's effective risk class | [0, 1] |
| E | `e` | Value of the asset's exposure | [0, 1] |
| D | `d` | Deadline pressure | [0, 1] |
| T | `deadline` | DoW deadline for the asset: 2030-12-31 if high-impact, else 2031-12-31 | date |
| t | `as_of` | The plan date (`--as-of`, default today, recorded in the plan) | date |
| m | `months_remaining` | Fractional months from t to T (negative once T has passed) | months |
| M | `deadline_horizon_months` | Horizon over which D rises from 0 to 1 | months > 0 |
| w_r, w_e, w_h, w_d | `weights.risk`, `.exposure`, `.hndl`, `.deadline` | Weights; must be ≥ 0 and sum to 1 | [0, 1] |
| P | `priority` | Priority score | [0, 100] |

## 1. Mosca's inequality (harvest-now-decrypt-later)

Data recorded today can be decrypted once a CRQC exists. It is at risk if it must stay secret
longer than the time we have left after migrating:

$$H = \begin{cases} 1 & \text{if } X + Y > Z \\ 0 & \text{otherwise} \end{cases}$$

```python
def mosca_holds(shelf_life_years: float, migration_years: float, years_to_crqc: float) -> bool:
    return shelf_life_years + migration_years > years_to_crqc


h = 1 if mosca_holds(x, y, z) else 0
```

The inequality is strict. With the defaults X = 10 and Z = 10, every asset kind with
Y > 0 has H = 1: data that must stay secret for 10 years is already exposed if a CRQC
arrives in 10. Shorter shelf lives lift that. For example, X = 5 and Y = 2 give
7 ≤ 10, so H = 0.

## 2. Deadline pressure

$$m = \frac{(T - t)_{\text{days}}}{365.2425 / 12}, \qquad D = \operatorname{clamp}\!\left(1 - \frac{m}{M},\ 0,\ 1\right)$$

```python
DAYS_PER_MONTH = 365.2425 / 12  # mean Gregorian month


def months_remaining(as_of: date, deadline: date) -> float:
    return (deadline - as_of).days / DAYS_PER_MONTH


def deadline_pressure(as_of: date, deadline: date, horizon_months: float) -> float:
    return clamp(1.0 - months_remaining(as_of, deadline) / horizon_months)
```

`clamp(v, lo=0, hi=1) = min(max(v, lo), hi)`.

- **No wall clock.** D depends only on `as_of`, never on the wall clock. The CLI is the only
  place that reads "today", and it records the date in the plan.
- **Behaviour over time.** With M = 72, D is 0 until six years before the deadline, rises
  linearly to 1 at the deadline, and stays at 1 after it.
- **Worked example.** As of 2026-12-04, the 2031-12-31 deadline gives
  m = 1853 / 30.436875 ≈ 60.88 and D ≈ 0.1544. The 2030-12-31 deadline gives
  m = 1488 / 30.436875 ≈ 48.89 and D ≈ 0.3210.

## 3. Effective risk class (conservative under missing parameters)

The classifier assigns a risk class from `algorithms.yaml` (ADR-0002). The plan scores the
**effective** risk class, the worst case over what missing information could hide:

$$\text{effective}(f) = \operatorname*{argmax}_{c \,\in\, \{c_0\} \cup O(f)} R(c)$$

Here c₀ is the classified risk class. O(f) is the set of outcomes of the rule's key-size
and parameter-set overrides that could apply to f: their usage condition matches, and
**neither** f's key size **nor** its parameter set is known. When either one is known, the
strength is determined (they encode the same thing; DH-2048 can only be group 14), so
O(f) = ∅.

```python
strength_unknown = c.key_size is None and c.parameter_set is None
outcomes = [
    ov.quantum_risk or rule.quantum_risk
    for ov in (rule.overrides if strength_unknown else ())
    if could_apply(ov.when, usage) and depends_on_key_size_or_parameter_set(ov.when)
]
effective = max([c.quantum_risk, *outcomes], key=lambda k: R[k])
needs_review = bool(outcomes) or effective is QuantumRisk.UNKNOWN
```

| Finding | Classified | Effective | Flag |
|---|---|---|---|
| RSA, size unknown | QUANTUM_VULNERABLE | BROKEN_CLASSICAL (`< 2048` is possible) | ⚠ needs review |
| RSA-3072 | QUANTUM_VULNERABLE | QUANTUM_VULNERABLE | |
| AES, size unknown | UNKNOWN | UNKNOWN (0.5 is already worse than WEAKENED's 0.4) | ⚠ |
| BLAKE2b, output unknown | PQC_SAFE (512-bit default) | QUANTUM_WEAKENED (`< 384` is possible) | ⚠ |
| Name not in `algorithms.yaml` | UNKNOWN | UNKNOWN | ⚠ |

This guarantees that missing information never lowers a priority. A property test checks
it: removing the key size or parameter set from a finding never lowers its score.

## 4. Priority score

$$P = 100 \cdot \operatorname{clamp}\!\Big(R \cdot \big(w_r + w_e E + w_h H + w_d D\big),\ 0,\ 1\Big)$$

```python
def priority(r: float, e: float, h: float, d: float, w: Weights) -> float:
    return 100.0 * clamp(r * (w.risk + w.exposure * e + w.hndl * h + w.deadline * d))
```

**Context scales with risk.** The bracket is the *context multiplier*. It is `w_r` (0.40) for
an offline asset with no harvest-now-decrypt-later exposure and no deadline pressure, and
rises to 1 for a network-facing, Mosca-exposed asset at its deadline. R scales it.
Consequences:
- **Safe crypto scores 0.** R = 0 (PQC_SAFE) gives P = 0 in any context.
- **Ranking within a context.** Given identical context, a worse risk class always scores at
  least as high.
- **Mosca only matters for breakable crypto.** H is multiplied by R, so it adds nothing when
  R = 0.

**Monotonicity.** All weights are ≥ 0, R ≥ 0, and R, E, H and D are each non-decreasing in
their inputs:
- R is non-increasing along the severity order, which the loader enforces;
- E is non-increasing from network-facing to offline, also enforced;
- H is non-decreasing in X and Y;
- D is non-decreasing in t and decreasing in the time left.

The product of non-negative non-decreasing terms is non-decreasing, so P never drops when
exposure, shelf life or deadline pressure rises, or when the item moves to a worse risk
class. Property tests (hypothesis) check each of these, plus R = 0 ⇒ P = 0.

### Why the formula changed (ADR-0010 amendment 1)

The project spec originally added the context terms independently of R:

$$P_{\text{old}} = 100 \cdot \operatorname{clamp}\!\left(w_r R + w_e E + w_h H + w_d D,\ 0,\ 1\right)$$

```python
priority_old = 100 * min(max(w_r * R + w_e * E + w_h * H + w_d * D, 0), 1)
```

With the additive form, a PQC_SAFE finding still scored up to 100·(w_e + w_h + w_d) = 60 from
context alone. Mosca's term, which only means something if the crypto is breakable by a
CRQC, added a flat 25 points to everything on a long-lived asset. The multiplicative form
keeps the same symbols, weights and defaults, and makes context an amplifier of risk.

**Worked examples, as of 2026-12-04.** Each value comes from a real run of both formulas.

| Item | R | E | H | D | P (old, additive) | P (new) |
|---|---:|---:|---:|---:|---:|---:|
| RSA, size unknown (scored BROKEN), source code, default metadata (internal, X = 10, Y = 1), deadline 2031-12-31 | 1.0 | 0.6 | 1 | 0.1544 | 79.3166 | **79.3166** |
| AES-128 (WEAKENED), network-facing, high-impact (2030-12-31), X = 25, Y = 1 | 0.4 | 1.0 | 1 | 0.3210 | 65.8150 | **35.9260** |
| PQC_SAFE item, network-facing, high-impact, X = 25, Y = 5 | 0.0 | 1.0 | 1 | 0.3210 | 49.8150 | **0.0000** |

At R = 1 both forms agree. Below that, the new form pulls weaker-risk items down
proportionally.

**Score bands by risk class.** The bracket lies in [w_r, 1] = [0.40, 1] for any context, so
each class has a fixed range:

| Class | R | P range |
|---|---:|---|
| BROKEN_CLASSICAL | 1.0 | 40–100 |
| QUANTUM_VULNERABLE | 0.8 | 32–80 |
| UNKNOWN | 0.5 | 20–50 |
| QUANTUM_WEAKENED | 0.4 | 16–40 |
| HYBRID | 0.1 | 4–10 |
| PQC_SAFE | 0.0 | 0 |

So no WEAKENED, HYBRID or SAFE item can outrank a BROKEN one, in any context. Context still
decides the order between overlapping classes, such as a network-facing VULNERABLE item
versus an offline BROKEN one. A property test checks the bands.

## 5. Plan assembly

1. **Resolve the asset.** Each finding goes to the first `janus-assets.yaml` asset whose
   glob (`fnmatch`; `*` crosses `/`) matches its path. For firmware findings that is the
   image path before `!/`. Unmatched findings use the defaults below and list them in
   `defaults_used`.
2. **Skip what needs no action.** CNSA 2.0-compliant findings are skipped (`no_action`), and
   linked libraries (ADR-0008) are listed as context only.
3. **Group into items.** Findings are grouped by
   `(asset, rule or name, usage, key size, parameter set, evidence kind)`. Findings in one
   item share every score input, so the item's P is their P.
4. **Order.** Items are grouped by deadline T, then sorted by `(−P, asset, algorithm, usage,
   first finding id)`, a total order, so the plan is deterministic.
5. **Recommend.** Each item gets its replacement, transition option and effort tier from the
   migration map. The first matching entry wins.
6. **Roll up.** A networkx graph (asset → file → crypto) gives the per-asset rollup;
   `--graph` exports it.

## Default values and why

| Parameter | Default | Reasoning |
|---|---|---|
| R table | BROKEN 1.0, VULNERABLE 0.8, UNKNOWN 0.5, WEAKENED 0.4, HYBRID 0.1, SAFE 0.0 | Project spec. Broken-today outranks broken-by-Shor. UNKNOWN sits just above WEAKENED, because "we cannot tell" must not rank below a known Grover-reduced case. HYBRID keeps a small residual because the classical half still needs retiring. |
| E table | network-facing 1.0, internal 0.6, offline 0.3 | Project spec. Network-facing traffic is what harvest-now-decrypt-later adversaries record. Offline data still leaks through backups and exfiltration, so it is not 0. |
| Default exposure | internal | The spec leaves it open. "Internal" is the middle value: assuming network-facing everywhere would flatten the plan, and assuming offline would understate risk. Findings using it are marked `defaults used: exposure`, so reviewers can set it. |
| X (default shelf life) | 10 years | Project spec. A common retention horizon for business, health and government records. Long-lived secrets (identity keys, archives) should set more in `janus-assets.yaml`. |
| Y, source code | 1 year | Project spec: a code change plus a release cycle. |
| Y, config | 0.5 years | Project spec: configuration only, but needs coordinated rollout. |
| Y, service binary | 2 years | Project spec: rebuild, re-test and redeploy, often against vendor libraries. |
| Y, embedded firmware | 5 years | Project spec: field devices, signing chains and long update cycles. |
| Y, dependency | 1 year | JANUS choice: upgrading or replacing a library is a code change, like source. |
| Y, certificate store | 0.5 years | JANUS choice: certificate rotation is operational, like config, but needs CA support for ML-DSA. |
| Y, TLS endpoint | 0.5 years | JANUS choice: server configuration (enable hybrid groups), like config. |
| Z (years to CRQC) | 10 years | Project spec. A middle-of-the-range expert estimate. With X = 10, every asset with any migration time satisfies Mosca, which is the conservative default for planning. |
| Deadlines | high-impact 2030-12-31, otherwise 2031-12-31 | DoW PQC deadlines (project spec). |
| M (D horizon) | 72 months | Project spec (`D = 1 − months_remaining / 72`): pressure starts six years out. |
| w_r, w_e, w_h, w_d | 0.40, 0.20, 0.25, 0.15 | Project spec. Algorithm risk is the largest single term. HNDL exposure is next, because it is irreversible once data is recorded. Exposure and deadline refine the order. They sum to 1, so P spans 0–100. |

To change a default, edit `risk_model.yaml` and bump its `version`, or pass
`janus plan --risk-config my-model.yaml`. A file whose weights do not sum to 1, whose tables
miss a value, or whose R or E tables are not monotone is rejected at load time.
