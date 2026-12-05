# ADR-0020: The 1.0.0 release gate

- Status: accepted (criteria approved as proposed at Phase 9 Stop 1, 2026-12-05)
- Date: 2026-12-05

## Context

v0.9.0 shipped as pre-1.0 because holdout v2, real open-source code, measured recall at
0.1196 and precision at 0.5556 (`benchmarks/holdout-v2-results.json`, commit `d6b761e`).
Phase 9 is an accuracy round. This ADR fixes the bar for calling the result 1.0.0 **before**
any Phase 9 fix is written and before holdout v3 is scored, so the bar cannot move to fit the
result.

## Options

1. **A fixed absolute recall target** (for example ≥ 0.50). Easy to state, but the v3
   difficulty is unknown until v3 is labelled, so the target would be arbitrary.
2. **A relative target against a sealed baseline on the same set,** plus a precision floor
   and no-regression rules. This measures the improvement Phase 9 actually made on unseen
   code.

## Decision

Option 2. **The baseline** is holdout v3 scored once with the code at tag `v0.9.0`, in a git
worktree, before any Phase 9 fix is applied (`benchmarks/holdout-v3-baseline.json`, totals
only). **The final** score is holdout v3 scored once with the Phase 9 code.

**1.0.0 requires all four criteria:**

| | Criterion | Measured on | Pass condition |
|---|---|---|---|
| a | Recall and precision on unseen real code | holdout v3, overall | final recall ≥ 2 × baseline recall **and** final precision ≥ 0.80 |
| b | No regression on the dev sets | dev1, holdout-v1, dev2, overall F1 | no set loses more than 0.02 F1 against its v0.9.0 value, unless an amendment to this ADR explains why for that set |
| c | No false positives in clean files | every set, including holdout v3 | clean-file false positives = 0 |
| d | Every new rule is sourced | every rule added in Phase 9 | names its library and cites documentation or source code in the rule entry |

**v0.9.0 reference values for criterion b** (overall F1, from the committed results files):

| Set | TP / FP / FN | F1 |
|---|---|---:|
| dev1 (`benchmarks/results.json`) | 133 / 4 / 9 | 0.9534 |
| holdout-v1 (`benchmarks/holdout-results.json`) | 108 / 2 / 17 | 0.9191 |
| dev2 (`benchmarks/holdout-v2-results.json`) | 25 / 20 / 184 | 0.1969 |

Clean-file false positives were 0 on all three at v0.9.0.

**Candidate findings.** Findings inferred for run-time choices carry evidence kind `candidate`
and lower confidence. They count as findings when scored: a wrong candidate is a false
positive, and that cost appears in criterion a's precision floor.

**Outcome:**
- **All four met:** the release is 1.0.0, tagged after the user confirms.
- **Any criterion not met:** the release is **0.10.0**, not 1.0.0. The README states which
  criterion failed, and by how much.
- **Recording:** each criterion is reported as met or not met, with its numbers, at Phase 9
  Stop 3.

## Consequences

- **Doubling recall is a large bar when the baseline is low,** and a modest one when it is
  high. Either way, the precision floor stops recall from being bought with noise.
- **The baseline is sealed:** it is scored with the v0.9.0 code, so later fixes cannot raise
  it.
- **Criterion b allows an explained regression.** Real-code fixes can shift dev1 and holdout
  v1 labels-to-findings matching, and the explanation must be written down, not waved
  through.
