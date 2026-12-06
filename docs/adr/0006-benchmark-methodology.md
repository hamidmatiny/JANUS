# ADR-0006: Benchmark corpus and scoring methodology

- Status: accepted
- Date: 2026-12-04

## Context

The README may only cite detection quality numbers that a command produced (CLAUDE.md rule 4).
The detectors were developed against `tests/fixtures/`, so scoring on those fixtures would
measure memorisation, not detection. We need an independent labelled corpus and a scoring
procedure that is fixed *before* the first score is seen, so that it cannot be bent to flatter
the output.

## Options

1. Score on `tests/fixtures/`: free, but inflated by construction.
2. Score on real open-source repositories: realistic, but labelling thousands of files by hand
   is out of scope for v1, and their licences and size complicate vendoring.
3. A small hand-written corpus of realistic mini-projects, new code, labelled before JANUS ever
   runs on it, with the labels committed separately.

## Decision

Option 3, as `benchmarks/corpus/<item>/` with one `labels.yaml` per item.

### Process (enforced by git history)

1. Write the corpus item: new code, configs and public certificates. Nothing is copied from
   `tests/fixtures/`.
2. Write `labels.yaml` by reading the code, not the JANUS output. Line numbers come from the
   text; risk classes come from applying `algorithms.yaml` to the *true* parameters.
3. Check the labels only against the policy: the label's own rule id, key size and usage are
   run through the classifier. JANUS is not run on the corpus.
4. Commit the corpus and labels in their own commit.
5. Only then run `make benchmark`. Labels are not edited to match the output. A labelling
   mistake found later is fixed in a separate commit that explains why.
6. Phase 3 does not tune detectors to the corpus. Misses are recorded for later phases.

### Labelling rules

- **Unit: one label per algorithm per call site or config token.** A call that selects or
  instantiates an algorithm (`getInstance("RSA")`, `hashes.SHA256()`,
  `new SecretKeySpec(k, "AES")`, `EVP_aes_256_gcm()`) is a call site. When one instance is
  spread over several statements (`getInstance("RSA")` then `initialize(bits)`), the label
  lists every acceptable line, and either line matches.
- **Composite names are decomposed as the standard defines them.** A TLS suite gives key
  exchange, authentication, bulk cipher and (non-AEAD only) MAC. `SHA384withECDSA` gives a
  signature and a hash. A JWT `RS256` gives RSA and SHA-256. Fernet gives AES-128 and
  HMAC-SHA-256.
- **Certificates:** subject public key, signature algorithm and signature hash. These labels
  have no line, so any line in the file matches.
- **Dependencies:** one label per dependency that is a cryptographic library or exists for
  crypto (JWT, password hashing, TLS). Non-crypto packages get no label.
- **True values, not detectable values.** A key size passed through a function parameter is
  labelled with the value the caller passes. When the true value is genuinely undeterminable
  (e.g. a key length that only arrives at run time), the label omits it and the policy then
  gives `UNKNOWN`.
- **Disabled-algorithm lists** (`jdk.tls.disabledAlgorithms`, `!MD5` in cipher strings) are
  not usage and get no label.
- **No policy entry:** crypto with no rule in `algorithms.yaml` (PBKDF2, scrypt) is labelled
  with a `name` and risk `UNKNOWN`. This measures policy coverage gaps honestly.
- **Tags** mark hard cases: `cross-function`, `wrapper`, `alias`, `constant`, `dynamic`,
  `macro`, `implicit-default`, `no-rule`, `fully-qualified`, `cross-statement`.
- `clean_files` lists files with no crypto at all. Any finding there is a false positive and
  is reported separately.

### Matching

Matching is done within one corpus item. A finding matches a label when all of these hold:

- the detector is the same;
- the file is the same;
- the line is in the label's allowed lines, or the label has no line;
- for algorithm labels, the finding's classified `rule_id` equals the label's `rule_id`, or,
  for `name` labels, the finding is unmatched by the policy and its normalised name equals the
  label's.

The matching key deliberately excludes key size and risk, so a detection with a wrong
parameter still counts as a detection. The parameter error is then scored by the risk-class
metrics and by key-size accuracy.

Matching is one-to-one over multisets. Candidates are paired in a fixed order: exact key-size
agreement first, then by line, then by label id. This makes the result deterministic.

Dependency findings are collapsed to one predicted item per `(file, line)`. One package can
produce several algorithm findings, but it is one dependency.

### Scores

- **Per detector:** TP, FP, FN, precision, recall and F1.
- **Per risk class** (algorithm labels only; dependencies have no single class):
  - A matched pair whose predicted class equals the labelled class is a TP for that class.
  - A matched pair with a different class is an FP for the predicted class and an FN for the
    labelled class.
  - An unmatched finding is an FP for its class; an unmatched label is an FN for its class.
- **Overall:** micro-averaged over all detectors.
- **Key-size accuracy:** over matched labels that carry a key size.
- **Clean-file false positives:** counted separately.
- **Undefined ratios:** precision, recall or F1 with a zero denominator is reported as `null`,
  never 0 or 1.

### Output

`benchmarks/results.json` holds every metric plus a `misses` list (false negatives with tags
and notes), `false_positives` and `risk_mismatches`, so later phases can target them. It is
regenerated by `make benchmark` (also run by `make metrics`). The README section is written
from this file by the same script. Numbers are never typed by hand.

## Consequences

- **Small corpus.** Corpus v1 is small: 6 items, 115 labels. Its numbers are indicative, with
  wide uncertainty, and the README says so.
- **Same author.** The detectors and the corpus were written by the same author, a known
  threat to validity. It is mitigated by labelling true values, deliberately including cases
  the detectors are known not to handle (cross-function values, wrappers, dynamic names), and
  committing the labels first.
- **Strict matching.** A detection on the right line with the wrong `rule_id` (e.g. `ec`
  instead of `ecdh` for a TLS curve) counts as one FP and one FN. That is strict, but it is
  what a CBOM consumer would see.
- **Future corpus versions** add items; they do not rewrite v1 labels. The scorer accepts any
  number of items.

## Amendment 1 (2026-12-04): dev set and held-out set

**Context.** Phase 3.1 fixes detector bugs that the corpus v1 run exposed. Once its misses
guide fixes, corpus v1 measures how well JANUS fits corpus v1, not how well it generalises.

**Decision.**

- `benchmarks/corpus/` (corpus v1) is the **dev set** from now on. Its per-label misses may
  guide fixes, so its scores will drift optimistic over time. `make benchmark` scores it and
  writes `benchmarks/results.json`, with every miss and false positive listed.
- `benchmarks/holdout/` (holdout v1) is the **held-out set**. It follows the same rules as v1:
  - new code, in a different style and with different libraries;
  - the same hard-case tags;
  - labels written from code and policy only.
  It was committed in `ba109a8`, before any Phase 3.1 detector fix and before JANUS ever ran
  on it.
- The holdout is scored only at phase boundaries (`make holdout`, also run by
  `make metrics`), never during development, and never to guide a fix.
- `benchmarks/holdout-results.json` stores aggregates only: per detector, per risk class, per
  tag, key-size accuracy and clean-file false positives. There are no per-label misses or
  false-positive lists, so there is nothing label-level to tune against.
- Fixes are tested against `tests/fixtures/`, never against either corpus.
- The README leads with the holdout numbers. Dev-set numbers are shown second and labelled as
  such.
- If holdout details are ever used to design a fix, the holdout is retired into the dev set
  and a new holdout is written and committed before the next fix.

**Consequences.** The holdout number is the honest estimate of generalisation. It will
usually be lower than the dev number, and both are reported.

## Amendment 2 (2026-12-05): holdout v2 becomes a dev set; holdout v3 is the headline

**Context.** Holdout v2 (ADR-0017) was scored once, at v0.9.0 (commit `d6b761e`), and the
README reported it. Phase 9 is an accuracy round toward 1.0.0, and its fixes must be guided by
real-code misses. Under Amendment 1, a holdout whose details guide a fix is retired into the
dev set, and a new holdout must be committed before the next fix.

**Decision.**

- **Three dev sets.** Their per-label misses and false positives may guide fixes from now on:

  | Name | Directory | Was |
  |---|---|---|
  | `dev1` | `benchmarks/corpus/` | corpus v1, the dev set since Amendment 1 |
  | `holdout-v1` | `benchmarks/holdout/` | holdout v1. The name is kept for continuity, but it is now a dev set. |
  | `dev2` | `benchmarks/holdout-v2/` | holdout v2 (real open-source code) |

  Their results files may list every miss and false positive.
- **Holdout v3** ([ADR-0021](0021-holdout-v3-real-code.md), `benchmarks/holdout-v3/`) is the **only** headline set. It
  follows ADR-0017's rules:
  - real permissively licensed code, at pinned commits, fetched and SHA-256-verified;
  - only `sources.yaml` and `labels.yaml` are committed;
  - labels are committed before any JANUS run;
  - the user reviews a seeded sample of labels before any score.

  It has no overlap with v2's projects or with their direct dependencies.
- **Holdout v3 is scored exactly twice in Phase 9,** and both scores store aggregates only:
  1. a **sealed baseline,** with the code at tag `v0.9.0` (a git worktree), stored in
     `benchmarks/holdout-v3-baseline.json`;
  2. a **final score,** with the Phase 9 code, after all fixes.
- **No per-label v3 detail is printed, stored or used,** and no rule may key on file paths,
  project names or private identifiers from any benchmark set.
- **Rule entries cite sources.** Every new library rule names its library and cites its
  documentation or source code (ADR-0020 criterion d).

**Consequences.**
- The dev-set numbers, now including dev2, drift optimistic as fixes target them, and the
  README labels them as dev sets.
- The v3 headline is the only estimate of generalisation for 1.0.0.

## Amendment 3 (2026-12-06): holdout v3 becomes a dev set

**Context.** Holdout v3 (ADR-0021) was scored twice, as ADR-0020 required: the sealed v0.9.0
baseline and the Phase 9 final. v0.10.0 reports both. The 1.0.0 gate was not met.

**Decision.**

- Holdout v3 becomes dev set **`dev3`**. From now on, its details may guide fixes, and its
  results may list per-label misses.
- **No accuracy round is open.** Any future round needs a new holdout v4 that follows ADR-0017
  and ADR-0021:
  - different projects;
  - labels committed before any run;
  - a reviewed seeded sample;
  - a sealed baseline from the then-current release tag.
- **Until v4 exists,** the README keeps the v3 numbers as the latest measured generalisation
  estimate, labelled as such. They describe v0.10.0, not code changed afterwards.

**Consequences.** Any detector change made after this amendment can only be judged on v4.
v3's numbers describe v0.10.0.
