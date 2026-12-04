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
