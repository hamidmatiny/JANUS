# ADR-0017: Holdout v2 from real open-source code

- Status: accepted
- Date: 2026-12-05

## Context

Holdout v1 (ADR-0006 amendment 1) was written by the same author as the detectors, after the
Phase 3.1 fix list was known. The README calls it optimistic and promises an independent
holdout v2 built from real open-source code before the first release. Real code brings:
- idioms the author did not choose;
- wrappers, tables of algorithms and indirection the author did not design for.

## Options

1. **Vendor whole repositories.** Realistic, but large, and it redistributes third-party
   code inside JANUS.
2. **Vendor selected files.** Smaller, but still redistribution, with licence notices to
   carry.
3. **Fetch selected files at benchmark time,** pinned by commit SHA and verified by SHA-256.
   Nothing third-party is committed; only the manifest and the labels are.

## Decision

Option 3. `benchmarks/holdout-v2/<item>/` contains exactly two committed files:
- `sources.yaml`: the repository, commit SHA, SPDX licence, and every file path with its
  SHA-256;
- `labels.yaml`: the ground truth, in the same format and under the same rules as ADR-0006.

`scripts/fetch_holdout_v2.py` (`make holdout-v2-fetch`) downloads each file from
`https://raw.githubusercontent.com/<repo>/<commit>/<path>` into the item directory. It
refuses any file whose SHA-256 differs from the manifest. The downloaded files are
gitignored.

### Projects

All are under permissive licences (MIT, BSD-3-Clause, or Apache-2.0). They are used only as
benchmark input; nothing is redistributed.

| Item | Repository | Commit | Licence | Language |
|---|---|---|---|---|
| `go-jwt` | golang-jwt/jwt | `fbcecfe98dc2c57aade2cf21eea0ff1e757ae201` | MIT | Go |
| `java-jwt` | auth0/java-jwt | `1a0366de1de02c88184759295b53f903344a9f33` | MIT | Java, Gradle |
| `py-itsdangerous` | pallets/itsdangerous | `672971d66a2ef9f85151e53283113f33d642dabd` | BSD-3-Clause | Python |
| `py-werkzeug` | pallets/werkzeug | `0f43c6ebd426039e4b99ec22535c2c8a2ec2f69f` | BSD-3-Clause | Python |
| `js-jwa` | auth0/node-jwa | `1d897d3caece07ed5dbeb3a34869a2be233ee0a4` | MIT | JavaScript, npm |
| `c-openssl-demos` | openssl/openssl (`demos/`) | `d2352967c584725f7be0a6bc4df6132ded925896` | Apache-2.0 | C |
| `nginx-h5bp` | h5bp/server-configs-nginx | `73a91b4b2b74271703f49561e82ce1c08d0b1f5b` | MIT | nginx config |

Licences were read from the GitHub API (`license.spdx_id`) on 2026-12-05. Per-file SHA-256
values are in each `sources.yaml`.

**How files were chosen:**
- files that select or use cryptography;
- plus files from the same projects with no cryptography, as `clean_files`, to measure false
  positives;
- plus dependency manifests where the project has them.

Files were chosen by reading their names and contents, never by running JANUS.

### Labelling rules

ADR-0006's rules apply unchanged. Real code needed two more rules, applied the same way in
every file:

- **(a) Named algorithm.** Every place that names a specific algorithm gets one label per
  algorithm: a literal call, a constant (`crypto.SHA256`), a string (`"SHA256withRSA"`,
  `"AES-256-GCM"`), a table entry or a config token.
- **(b) Unnamed algorithm.** A call that invokes a primitive without naming its algorithm
  (`m.Hash.New()`, `Signature.getInstance(algorithm)`, `createHmac('sha' + bits)`) gets one
  label per algorithm that can actually reach it within the item. These are tagged `dynamic`,
  plus:
  - `cross-function` when the value comes from another function or file;
  - `implicit-default` when it comes from a default (for example, itsdangerous's SHA-1).
  Key sizes and parameter sets that vary at such a site are omitted.

Additional conventions:
- Imports, type assertions and wrapper calls that neither name nor invoke a primitive get no
  label.
- Constant-time comparisons and random-number calls get no label.
- **Dependencies** are labelled only when the package performs or provides cryptography
  itself. A package that only reshapes bytes or encodings gets no label: for example,
  `ecdsa-sig-formatter` (DER ↔ JOSE signature bytes) and `buffer-equal-constant-time`.
  devDependencies or test dependencies that meet this bar are labelled and tagged
  `dev-dependency`.
- **Keyword-style cipher strings** (OpenSSL cipher-list keywords such as `EECDH+AES`) are
  labelled with their expansion, not their surface tokens. Labels describe ground truth, not
  what a tool can see.
  - The expansion is taken from `openssl ciphers -v '<keyword>'` on the pinned **OpenSSL
    3.5.9** image (ADR-0015, `alpine/openssl@sha256:2d53620f…aa8215a`), keeping only TLS 1.2
    suites; `ssl_ciphers` does not control TLS 1.3 suites.
  - Each keyword token gets one label per distinct algorithm across its suites: key exchange,
    authentication, bulk cipher with key size, and the HMAC for non-AEAD suites.
  - `EECDH+CHACHA20` expands to 2 suites: ECDH; ECDSA and RSA; ChaCha20-Poly1305 (256).
  - `EECDH+AES` expands to 16 suites: ECDH; ECDSA and RSA; AES-128 and AES-256; HMAC-SHA-1,
    HMAC-SHA-256 and HMAC-SHA-384 for the CBC suites.
- Each v2 label carries an `anchor`: a code fragment that must appear on one of its lines.
  `test_holdout_v2_line_numbers_when_fetched` re-verifies every anchor against the fetched,
  SHA-verified files. This keeps the labels checkable without committing the third-party
  code.

Key material in demo headers (`demos/signature/*.h`) is not part of the manifest. The true
key sizes were read from them at the pinned commit and recorded in label notes:
- P-256, from the explicit field prime;
- RSA-4096, from the 512-byte modulus.

**Size at commit time:** 7 items and 194 labels, plus 16 clean files.

**After the user's sample review (17/20 approved):** 209 labels. The fixes were made in their
own commit, before any JANUS run on v2:
- 1 dependency label removed (`ecdsa-sig-formatter`);
- 16 cipher-expansion labels added;
- 4 changed (ChaCha20 gains its 256-bit key; AES becomes 256, with AES-128 added).

Sample item #10 (CryptoHelper `Signature.getInstance`) already had ECDSA labels at all three
sites that ECDSAAlgorithm reaches, so it needed no change.

### Independence process

1. Commit `sources.yaml` and `labels.yaml` before JANUS runs on any v2 file. The labels are
   written by reading the fetched code and applying `algorithms.yaml`, exactly as ADR-0006
   prescribes.
2. **Stop.** The user checks a random sample of labels (file, line, code, label) against the
   code. The sample is drawn with a fixed, recorded seed.
3. Score once, only after the user approves the sample.
4. Until the README reports v2, no detector changes are based on v2.

v2 then becomes the headline. Holdout v1 and the dev set are listed below it. Like v1, v2's
results file stores aggregates only.

## Consequences

- **The benchmark needs network access** the first time it runs, to fetch v2. The files are
  verified, so a changed upstream cannot silently change the benchmark: a force-pushed or
  deleted commit makes the fetch fail loudly.
- **Labels are still written by the JANUS author.** The user's sample check is the
  independence step. The README states both facts.
- **A real-code sample is small.** It has 7 projects and dozens of files, not an ecosystem, and
  the README says so.
