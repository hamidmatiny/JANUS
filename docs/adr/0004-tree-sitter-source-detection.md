# ADR-0004: Source-code detection with tree-sitter and our own API rules

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

JANUS must find cryptographic API usage in Python, Java, Go, C/C++ and JavaScript/TypeScript,
reporting file, line, algorithm and (where determinable) key size. It must be accurate enough
to benchmark honestly (Phase 3). In particular, **decoys must produce zero findings**:
comments mentioning "RSA", string literals that merely contain "AES", and identifiers such
as `aes_count` or a locally defined `md5()` function. It must be free, offline and contain no
proprietary rule packs.

## Options

1. **Regex / grep over source text.** Trivial to write, but it cannot tell a comment from a
   call or a string from an identifier. Decoy precision would be poor by construction.
2. **Language-native parsers** (`ast` for Python, javalang, `go/ast` via a Go toolchain, Clang).
   Accurate per language, but it means five toolchains and five tree shapes. Some need
   compilers inside the scanner image.
3. **Semgrep OSS with our own rules.** A good engine, but it adds a large external binary.
   The registry rule packs we are not allowed to use are its main value, and in-process
   integration with our models is awkward.
4. **CodeQL.** Its licence restricts use on non-OSS codebases, and it needs a build for compiled
   languages. Rejected under the zero-cost / any-codebase constraint.
5. **py-tree-sitter with per-language grammar wheels** (`tree-sitter-python`, `-java`, `-go`,
   `-c`, `-cpp`, `-javascript`, `-typescript`). These are error-tolerant, concrete syntax trees,
   need no build step and install as pip wheels.

## Decision

**Option 5**, with these design rules:

- **Only call/constructor nodes are candidates.** Comments are never inspected. String literals
  are read **only** when they are arguments of a recognised crypto API
  (e.g. `Cipher.getInstance("AES/CBC/PKCS5Padding")`). Identifiers alone never create a
  finding.
- **Import-aware resolution.** A callee is resolved to a fully-qualified name using the file's
  imports before matching:
  - Python: `import`, `from … import … as …`
  - Java: single-type and on-demand imports, plus fully-qualified use
  - Go: import paths with aliases
  - JS/TS: `require`, default/namespace/named ES imports, and the `crypto.subtle` global
  So `rsa.generate_private_key` only matches when `rsa` really is
  `cryptography.hazmat.primitives.asymmetric.rsa`, and a user-defined `md5()` never does.
  C/C++ has no imports: rules are tied to a library (`openssl`, `mbedtls`, `wolfssl`,
  `liboqs`) and fire only if the file `#include`s that library's headers.
- **The API → observation mapping is data**, in `src/janus/rules/source_apis.yaml`
  (versioned, one entry per API, source-noted). It tells the detector *what* was called and how
  to read the algorithm name, key size and mode from arguments. It never assigns risk; that
  stays in `algorithms.yaml` (ADR-0002).
- **Light intra-file value resolution**, flow-insensitive, with the last assignment winning:
  - integer and string constants (`KEY_BITS = 2048`, `#define BITS 2048`,
    `static final int N = …`);
  - key-material byte lengths (`os.urandom(16)`, `make([]byte, 32)`, `new byte[16]`,
    `crypto.randomBytes(32)`, `unsigned char key[16]`);
  - follow-up calls on the returned object (`kpg.initialize(2048)` after
    `KeyPairGenerator.getInstance("RSA")`). These are matched only within the same function
    scope and only after the creating call. Before Phase 3.1 they were matched file-wide, so
    a `kpg` reused in another method could lend a wrong key size; for example an EC
    generator got 1024 from an RSA method.
- **Constant references** (`reference: true` rules, Phase 3.1; Go only for now): some
  crypto is selected by referring to a package constant, not by calling anything, e.g.
  `tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}}`. Qualified
  references that are not callees are resolved through the imports and matched against
  reference rules (cipher suites, `VersionTLS1x`, `CurveP*`, `X25519`, hybrid groups).
  Call rules never match references, and reference rules never match calls.
- **Usage contexts** (`usage_contexts` in `source_apis.yaml`, Phase 3.1): a hash call that is
  an argument of an HMAC or KDF call in the same scope is reported with that usage.
  `HMAC(EVP_sha1(), …)` gives `mac`, and `PBKDF2HMAC(algorithm=hashes.SHA1())` gives `kdf`.
  The classifier then applies `usage_names` and usage overrides: HMAC-SHA-1 is
  QUANTUM_WEAKENED, while plain SHA-1 stays BROKEN_CLASSICAL. A hash held in a variable and
  passed later is not followed.
- **Dynamic algorithm names** (e.g. `Cipher.getInstance(algo)` with `algo` unresolved) are still
  reported, at confidence 0.5. Their name is unmatched, so the classifier yields `UNKNOWN` for
  manual review instead of silently dropping real crypto usage.

## Consequences

- High precision on decoys by construction. Each detector is unit-tested with fixture files
  whose expected findings are written as `expect:` markers in comments. That also proves the
  detector ignores comments that name algorithms.
- No cross-file dataflow and no type inference. Key sizes passed through function parameters or
  other modules are not resolved, and the finding is reported without a key size (often
  `UNKNOWN` for AES). This is a known recall limit that the benchmark will quantify.
- Wrapper libraries that hide crypto behind their own APIs are only found if listed in
  `source_apis.yaml`. Coverage grows by adding data, not code.
- Seven grammar wheels add about 10 MB to the install. They are pure wheels, so no compiler is
  needed.
