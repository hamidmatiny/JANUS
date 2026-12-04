# ADR-0008: Binary (ELF) detection

- Status: accepted
- Date: 2026-12-04

## Context

Phase 4 finds cryptography in compiled code: service binaries, and firmware once it has been
extracted (ADR-0009). In a binary, the call sites the source detector relies on are gone.
What remains is linkage metadata, symbol names, embedded data (constant tables), and strings.
These signals do not mean the same thing, and conflating them inflates the inventory:

- A program that **dynamically links** `libcrypto.so.3` may use one function from it or many.
- A program that **imports** `EVP_aes_256_gcm` references that API. This is close to a call
  site.
- A binary that **contains the AES S-box** has an AES implementation compiled in. It does not
  prove AES is used on any reachable path, and says nothing about key size or mode.

The rules (CLAUDE.md) also require zero cost, defensive use only, safety against hostile
input, and classification only through `algorithms.yaml`.

## Options

1. **Disassembly / decompilation** (Ghidra headless, radare2, angr) to recover call sites and
   arguments. This is the most precise option, but heavy (Ghidra needs a JVM and minutes per
   binary). Correctness on stripped `-O2` code is far from guaranteed, and it adds a large
   attack surface on hostile input.
2. **External signature scanners** (YARA crypto rules, `findcrypt`, binwalk `-B` signatures).
   These are useful, but they bring their own rule licences and dependencies, and they mix
   "linked", "used" and "present" into one hit list.
3. **Our own static ELF reader** using `pyelftools` (pure Python, public domain). It reads
   `DT_NEEDED`, dynamic and static symbols, and section data, plus a small versioned
   constant-signature file and library-banner strings. Every hit records which kind of
   evidence it is.

## Decision

Option 3. ELF only in v1 (PE and Mach-O are on the roadmap). The `binary` detector accepts
files with the `\x7fELF` magic, whatever their name, up to a size cap.

### Evidence kinds

Every binary observation carries `properties.evidence_kind` and a confidence. These are never
merged.

| `evidence_kind` | Source | Meaning | Confidence | Benchmark kind |
|---|---|---|---:|---|
| `linked-library` | `DT_NEEDED` entry matching `binary_libraries.yaml` (`libcrypto.so.3`, `libsodium.so.23`, …) | The process loads this crypto library at run time | 1.0 | `linked-library` |
| `imported-api` | Undefined dynamic symbol matching a crypto API rule (`EVP_aes_256_gcm`, `crypto_sign_ed25519`) | The binary references this API | 0.9 | `usage` |
| `static-symbol` | Defined symbol in `.symtab`/`.dynsym` matching a crypto API rule (unstripped static link) | Library code for this API is linked in | 0.7 | `implementation` |
| `constant` | A known constant table in the file bytes (AES S-box, SHA-256 K, MD5 T, ChaCha20 `expand 32-byte k`, …) | An implementation is present | 0.5 | `implementation` |
| `string` | A library version banner (`OpenSSL 3.0.15`, `mbed TLS 3.6.2`) | That library is statically linked | 0.6 | `implementation` |

### Rules

- **Linked libraries are reported separately.** In the CLI table, the Markdown report (own
  section) and the benchmark (own kind), `linked-library` findings never count as algorithm
  usage. Their classification is `UNKNOWN`: a library is not an algorithm.
- **API symbols reuse the source rules.** API symbol rules are the C rules from
  `source_apis.yaml` whose algorithm comes from the function name alone (`algorithm:` or a
  `(?P<name>…)` group). Rules that need call arguments, such as `EVP_get_cipherbyname(name)`,
  are skipped in binaries, because the argument is not recoverable without disassembly. One
  mapping therefore serves both detectors. A rule's `c_libraries` gate becomes a check that
  the binary links or contains that library.
- **Constants are versioned data** in `src/janus/rules/binary_constants.yaml`. Each entry has
  the algorithm, the table as values with word size, a minimum run, and a source note. The
  scanner searches for little- and big-endian encodings of a contiguous prefix long enough to
  be unambiguous (≥ 16 bytes). Tables an optimising compiler turns into immediates (e.g. MD5
  round constants at `-O2`) are a documented blind spot; the benchmark measures it.
- **Implementation is not usage.** A `constant`, `string` or `static-symbol` hit is reported as
  "implementation present" (Markdown and CBOM show the evidence kind). The benchmark scores it
  only against labels of kind `implementation`, never as usage.
- **Classification is unchanged.** Observations name the algorithm (`AES`, `SHA-256`, …) and
  `algorithms.yaml` classifies it as usual. A constant hit carries no key size, so AES from
  the S-box alone is `UNKNOWN`. That is the honest answer.

### Hostile input

- **Size cap.** Files are read with a size cap (256 MiB default).
- **Parse failures are contained.** An ELF that fails to parse (truncated, malformed headers,
  absurd counts) becomes a `ScanError`. The constant and banner scan of the raw bytes still
  runs.
- **Read-only.** Nothing in the binary is executed or loaded. `pyelftools` only reads.
- **Bounded symbol tables.** Symbol iteration is bounded (≤ 1,000,000 symbols per table).

## Consequences

- **Cheap and safe.** Detection is fast (byte search plus header parse) and adds a single
  pure-Python dependency, `pyelftools`.
- **No key size in binaries.** Key sizes are mostly absent from binary findings, so many
  binary findings classify `UNKNOWN` (needs review) rather than guessing. Phase 5 can raise
  their priority via asset context.
- **Stripped static binaries** are covered only by constants and banners. The benchmark
  measures the cost, with dev and holdout binaries built at `-O0`, `-O2` and `-Os`, static and
  dynamic, stripped and not.
- **Upgrade path.** A disassembly-based upgrade (Option 1) remains possible later behind the
  same evidence-kind contract.
