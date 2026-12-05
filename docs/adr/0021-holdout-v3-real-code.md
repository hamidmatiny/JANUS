# ADR-0021: Holdout v3 from real open-source code

- Status: accepted (Stop 1 review: label fixes in their own commit, second sample pending)
- Date: 2026-12-05

## Context

ADR-0006 amendment 2 retired holdout v2 into the dev set `dev2`. The 1.0.0 gate (ADR-0020)
needs a new, unseen set. It is scored twice: once with the v0.9.0 code, as the sealed baseline,
and once with the final Phase 9 code.

## Decision

Holdout v3 follows ADR-0017 unchanged:
- only `sources.yaml` and `labels.yaml` are committed;
- files are fetched at pinned commits and verified by SHA-256 (`make holdout-v3-fetch`);
- labels are committed before any JANUS run;
- the user reviews a seeded sample of labels before any score;
- the results file stores aggregates only.

### Projects

The projects are permissively licensed. None of them is a v2 project or a direct dependency of
a v2 project. v2 was golang-jwt/jwt, auth0/java-jwt, pallets/itsdangerous, pallets/werkzeug,
auth0/node-jwa, openssl/openssl and h5bp/server-configs-nginx; their direct dependencies include
cryptography, MarkupSafe, jackson, bcprov, safe-buffer, ecdsa-sig-formatter and jwk-to-pem.

| Item | Repository | Commit | Licence | Language |
|---|---|---|---|---|
| `py-oauthlib` | oauthlib/oauthlib | `179287a5f9067aac7b1c0d71c4c5e083ccbf58f2` | BSD-3-Clause | Python, pyproject |
| `go-otp` | pquerna/otp | `617f8d5f3f518bae0f5c3ec14a17ca19f2a6f870` | Apache-2.0 | Go, go.mod |
| `go-lego` | go-acme/lego | `1da5445c9067473639e14d4540ee7f44c0840509` | MIT | Go |
| `java-commons-codec` | apache/commons-codec | `ae4d4f39a817fe4c14fae28f32b62d8d1f0a96d9` | Apache-2.0 | Java, Maven |
| `js-speakeasy` | speakeasyjs/speakeasy | `cff2bb42cde5e74c43493a8f26b20e52960df531` | MIT | JavaScript, npm |
| `c-sqlcipher` | sqlcipher/sqlcipher | `367f8d64f4252a7c1dd478a56ebe4b31c66b1867` | BSD-3-Clause | C |
| `conf-certbot` | certbot/certbot | `20544631bbcb6c1b76fc2673877a5bc3efa11809` | Apache-2.0 | nginx, Apache config |

**Licences** were read from the GitHub API (`license.spdx_id`) on 2026-12-05. Certbot is the
one exception: the API reports `NOASSERTION`, because `LICENSE.txt` also carries the MIT notice
for the bundled nginxparser. `LICENSE.txt` states "Licensed Apache Version 2.0" for Certbot,
and the selected files are Certbot's own TLS option files.

**Files were chosen by reading them, never by running JANUS.** The selection contains:
- files that select or use cryptography;
- files from the same projects with no cryptography, listed as `clean_files`;
- dependency manifests.

**Selection decisions,** all made before any JANUS run:

| Decision | Reason |
|---|---|
| `DigestUtils.java` and `HmacUtils.java` (commons-codec): first dropped, then **re-included** | I first dropped them, claiming nearly every method takes a caller-chosen algorithm. The Stop 1 review asked me to check that against the source, and the claim was wrong. DigestUtils has 121 public static methods, and about 100 are fixed-algorithm helpers (`md5`, `sha256Hex`, `getSha512Digest`, ...). Only `digest`, `updateDigest`, `getDigest(String)`, `isAvailable` and the constructor take a caller-chosen algorithm. HmacUtils has the same shape. Both are labelled under the choice rule below. |
| 3 of Certbot's 4 nginx option files and 1 of its 2 Apache files not selected | Their cipher lists are identical to the selected `options-ssl-nginx.conf` and `current-options-ssl-apache.conf`. Duplicates would weight one configuration several times. |
| `registration/user.go`, `doc.go`, `internal/encode.go`, `errors.py`, `utils.py`, `Crc16.java`, `MurmurHash2.java`, `pom.xml`, `go.mod` and `package.json` are clean files | No cryptography. CRC-16 and MurmurHash2 are non-cryptographic hashes, which tests false positives on "hash". |

### Labelling rules

ADR-0006's and ADR-0017's rules apply: (a) named algorithms, (b) unnamed call sites (one label
per reachable algorithm, tagged `dynamic`), dependencies, keyword expansion and anchors. Real
code in v3 needed these clarifications. They are applied the same way in every v3 file, and
none of them changes how v2 was labelled.

- **Constants (Stop 1 rule).** A constant, enum member or table entry is labelled at its
  definition only when its **value** is either a crypto API object or a standard algorithm
  identifier that is passed to a crypto API:
  - crypto API objects: `EVP_aes_256_cbc()`, `hashlib.sha512`, `jwt_algorithms.hashes.SHA256`,
    `jose.RS256`;
  - standard identifiers passed to a crypto API: `"SHA-256"` to `MessageDigest.getInstance`,
    `"HmacSHA512"` to `Mac.getInstance`, `"sha1"` to `EVP_MAC_init`, `"aes"` to `find_cipher`.

  **Opaque IDs, names and enum members get no label at their definition.** Examples:
  `AlgorithmMD5`, `#define SQLCIPHER_HMAC_SHA512 2`, `"PBKDF2_HMAC_SHA1"`,
  `SIGNATURE_RSA_SHA1 = "RSA-SHA1"`, `KeyType("P256")`, `"$1$"`, and names used only for URLs,
  logs or reports. The label goes where the ID becomes cryptography, for example otp's
  `case AlgorithmMD5: return md5.New()`. String literals that never reach a crypto API are names,
  not uses: speakeasy's buffer-size comparisons, its otpauth URL names, and `return
  "aes-256-cbc"`.
- **Choice (Stop 1 rule).** When an algorithm arrives as a parameter, follow it outward to the
  innermost point where the set of algorithms is finite and known within the item.
  - **Bounded choice:** label at that point, one label per reachable algorithm (tagged
    `dynamic` when there is more than one). Examples: an enum (`HmacAlgorithms`, otp's
    `Algorithm`), a table (oauthlib's 3-entry hash table), a switch (lego's key types), or a
    private function's fixed callers (Sha2Crypt's SHA-256/512).
  - **The bound must come from the project's own code,** not from what the library accepts.
    Otherwise every `Signature.getInstance` would count as bounded. Example: lego's
    `x509.CreateCertificateRequest(..., privateKey)` is bounded by the key types lego itself
    produces (its `KeyType` set: EC256, EC384, RSA2048–8192). It gets rsa and ecdsa plus their
    implied hashes, but not Ed25519, which Go's `x509` would also accept.
  - **Fixed choice:** when a fixed algorithm is passed into an unbounded generic API, the
    passing site is that point and gets one label. Example: DigestUtils'
    `getDigest(MessageDigestAlgorithms.MD5)` getter.
  - **Unbounded choice:** when the algorithm is chosen by the item's caller (for example
    `getDigest(String)`, `Mac.getInstance(String)` or `crypto.createHmac(options.algorithm)`),
    the generic site gets **no label**. Only a default fixed inside the item is labelled, tagged
    `implicit-default`.
- **Creation sites.** A primitive is labelled where it is created or invoked in one shot:
  - constructors, `getInstance`, `hmac.New`, `EVP_MAC_fetch`, `hmac_init`, `cbc_start`;
  - PyJWT `RSAAlgorithm(...)`, go-jose `NewSigner(...)`.

  **Keys.** Serialising or parsing a key whose creation site is already labelled in the item
  is a double count, so it gets no label: lego's `MarshalECPrivateKey` / `MarshalPKCS1PrivateKey`
  in `PEMBlock`, and `tls.X509KeyPair` on the key just generated. Parse labels are kept only
  where the key comes from outside the code, as in lego's `ParsePEMPrivateKey(key []byte)`.

  Operations on an object already labelled at its creation get no label: `update()`,
  `digest()`, `Write()`, `Sum()`, `EVP_MAC_init()`, `alg.sign()`, `alg.verify()`,
  `alg.prepare_key()`, `signer.Sign()`.
- **Wrapper calls.** A call to a project function that performs an operation or obtains a
  primitive internally is a wrapper call, so it gets no label, even when an argument names the
  algorithm. Examples: `_verify_hmac('SHA-1', ...)`, `sha2Crypt(..., SHA_256, ...)`,
  `DigestUtils.getMd5Digest()`, `GeneratePrivateKey(RSA2048)` and `GeneratePemCert(...)`. The
  primitive is labelled inside the wrapper, at the point the choice rule picks.
- **Size and length queries are not labelled.** Examples: `sha256.Size`,
  `EVP_MD_size(EVP_sha1())`, `CC_SHA1_DIGEST_LENGTH`, `kCCBlockSizeAES128`, and
  `find_hash("sha1")` inside a size helper. These name an algorithm only to get a number.
- **Prose is not labelled.** That covers comments, docstrings, log messages and exception
  messages.
- **In-house implementations.** Commons Codec's `UnixCrypt` implements DES itself. It is
  labelled once, at the call to its DES key schedule (`desSetKey(key)`).
- **Explicit cipher-suite lists** (not keywords) are expanded with `openssl ciphers -v` on the
  pinned OpenSSL 3.5.9 image, like ADR-0017's keywords.
  - They get one label per distinct algorithm per directive: key exchange, authentication, and
    bulk cipher with key size.
  - All selected suites are AEAD, so there is no HMAC label.
  - Certbot's nginx and Apache lists both expand to ECDH, DH, ECDSA, RSA, AES-128, AES-256 and
    ChaCha20-Poly1305 (256).
  - Apache's `SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1` is labelled by what it enables
    (TLS 1.2 and TLS 1.3), not by the protocols it names in order to disable them.
- **Optional extras** that perform cryptography (oauthlib's `rsa` and `signedtoken` extras:
  `cryptography`, `pyjwt`) are labelled as dependencies, with the extra named in the note.

Risk values come from `algorithms.yaml` policy `2026.12.4` through the classifier. That is a
policy lookup only; no JANUS detector runs on v3 to write the labels. Every label carries an
anchor, which `test_holdout_v2_line_numbers_when_fetched[holdout-v3]` re-checks against the
fetched files.

**Size at the first label commit (`392c7cc`):** 7 items, 262 labels, 10 clean files.

**After the Stop 1 review:** 195 labels, split 137 static and 58 dynamic. The changes are 32
added, 99 removed and 8 moved. They were made in their own commit, before any JANUS run on v3:

| Review point | Change |
|---|---|
| 1. A KDF call labels its hash with usage `kdf` | Already true at every KDF call: `PKCS5_PBKDF2_HMAC`, `CCKeyDerivationPBKDF`, `pkcs_5_alg2`, `find_hash` in the PBKDF2 path, and Sha2Crypt's digests. Each call carries a hash label with `usage: kdf` next to its `pbkdf2` name label. No change. |
| 2. Wrapper calls get no label, including `_sign_hmac('SHA-1', ...)` | 15 oauthlib `_sign_*` and `_verify_*` call labels removed. lego's `GeneratePrivateKey(certcrypto.RSA2048)` and Sha2Crypt's `sha2Crypt(..., SHA_256)` calls removed. Md5Crypt's `DigestUtils.getMd5Digest()` calls removed: MD5 is labelled in DigestUtils' getter, so Md5Crypt now has no labels. |
| 3. Opaque IDs, names and enum members get no label at their definition | otp's enum members, `String()` names and URL-name switch; oauthlib's `SIGNATURE_*` method names and their default; lego's `KeyType` IDs; the MD5-crypt and SHA-crypt prefixes; sqlcipher's `#define` IDs and `_LABEL` names; cipher names returned as strings; speakeasy's name comparisons and otpauth names. All removed. The sites where these become cryptography were already labelled. |
| 4. DigestUtils and HmacUtils re-included | 14 fixed getters (DigestUtils), plus 3 HmacAlgorithms-bounded sites × 6 algorithms (HmacUtils). |
| Creation-site consistency (found while auditing) | PyJWT `RSAAlgorithm(...)` (line 577) is the creation site, so its bounded hash labels move there from `alg.sign` (647). The `alg.sign`, `alg.verify` and `alg.prepare_key` labels are removed, because they operate on that object. go-jose's `NewSigner` (67, 89-90) is the creation site, so the labels move there from `signer.Sign`. |
| 5. Checks | lego `jws.go` signer: rsa, ecdsa, sha256 and sha384, all present. oauthlib `hmac.new(..., hash_alg)`: sha1, sha256 and sha512, all present. |

**After the second sample review:** 191 labels (134 static, 57 dynamic). 4 labels removed in
their own commit, before any JANUS run:

| Review point | Change |
|---|---|
| A bound must come from the project's code | lego `CreateCertificateRequest`: the Ed25519 label is dropped, because lego's `KeyType` set cannot produce Ed25519. rsa, ecdsa, sha256 and sha384 stay. I audited every other bounded site in v3; each is bounded by the project's own code. That means a switch or table in the project (sqlcipher, oauthlib, go-jose key switch), the project's own enum (`HmacAlgorithms`, otp `Algorithm`), or private callers (Sha2Crypt). |
| No serialise or parse of an already-labelled key | lego `MarshalECPrivateKey` (197), `MarshalPKCS1PrivateKey` (200) and `tls.X509KeyPair` (`tls_alpn_challenge.go:150`) removed. lego's `ParsePKCS1/PKCS8/ECPrivateKey` stay, because those keys come from PEM input. |

## Consequences

- **The clarifications narrow what counts as "named".** Without them, real code produces
  label counts that follow a project's coding style (how often it repeats a constant) rather
  than how much cryptography it uses.
- **Unbounded caller-chosen algorithms get no label.** This makes v3 measure what an
  inventory can know from the item itself. A library's generic `getDigest(String)` is
  reported where its fixed callers bind an algorithm, not as "every algorithm".
- **Md5Crypt has no label of its own.** Its MD5 is labelled once, in DigestUtils'
  `getMd5Digest()`, which it calls (wrapper rule).
