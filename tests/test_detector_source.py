"""Source detector tests: marker-driven fixtures, decoys, and resolution edge cases."""

from collections import Counter
from pathlib import Path

import pytest

from janus.core.classifier import default_classifier
from janus.core.models import Primitive, QuantumRisk
from janus.detectors.source.detector import EXTENSIONS, SourceDetector
from janus.detectors.source.rules import SourceApiRules, load_source_rules
from tests.conftest import FIXTURES, expected_markers, observed

DET = SourceDetector()
SOURCE_FILES = sorted(p for p in (FIXTURES / "source").rglob("*") if p.is_file())
USAGE = [p for p in SOURCE_FILES if "decoy" not in p.name.lower()]
DECOYS = [p for p in SOURCE_FILES if "decoy" in p.name.lower()]


def _ids(p: Path) -> str:
    return p.relative_to(FIXTURES).as_posix()


@pytest.mark.parametrize("path", USAGE, ids=_ids)
def test_usage_fixture_matches_markers_exactly(path: Path) -> None:
    expected = expected_markers(path)
    assert expected, f"{path} has no expect: markers"
    assert observed(DET, path) == expected


@pytest.mark.parametrize("path", DECOYS, ids=_ids)
def test_decoys_produce_zero_findings(path: Path) -> None:
    """Decoys produce no finding. Crypto calls with a run-time algorithm may appear only as
    unresolved review items (ADR-0022), never as an algorithm named after project code."""
    findings = [o for o in DET.detect(path, path.name) if not o.unresolved]
    assert [(o.location.line, o.crypto.name) for o in findings] == []


def test_every_language_has_usage_and_decoy_fixture() -> None:
    def dialects(files: list[Path]) -> set[str]:
        return {EXTENSIONS[p.suffix] for p in files}

    wanted = {"python", "java", "go", "c", "cpp", "javascript", "typescript"}
    assert dialects(USAGE) >= wanted
    assert dialects(DECOYS) >= wanted


def test_findings_carry_location_evidence_and_api() -> None:
    path = FIXTURES / "source" / "python" / "crypto_usage.py"
    obs = list(DET.detect(path, "python/crypto_usage.py"))
    first = obs[0]
    assert first.location.path == "python/crypto_usage.py"
    assert first.location.line is not None
    assert first.location.column is not None
    assert first.evidence is not None
    assert "generate_private_key" in first.evidence
    assert first.crypto.properties["api"].startswith("cryptography.hazmat")


# --------------------------------------------------------------------------- edge cases


def _scan(tmp_path: Path, name: str, code: str) -> list[tuple[str | None, int | None, float]]:
    f = tmp_path / name
    f.write_text(code, encoding="utf-8")
    assert DET.accepts(f)
    clf = default_classifier()
    out = []
    for o in DET.detect(f, name):
        c = clf.classify_asset(o.crypto)
        out.append((c.rule_id, c.key_size, o.confidence))
    return out


def test_dynamic_algorithm_name_is_an_unresolved_site(tmp_path: Path) -> None:
    """ADR-0022: a crypto call with an unknown algorithm is listed for review, not a finding."""
    f = tmp_path / "dyn.py"
    f.write_text("import hashlib\nalg = pick()\nhashlib.new(alg)\n", encoding="utf-8")
    [o] = list(DET.detect(f, "dyn.py"))
    assert o.unresolved
    assert o.crypto.properties["api"] == "hashlib.new"
    assert o.confidence == 0.0
    assert default_classifier().classify_asset(o.crypto).quantum_risk is QuantumRisk.UNKNOWN


@pytest.mark.parametrize(
    ("name", "code"),
    [
        (
            "self.py",
            "import hmac\nclass S:\n    def f(self, k):\n"
            "        return hmac.new(k, b'', self.digest_method)\n",
        ),
        (
            "field.go",
            'package p\nimport "crypto/hmac"\n'
            "func f(m *M, k []byte) { _ = hmac.New(m.Hash.New, k) }\n",
        ),
        (
            "this.js",
            "const c = require('crypto');\n"
            "class S { f(k) { return c.createHmac(this.alg, k); } }\n",
        ),
    ],
)
def test_attribute_of_a_local_object_is_unresolved(tmp_path: Path, name: str, code: str) -> None:
    [o] = list(DET.detect(_write(tmp_path, name, code), name))
    assert o.unresolved


def test_library_attribute_is_still_resolved(tmp_path: Path) -> None:
    code = "import hmac, hashlib\nhmac.new(b'k', b'm', hashlib.sha256)\n"
    [o] = list(DET.detect(_write(tmp_path, "lib.py", code), "lib.py"))
    assert not o.unresolved
    assert o.crypto.name == "sha256"


def test_fstring_argument_is_dynamic(tmp_path: Path) -> None:
    assert _scan(tmp_path, "f.py", 'import hashlib\nx = "1"\nhashlib.new(f"sha{x}")\n') == [
        (None, None, 0.0)
    ]


def test_ignored_generic_values(tmp_path: Path) -> None:
    code = "import ssl\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
    assert _scan(tmp_path, "s.py", code) == []


@pytest.mark.parametrize(
    ("name", "code", "expected"),
    [
        ("wild.py", "from hashlib import *\nmd5(b'x')\n", [("md5", None, 1.0)]),
        ("alias.py", "import hashlib as h\nh.sha256()\n", [("sha256", None, 1.0)]),
        (
            "concat.py",
            "import hashlib\nhashlib.new('sha' '512')\n",
            [("sha512", None, 1.0)],
        ),
        (
            "kw.py",
            "from cryptography.hazmat.primitives.asymmetric import dsa\n"
            "dsa.generate_private_key(key_size=1024)\n",
            [("dsa", 1024, 1.0)],
        ),
        (
            "pyc.py",
            "from Crypto.Hash import SHA1\nfrom Crypto.Cipher import DES\nSHA1.new()\n"
            "DES.new(b'k')\n",
            [("sha1", None, 1.0), ("des", None, 1.0)],
        ),
        (
            "req.js",
            "require('crypto').createHash('sha1');\n",
            [("sha1", None, 1.0)],
        ),
        (
            "web.js",
            "crypto.subtle.digest('SHA-384', data);\n",
            [("sha384", None, 1.0)],
        ),
        (
            "esm.mjs",
            "import crypto from 'crypto';\ncrypto.createHmac('md5', k);\n",
            [("md5", None, 1.0)],
        ),
        (
            "named.js",
            "const { createHmac: hm } = require('crypto');\nhm('sha512', k);\n",
            [("sha512", None, 1.0)],
        ),
        (
            "keyobj.js",
            "const c = require('crypto');\nconst opts = { modulusLength: 4096 };\n"
            "c.generateKeyPairSync('rsa', opts);\n",
            [("rsa", 4096, 1.0)],
        ),
        (
            "dot.go",
            'package m\nimport . "crypto/sha1"\nimport _ "crypto/md5"\nfunc f() { New() }\n',
            [("sha1", None, 1.0)],
        ),
        (
            "v2.go",
            'package m\nimport "example.com/lib/v2"\nfunc f() { lib.Do() }\n',
            [],
        ),
        (
            "Fq.java",
            "import static java.lang.Math.max;\nclass A { void f() throws Exception {\n"
            'java.security.MessageDigest.getInstance("MD5"); } }\n',
            [("md5", None, 1.0)],
        ),
        (
            "Concat.java",
            "import javax.crypto.Cipher;\nclass A { void f(String m) throws Exception {\n"
            'Cipher.getInstance("AES/" + m); } }\n',
            [(None, None, 0.0)],
        ),
        (
            "def.c",
            '#include <openssl/evp.h>\n#define ALG "SHA256"\n'
            "void f(void){ EVP_get_digestbyname(ALG); }\n",
            [("sha256", None, 1.0)],
        ),
        (
            "nolib.c",
            "#include <stdio.h>\nvoid f(void){ EVP_md5(); }\n",
            [],
        ),
        (
            "huge.c",
            "#include <openssl/rsa.h>\nvoid f(void){ RSA_generate_key(999999, 3, 0, 0); }\n",
            [("rsa", None, 1.0)],
        ),
        (
            "comp.tsx",
            "import { createHash } from 'crypto';\n"
            "export const C = () => <div>{createHash('sha1').digest('hex')}</div>;\n",
            [("sha1", None, 1.0)],
        ),
        (
            "wolf.c",
            "#include <wolfssl/wolfcrypt/sha.h>\nvoid f(void){ wc_InitSha(0); }\n",
            [("sha1", None, 1.0)],
        ),
        (
            "oqs.c",
            "#include <oqs/oqs.h>\nvoid f(void){ OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); }\n",
            [("ml-dsa", None, 1.0)],
        ),
    ],
)
def test_resolution_edge_cases(
    tmp_path: Path, name: str, code: str, expected: list[tuple[str | None, int | None, float]]
) -> None:
    assert _scan(tmp_path, name, code) == expected


def test_minified_and_declaration_files_are_skipped(tmp_path: Path) -> None:
    for name in ("app.min.js", "types.d.ts", "notes.txt"):
        f = tmp_path / name
        f.write_text("x", encoding="utf-8")
        assert not DET.accepts(f)


def test_marker_comments_alone_produce_nothing(tmp_path: Path) -> None:
    f = tmp_path / "only_comments.py"
    f.write_text('# hashlib.md5(b"x")  expect: md5\n"""hashlib.sha1()"""\n', encoding="utf-8")
    assert Counter(observed(DET, f)) == Counter()


# --------------------------------------------------------------------------- rules file


def test_bundled_source_rules_load() -> None:
    rules = load_source_rules()
    assert rules.rule_count() > 100
    assert set(rules.languages) == {"python", "java", "go", "javascript", "c"}


def _rules(rule: dict[str, object], library: str | None = None) -> dict[str, object]:
    group: dict[str, object] = {"source": "test source note", "rules": [rule]}
    if library:
        group["library"] = library
    return {"schema_version": 1, "version": "2026.12.0", "languages": {"python": [group]}}


@pytest.mark.parametrize(
    ("rule", "library", "message"),
    [
        ({"calls": ["a.b"]}, None, "exactly one of algorithm"),
        ({"calls": ["a.b"], "call_regex": "x", "algorithm": "RSA"}, None, "exactly one of `calls`"),
        ({"calls": ["a.b"], "name": {"transform": ["last"]}}, None, "needs arg, kwarg or callee"),
        ({"calls": ["a.b"], "name": {"arg": 0, "transform": ["bogus"]}}, None, "unknown transform"),
        ({"calls": ["a.b"], "algorithm": "RSA"}, "nosuchlib", "unknown library"),
    ],
)
def test_invalid_source_rules(rule: dict[str, object], library: str | None, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        SourceApiRules.model_validate(_rules(rule, library))


def test_usage_contexts_schema() -> None:
    base = _rules({"calls": ["a.b"], "algorithm": "SHA-1"})
    ok = SourceApiRules.model_validate(
        {**base, "usage_contexts": {"python": [{"calls": ["k.KDF"], "primitive": "kdf"}]}}
    )
    assert ok.usage_for("python", "k.KDF") is Primitive.KDF
    assert ok.usage_for("python", "a.b") is None
    assert ok.usage_for("go", "k.KDF") is None
    with pytest.raises(ValueError, match="two primitives"):
        SourceApiRules.model_validate(
            {
                **base,
                "usage_contexts": {
                    "python": [
                        {"calls": ["k.X"], "primitive": "kdf"},
                        {"calls": ["k.X"], "primitive": "mac"},
                    ]
                },
            }
        )
    with pytest.raises(ValueError, match="primitive"):
        SourceApiRules.model_validate(
            {**base, "usage_contexts": {"python": [{"calls": ["k.X"], "primitive": "hash"}]}}
        )


def test_rule_label_and_regex() -> None:
    rs = SourceApiRules.model_validate(_rules({"call_regex": "^x\\.(?P<name>y)$"}))
    hit = rs.match("python", "x.y")
    assert hit is not None
    assert hit[0].rule.label == "^x\\.(?P<name>y)$"
    assert rs.match("python", "nope") is None
    assert rs.match("go", "x.y") is None


@pytest.mark.parametrize(
    ("groups", "expected"),
    [
        ("X25519MLKEM768", [("x25519mlkem768", QuantumRisk.HYBRID)]),
        (
            "X25519MLKEM768:X25519",
            [("x25519mlkem768", QuantumRisk.HYBRID), ("xdh", QuantumRisk.QUANTUM_VULNERABLE)],
        ),
    ],
)
def test_hybrid_group_is_not_double_counted(
    tmp_path: Path, groups: str, expected: list[tuple[str, QuantumRisk]]
) -> None:
    """A hybrid group yields only the HYBRID finding; its X25519 component is not split out."""
    src = tmp_path / "groups.c"
    src.write_text(
        "#include <openssl/ssl.h>\n"
        f'void f(SSL_CTX *ctx) {{ SSL_CTX_set1_groups_list(ctx, "{groups}"); }}\n',
        encoding="utf-8",
    )
    clf = default_classifier()
    got = sorted(
        (c.rule_id, c.quantum_risk)
        for c in (clf.classify_asset(o.crypto) for o in DET.detect(src, src.name))
    )
    assert got == expected


def test_followup_never_crosses_function_scope() -> None:
    """kpg.initialize(...) in one method must not size a generator in another (Phase 3.1)."""
    path = FIXTURES / "source" / "java" / "KeyScoping.java"
    sizes = {
        (o.location.line, o.crypto.name, o.crypto.key_size)
        for o in DET.detect(path, path.name)
        if o.crypto.name in ("RSA", "EC", "DSA")
    }
    assert sizes == {(9, "RSA", None), (15, "RSA", 1024), (21, "EC", 384), (27, "EC", None),
                     (33, "DSA", None)}  # fmt: skip


@pytest.mark.parametrize(
    ("rel", "line", "display", "risk"),
    [
        ("c/hmac_kdf_usage.c", 10, "HMAC-SHA-1", QuantumRisk.QUANTUM_WEAKENED),
        ("c/hmac_kdf_usage.c", 12, "HMAC-SHA-512", QuantumRisk.PQC_SAFE),
        ("c/hmac_kdf_usage.c", 13, "HMAC-SHA-1", QuantumRisk.QUANTUM_WEAKENED),
        ("c/hmac_kdf_usage.c", 18, "SHA-384 (KDF)", QuantumRisk.PQC_SAFE),
        ("c/hmac_kdf_usage.c", 19, "SHA-1 (KDF)", QuantumRisk.QUANTUM_WEAKENED),
        ("c/hmac_kdf_usage.c", 24, "SHA-1", QuantumRisk.BROKEN_CLASSICAL),
        ("python/kdf_usage.py", 8, "SHA-1 (KDF)", QuantumRisk.QUANTUM_WEAKENED),
        ("python/kdf_usage.py", 13, "SHA-256 (KDF)", QuantumRisk.QUANTUM_WEAKENED),
        ("python/kdf_usage.py", 17, "HMAC-SHA-1", QuantumRisk.QUANTUM_WEAKENED),
        ("python/kdf_usage.py", 23, "SHA-1", QuantumRisk.BROKEN_CLASSICAL),
    ],
)
def test_hash_inside_hmac_or_kdf_takes_that_usage(
    rel: str, line: int, display: str, risk: QuantumRisk
) -> None:
    path = FIXTURES / "source" / rel
    clf = default_classifier()
    got = [
        (c.display_name, c.quantum_risk)
        for o in DET.detect(path, path.name)
        if o.location.line == line
        for c in [clf.classify_asset(o.crypto)]
    ]
    assert got == [(display, risk)]


@pytest.mark.parametrize(
    ("line", "display", "risk"),
    [
        (7, "BLAKE2b-256", QuantumRisk.QUANTUM_WEAKENED),
        (8, "BLAKE2b", QuantumRisk.PQC_SAFE),  # default output is 512 bits
        (9, "BLAKE2b-384", QuantumRisk.PQC_SAFE),
        (10, "BLAKE2s-128", QuantumRisk.QUANTUM_WEAKENED),
        (11, "BLAKE2b-512", QuantumRisk.PQC_SAFE),
        (12, "BLAKE2b-160", QuantumRisk.QUANTUM_WEAKENED),
    ],
)
def test_blake2_output_size_is_honoured(line: int, display: str, risk: QuantumRisk) -> None:
    path = FIXTURES / "source" / "python" / "blake2_sizes.py"
    clf = default_classifier()
    [c] = [
        clf.classify_asset(o.crypto) for o in DET.detect(path, path.name) if o.location.line == line
    ]
    assert (c.display_name, c.quantum_risk) == (display, risk)


def test_go_tls_constants_classify() -> None:
    path = FIXTURES / "source" / "go" / "tls_config.go"
    clf = default_classifier()
    got = {
        (o.location.line, c.display_name, c.key_size, c.quantum_risk)
        for o in DET.detect(path, path.name)
        for c in [clf.classify_asset(o.crypto)]
    }
    # the MAC of a CBC suite is HMAC-SHA-1, not a bare (BROKEN) SHA-1 hash
    assert (14, "HMAC-SHA-1", None, QuantumRisk.QUANTUM_WEAKENED) in got
    assert (22, "ECDH", 384, QuantumRisk.QUANTUM_VULNERABLE) in got
    assert (29, "TLS 1.0", None, QuantumRisk.BROKEN_CLASSICAL) in got


def test_go_constant_lookalikes_without_import(tmp_path: Path) -> None:
    code = (
        "package x\n\ntype cfg struct{ VersionTLS10 int }\n\n"
        "func f() int {\n\ttls := cfg{}\n\treturn tls.VersionTLS10\n}\n"
    )
    assert _scan(tmp_path, "l.go", code) == []


def test_openssl3_kdf_fetch_reports_the_named_kdf(tmp_path: Path) -> None:
    code = '#include <openssl/kdf.h>\nvoid f(void){ EVP_KDF_fetch(NULL, "PBKDF2", NULL); }\n'
    [o] = list(DET.detect(_write(tmp_path, "k.c", code), "k.c"))
    assert o.crypto.name == "PBKDF2"


def test_openssl3_param_rule_needs_an_algorithm_key(tmp_path: Path) -> None:
    code = (
        "#include <openssl/core_names.h>\nvoid f(void){\n"
        'OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, "EXTRACT_ONLY", 0);\n'
        'OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA512", 0);\n}\n'
    )
    obs = list(DET.detect(_write(tmp_path, "p.c", code), "p.c"))
    assert [(o.crypto.name, o.crypto.primitive, o.location.line) for o in obs] == [
        ("SHA512", Primitive.KDF, 4)
    ]


def test_python_scrypt_and_node_scrypt_are_reported(tmp_path: Path) -> None:
    py = list(
        DET.detect(
            _write(
                tmp_path, "s.py", "import hashlib\nhashlib.scrypt(b'p', salt=b's', n=2, r=8, p=1)\n"
            ),
            "s.py",
        )
    )
    js = list(
        DET.detect(
            _write(tmp_path, "s.js", "const c = require('crypto');\nc.scryptSync('p', 's', 32);\n"),
            "s.js",
        )
    )
    assert [o.crypto.name for o in py + js] == ["scrypt", "scrypt"]


def _write(tmp_path: Path, name: str, code: str) -> Path:
    f = tmp_path / name
    f.write_text(code, encoding="utf-8")
    return f
