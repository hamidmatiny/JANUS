"""Classifier tests: every quantum-risk class and both CNSA 2.0 flag values are pinned."""

import pytest

from janus.core.classifier import UNMATCHED_NOTE, Classifier, default_classifier
from janus.core.models import CryptoAsset, Primitive, QuantumRisk
from janus.core.rules import load_ruleset

B = QuantumRisk.BROKEN_CLASSICAL
V = QuantumRisk.QUANTUM_VULNERABLE
W = QuantumRisk.QUANTUM_WEAKENED
S = QuantumRisk.PQC_SAFE
H = QuantumRisk.HYBRID
U = QuantumRisk.UNKNOWN

# (name, key_size, usage, expected rule id, expected risk, expected cnsa2)
CASES: list[tuple[str, int | None, Primitive | None, str | None, QuantumRisk, bool]] = [
    # --- BROKEN_CLASSICAL
    ("MD5", None, None, "md5", B, False),
    ("MD4", None, None, "md4", B, False),
    ("SHA-1", None, None, "sha1", B, False),
    ("sha1", None, Primitive.SIGNATURE, "sha1", B, False),
    ("DES", None, None, "des", B, False),
    ("DES-EDE3-CBC", None, None, "3des", B, False),
    ("3DES", None, None, "3des", B, False),
    ("RC4", None, None, "rc4", B, False),
    ("arcfour256", None, None, "rc4", B, False),
    ("RSA", 1024, None, "rsa", B, False),
    ("rsa1024", None, None, "rsa", B, False),
    ("DSA", 1024, None, "dsa", B, False),
    ("ffdhe1024", None, None, "dh", B, False),
    ("diffie-hellman-group1-sha1", None, None, "dh", B, False),
    ("EXP-RC4-MD5", None, None, "export-grade", B, False),
    ("EDH-RSA-DES-CBC-EXPORT", None, None, "export-grade", B, False),
    ("eNULL", None, None, "null-cipher", B, False),
    ("Blowfish", None, None, "blowfish", B, False),
    ("prime192v1", None, None, "ec", B, False),
    ("Dual_EC_DRBG", None, None, "dual-ec-drbg", B, False),
    ("SSLv3", None, None, "sslv3", B, False),
    ("TLSv1", None, None, "tls1.0", B, False),
    ("TLS 1.1", None, None, "tls1.1", B, False),
    ("ssh-1", None, None, "ssh1", B, False),
    # --- QUANTUM_VULNERABLE
    ("RSA", 2048, None, "rsa", V, False),
    ("RSA", 4096, None, "rsa", V, False),
    ("RSA", None, None, "rsa", V, False),
    ("rsa-3072-pss", None, None, "rsa", V, False),
    ("ssh-rsa", None, None, "rsa", V, False),
    ("DSA", 3072, None, "dsa", V, False),
    ("ffdhe2048", None, None, "dh", V, False),
    ("diffie-hellman-group14-sha256", None, None, "dh", V, False),
    ("ECDSA", 256, None, "ecdsa", V, False),
    ("ecdsa-with-SHA384", None, None, "ecdsa", V, False),
    ("ecdsa-sha2-nistp384", None, None, "ecdsa", V, False),
    ("ECDHE", None, None, "ecdh", V, False),
    ("ecdh-sha2-nistp256", None, None, "ecdh", V, False),
    ("secp384r1", None, None, "ec", V, False),
    ("prime256v1", None, None, "ec", V, False),
    ("brainpoolP256r1", None, None, "ec", V, False),
    ("Ed25519", None, None, "eddsa", V, False),
    ("ssh-ed25519", None, None, "eddsa", V, False),
    ("X25519", None, None, "xdh", V, False),
    ("curve25519-sha256@libssh.org", None, None, "xdh", V, False),
    ("X448", None, None, "xdh", V, False),
    ("SM2", None, None, "sm2", V, False),
    # --- QUANTUM_WEAKENED
    ("AES-128-CBC", None, None, "aes", W, False),
    ("aes_192_gcm", None, None, "aes", W, False),
    ("AES128-GCM", None, None, "aes", W, False),
    ("SHA-256", None, None, "sha256", W, False),
    ("SHA-224", None, None, "sha224", W, False),
    ("SHA3-256", None, None, "sha3-256", W, False),
    ("sha1", None, Primitive.MAC, "sha1", W, False),
    ("camellia-128-cbc", None, None, "camellia", W, False),
    ("SM4-CBC", None, None, "sm4", W, False),
    ("RIPEMD-160", None, None, "ripemd160", W, False),
    ("blake2b-256", None, None, "blake2b", W, False),
    # --- PQC_SAFE, CNSA 2.0 compliant
    ("AES-256-GCM", None, None, "aes", S, True),
    ("id-aes256-GCM", None, None, "aes", S, True),
    ("AES", 256, None, "aes", S, True),
    ("SHA-384", None, None, "sha384", S, True),
    ("SHA512", None, None, "sha512", S, True),
    ("ML-KEM-1024", None, None, "ml-kem", S, True),
    ("ML-DSA-87", None, None, "ml-dsa", S, True),
    ("mldsa87", None, None, "ml-dsa", S, True),
    ("LMS", None, None, "lms", S, True),
    ("HSS/LMS", None, None, "lms", S, True),
    ("XMSS", None, None, "xmss", S, True),
    ("XMSS^MT", None, None, "xmss", S, True),
    # --- PQC_SAFE, NOT CNSA 2.0 compliant
    ("ML-KEM-768", None, None, "ml-kem", S, False),
    ("ML-KEM-512", None, None, "ml-kem", S, False),
    ("ML-DSA-65", None, None, "ml-dsa", S, False),
    ("ML-DSA-44", None, None, "ml-dsa", S, False),
    ("SLH-DSA-SHA2-256s", None, None, "slh-dsa", S, False),
    ("SLH-DSA", None, None, "slh-dsa", S, False),
    ("Kyber768", None, None, "kyber", S, False),
    ("Dilithium5", None, None, "dilithium", S, False),
    ("Falcon-1024", None, None, "fn-dsa", S, False),
    ("SPHINCS+-SHA2-128f-simple", None, None, "sphincs-plus", S, False),
    ("ChaCha20-Poly1305", None, None, "chacha20-poly1305", S, False),
    ("SHA3-512", None, None, "sha3-512", S, False),
    ("camellia-256-gcm", None, None, "camellia", S, False),
    ("HQC-256", None, None, "hqc", S, False),
    ("FrodoKEM-1344-AES", None, None, "frodokem", S, False),
    ("mceliece6688128f", None, None, "classic-mceliece", S, False),
    # --- HYBRID
    ("X25519MLKEM768", None, None, "x25519mlkem768", H, False),
    ("mlkem768x25519-sha256", None, None, "x25519mlkem768", H, False),
    ("SecP256r1MLKEM768", None, None, "secp256r1mlkem768", H, False),
    ("SecP384r1MLKEM1024", None, None, "secp384r1mlkem1024", H, False),
    ("X25519Kyber768Draft00", None, None, "x25519kyber768draft00", H, False),
    ("sntrup761x25519-sha512@openssh.com", None, None, "sntrup761x25519", H, False),
    ("id-MLDSA87-ECDSA-P384-SHA512", None, None, "composite-mldsa", H, False),
    # --- UNKNOWN
    ("AES", None, None, "aes", U, False),
    ("camellia", None, None, "camellia", U, False),
    ("TLS1.2", None, None, "tls1.2", U, False),
    ("TLSv1.3", None, None, "tls1.3", U, False),
    ("totally-made-up-cipher", None, None, None, U, False),
]


@pytest.fixture(scope="module")
def clf() -> Classifier:
    return Classifier()


@pytest.mark.parametrize(("name", "key_size", "usage", "rule_id", "risk", "cnsa"), CASES)
def test_classification_table(
    clf: Classifier,
    name: str,
    key_size: int | None,
    usage: Primitive | None,
    rule_id: str | None,
    risk: QuantumRisk,
    cnsa: bool,
) -> None:
    c = clf.classify(name, key_size=key_size, usage=usage)
    assert c.rule_id == rule_id
    assert c.quantum_risk is risk
    assert c.cnsa2_compliant is cnsa
    assert c.rules_version == clf.rules_version


def test_table_covers_every_risk_class_and_both_cnsa_values() -> None:
    assert {case[4] for case in CASES} == set(QuantumRisk)
    assert {case[5] for case in CASES} == {True, False}
    # Every risk class that is NOT PQC_SAFE must be exercised with cnsa=False.
    assert all(not case[5] for case in CASES if case[4] is not S)


def test_key_size_parsed_from_name(clf: Classifier) -> None:
    c = clf.classify("AES-256-GCM")
    assert (c.key_size, c.mode) == (256, "gcm")
    assert clf.classify("rsa-3072").key_size == 3072
    assert clf.classify("ecdsa-sha2-nistp521").key_size == 521


def test_parameter_set_parsed_from_name(clf: Classifier) -> None:
    assert clf.classify("ML-KEM-768").parameter_set == "768"
    assert clf.classify("SLH-DSA-SHAKE-192f").parameter_set == "shake-192f"


def test_explicit_key_size_wins_over_name(clf: Classifier) -> None:
    c = clf.classify("aes-128-cbc", key_size=256)
    assert c.key_size == 256
    assert c.quantum_risk is S


def test_explicit_parameter_set(clf: Classifier) -> None:
    c = clf.classify("ML-DSA", parameter_set="87")
    assert c.cnsa2_compliant is True


def test_override_note_is_reported(clf: Classifier) -> None:
    c = clf.classify("RSA", key_size=1024)
    assert c.note is not None
    assert "2048" in c.note


def test_unmatched_is_unknown_and_never_guessed(clf: Classifier) -> None:
    c = clf.classify("FooCipher-9000", key_size=512)
    assert c.rule_id is None
    assert c.quantum_risk is U
    assert c.cnsa2_compliant is False
    assert c.note == UNMATCHED_NOTE
    assert c.canonical_name == "FooCipher-9000"
    assert c.key_size == 512
    assert c.primitive is Primitive.UNKNOWN


def test_unmatched_reports_usage_and_oid(clf: Classifier) -> None:
    c = clf.classify(None, oid="1.2.3.4.5", usage=Primitive.HASH)
    assert c.canonical_name == "1.2.3.4.5"
    assert c.primitive is Primitive.HASH
    assert clf.classify(None).canonical_name == "<unnamed>"
    assert clf.classify("   ").quantum_risk is U


@pytest.mark.parametrize(
    ("name", "param", "risk"),
    [
        ("blake2b", None, S),  # default 512-bit output
        ("blake2b", "512", S),
        ("blake2b", "384", S),
        ("blake2b", "256", W),
        ("blake2b", "128", W),
        ("blake2b-160", None, W),
        ("blake2s", "128", W),
        ("blake2s256", None, W),
    ],
)
def test_blake2_risk_follows_output_bits(
    clf: Classifier, name: str, param: str | None, risk: QuantumRisk
) -> None:
    assert clf.classify(name, parameter_set=param).quantum_risk is risk


def test_named_curve_used_for_key_agreement_is_ecdh(clf: Classifier) -> None:
    group = clf.classify("secp384r1", usage=Primitive.KEY_AGREE)
    assert (group.rule_id, group.display_name, group.key_size) == ("ecdh", "ECDH", 384)
    assert group.quantum_risk is QuantumRisk.QUANTUM_VULNERABLE
    weak = clf.classify("prime192v1", usage=Primitive.KEY_AGREE)  # ECDH override still applies
    assert (weak.rule_id, weak.quantum_risk) == ("ecdh", QuantumRisk.BROKEN_CLASSICAL)
    key = clf.classify("secp384r1")  # a key / certificate curve stays an EC key
    assert (key.rule_id, key.key_size) == ("ec", 384)
    assert clf.classify("secp384r1", usage=Primitive.SIGNATURE).rule_id == "ec"


def test_usage_reported_as_primitive(clf: Classifier) -> None:
    assert clf.classify("RSA", usage=Primitive.SIGNATURE).primitive is Primitive.SIGNATURE
    assert clf.classify("RSA").primitive is Primitive.PKE
    assert clf.classify("RSA", usage=Primitive.UNKNOWN).primitive is Primitive.PKE


@pytest.mark.parametrize(
    ("name", "usage", "display", "risk"),
    [
        ("sha1", None, "SHA-1", B),
        ("sha1", Primitive.HASH, "SHA-1", B),
        ("sha1", Primitive.MAC, "HMAC-SHA-1", W),
        ("sha1", Primitive.KDF, "SHA-1 (KDF)", W),
        ("sha256", Primitive.MAC, "HMAC-SHA-256", W),
        ("md5", Primitive.MAC, "HMAC-MD5", B),
        ("aes", Primitive.MAC, "AES", U),  # only hash rules are renamed by usage
    ],
)
def test_usage_specific_display_name(
    clf: Classifier, name: str, usage: Primitive | None, display: str, risk: QuantumRisk
) -> None:
    c = clf.classify(name, usage=usage)
    assert (c.canonical_name, c.quantum_risk) == (display, risk)


@pytest.mark.parametrize(
    ("oid", "rule_id", "param", "risk", "cnsa"),
    [
        ("2.16.840.1.101.3.4.3.19", "ml-dsa", "87", S, True),
        ("2.16.840.1.101.3.4.3.17", "ml-dsa", "44", S, False),
        ("2.16.840.1.101.3.4.4.3", "ml-kem", "1024", S, True),
        ("1.3.101.112", "eddsa", "25519", V, False),
        ("1.2.840.113549.2.5", "md5", None, B, False),
        ("2.16.840.1.101.3.4.2.2", "sha384", None, S, True),
    ],
)
def test_oid_lookup(
    clf: Classifier, oid: str, rule_id: str, param: str | None, risk: QuantumRisk, cnsa: bool
) -> None:
    c = clf.classify(None, oid=oid)
    assert (c.rule_id, c.parameter_set, c.quantum_risk, c.cnsa2_compliant) == (
        rule_id,
        param,
        risk,
        cnsa,
    )


def test_oid_with_key_size(clf: Classifier) -> None:
    c = clf.classify("ignored-name", oid="1.2.840.113549.1.1.1", key_size=1024)
    assert (c.rule_id, c.quantum_risk) == ("rsa", B)


def test_unknown_oid_falls_back_to_name(clf: Classifier) -> None:
    c = clf.classify("SHA-512", oid="1.2.3.999")
    assert c.rule_id == "sha512"


def test_replacement_hint(clf: Classifier) -> None:
    assert clf.classify("ECDSA").replacement == "ML-DSA-87"
    assert clf.classify("AES-128-GCM").replacement == "AES-256"
    # Already CNSA 2.0 compliant -> nothing to replace.
    assert clf.classify("AES-256-GCM").replacement is None
    assert clf.classify("ML-KEM-1024").replacement is None
    # PQC_SAFE but not CNSA -> still points at the CNSA end state.
    assert clf.classify("ML-KEM-768").replacement == "ML-KEM-1024"


def test_classify_asset(clf: Classifier) -> None:
    asset = CryptoAsset(name="RSA", key_size=1024, primitive=Primitive.SIGNATURE)
    c = clf.classify_asset(asset)
    assert (c.quantum_risk, c.primitive) == (B, Primitive.SIGNATURE)
    via_oid = clf.classify_asset(CryptoAsset(name="x", oid="2.16.840.1.101.3.4.3.19"))
    assert via_oid.cnsa2_compliant is True


def test_every_rule_id_and_alias_round_trips(clf: Classifier) -> None:
    for rule in clf.rules.algorithms:
        for spelling in [rule.id, *rule.aliases]:
            assert clf.classify(spelling).rule_id == rule.id, spelling


def test_every_override_path_yields_valid_classification(clf: Classifier) -> None:
    """Exercise every rule's base and override branches; Classification validates invariants."""
    for rule in clf.rules.algorithms:
        clf.classify(rule.id)
        for ov in rule.overrides:
            w = ov.when
            key_size = (
                (w.key_size_lt - 1)
                if w.key_size_lt
                else w.key_size_gte or (w.key_size_in[0] if w.key_size_in else None)
            )
            params = (
                w.parameter_set_in[0]
                if w.parameter_set_in
                else (str(w.parameter_set_lt - 1) if w.parameter_set_lt else None)
            )
            usage = w.usage_in[0] if w.usage_in else None
            c = clf.classify(rule.id, key_size=key_size, parameter_set=params, usage=usage)
            assert c.quantum_risk is (ov.quantum_risk or rule.quantum_risk), rule.id


def test_default_classifier_is_cached() -> None:
    assert default_classifier() is default_classifier()
    assert default_classifier().rules is load_ruleset()
