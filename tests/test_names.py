"""Tests for composite-name decomposition (signature algs, cipher suites, cipher strings, SSH)."""

import pytest

from janus.core.models import Primitive
from janus.detectors.names import (
    parse_cipher_string,
    split_cipher_suite,
    split_signature_algorithm,
    ssh_algorithm,
)


def _names(parts: list) -> list[str]:  # type: ignore[type-arg]
    return [p.name for p in parts]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("SHA256withRSA", ["rsa", "SHA256"]),
        ("sha256WithRSAEncryption", ["RSA", "sha256"]),
        ("SHA384withECDSA", ["ECDSA", "SHA384"]),
        ("SHA256withRSA/PSS", ["RSA", "SHA256"]),
        ("RSA-SHA1", ["RSA", "SHA1"]),
        ("ecdsa-with-SHA384", ["ecdsa", "SHA384"]),
        ("SHA256withPLAIN-ECDSA", ["ECDSA", "SHA256"]),
    ],
)
def test_split_signature_algorithm(raw: str, expected: list[str]) -> None:
    parts = split_signature_algorithm(raw)
    assert parts is not None
    assert [p.name.lower() for p in parts] == [e.lower() for e in expected]
    assert parts[0].primitive is Primitive.SIGNATURE
    assert parts[1].primitive is Primitive.HASH


@pytest.mark.parametrize("raw", ["Ed25519", "ML-DSA-87", "RSA"])
def test_non_composite_signature_names(raw: str) -> None:
    assert split_signature_algorithm(raw) is None


@pytest.mark.parametrize(
    ("suite", "expected"),
    [
        ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ["ecdhe", "rsa", "aes-128-gcm"]),
        ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", ["rsa", "3des-ede-cbc", "sha1"]),
        ("TLS_DH_anon_WITH_AES_256_CBC_SHA256", ["anull", "dh", "aes-256-cbc", "sha256"]),
        ("TLS_AES_256_GCM_SHA384", ["aes-256-gcm"]),
        ("TLS_AES_128_CCM_8_SHA256", ["aes-128-ccm"]),
        ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", ["export"]),
        ("ECDHE-RSA-AES128-GCM-SHA256", ["ecdhe", "rsa", "aes-128-gcm"]),
        ("ECDHE-ECDSA-CHACHA20-POLY1305", ["ecdhe", "ecdsa", "chacha20-poly1305"]),
        ("DHE-RSA-AES256-SHA", ["dhe", "rsa", "aes-256-cbc", "sha1"]),
        ("AES128-SHA", ["rsa", "aes-128-cbc", "sha1"]),
        ("DES-CBC3-SHA", ["rsa", "3des-ede-cbc", "sha1"]),
        ("RC4-MD5", ["rsa", "rc4", "md5"]),
        ("ADH-AES256-SHA", ["anull", "dh", "aes-256-cbc", "sha1"]),
        ("EXP-RC4-MD5", ["export"]),
        ("NULL-SHA", ["enull"]),
        ("PSK-AES128-CBC-SHA", ["aes-128-cbc", "sha1"]),
        ("", []),
    ],
)
def test_split_cipher_suite(suite: str, expected: list[str]) -> None:
    assert _names(split_cipher_suite(suite)) == expected


def test_cipher_suite_primitives() -> None:
    parts = split_cipher_suite("ECDHE-RSA-AES128-SHA256")
    assert [p.primitive for p in parts] == [
        Primitive.KEY_AGREE,
        Primitive.SIGNATURE,
        Primitive.BLOCK_CIPHER,
        Primitive.MAC,
    ]
    assert split_cipher_suite("AES128-SHA")[0].primitive is Primitive.PKE


def test_parse_cipher_string_reports_only_enabled() -> None:
    parts = parse_cipher_string(
        "'HIGH:!aNULL:-MD5:+RC4:@STRENGTH:ECDH+AESGCM:EXPORT:eNULL:MD5:AES128-SHA'"
    )
    assert _names(parts) == ["export", "enull", "md5", "rsa", "aes-128-cbc", "sha1"]
    assert parts[2].primitive is Primitive.MAC


@pytest.mark.parametrize(
    ("raw", "prim", "expected", "expected_prim"),
    [
        ("aes256-gcm@openssh.com", Primitive.BLOCK_CIPHER, "aes256-gcm", Primitive.BLOCK_CIPHER),
        ("hmac-sha2-256-etm@openssh.com", Primitive.MAC, "sha2-256", Primitive.MAC),
        ("hmac-sha1-96", Primitive.MAC, "sha1", Primitive.MAC),
        (
            "ssh-ed25519-cert-v01@openssh.com",
            Primitive.SIGNATURE,
            "ssh-ed25519",
            Primitive.SIGNATURE,
        ),
        (
            "sk-ecdsa-sha2-nistp256@openssh.com",
            Primitive.SIGNATURE,
            "ecdsa-sha2-nistp256",
            Primitive.SIGNATURE,
        ),
        ("+curve25519-sha256", Primitive.KEY_AGREE, "curve25519-sha256", Primitive.KEY_AGREE),
    ],
)
def test_ssh_algorithm(raw: str, prim: Primitive, expected: str, expected_prim: Primitive) -> None:
    part = ssh_algorithm(raw, prim)
    assert (part.name, part.primitive) == (expected, expected_prim)
