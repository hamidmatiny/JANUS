"""Config detector tests: marker-driven fixtures plus parser edge cases."""

from pathlib import Path

import pytest

from janus.core.classifier import default_classifier
from janus.detectors.config.detector import ConfigDetector, parser_for
from janus.detectors.config.parsers import (
    parse_apache,
    parse_java_security,
    parse_nginx,
    parse_ssh_config,
    parse_terraform,
)
from tests.conftest import FIXTURES, expected_markers, observed

DET = ConfigDetector()
CONFIGS = sorted(p for p in (FIXTURES / "config").iterdir() if p.is_file())


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_config_fixture_matches_markers(path: Path) -> None:
    assert DET.accepts(path)
    expected = expected_markers(path)
    assert expected
    assert observed(DET, path) == expected


@pytest.mark.parametrize(
    ("rel", "kind"),
    [
        ("etc/ssh/sshd_config", "ssh"),
        ("etc/ssh/sshd_config.d/10-pqc.conf", "ssh"),
        ("infra/main.tf", "terraform"),
        ("jdk/conf/security/java.security", "java"),
        ("app/tls.properties", "java"),
        ("etc/ssl/openssl.cnf", "openssl"),
        ("etc/nginx/nginx.conf", "webserver"),
        ("etc/nginx/sites-enabled/default", "webserver"),
        ("README.md", None),
    ],
)
def test_parser_dispatch(rel: str, kind: str | None) -> None:
    found = parser_for(Path(rel))
    assert (found[0] if found else None) == kind


def _names(hits: object) -> list[tuple[str, int | None]]:
    return [(h.name, h.key_size) for h in hits]  # type: ignore[attr-defined]


def test_ssh_edge_cases() -> None:
    text = "Protocol 2\nCiphers=aes128-ctr\nMACs umac-64@openssh.com\n#Ciphers 3des-cbc\n"
    assert _names(parse_ssh_config(text)) == [("aes128-ctr", None), ("umac-64", None)]


def test_nginx_multiline_statement_and_conf_command() -> None:
    text = (
        "ssl_ciphers\n  ECDHE-RSA-AES256-GCM-SHA384\n  ;\n"
        "ssl_conf_command Groups X25519MLKEM768:auto;\n"
        "ssl_conf_command SignatureAlgorithms ECDSA+SHA384:ed25519;\n"
        "proxy_ssl_protocols TLSv1.3;\n"
        "ssl_ecdh_curve auto;\n"
    )
    names = [h.name for h in parse_nginx(text)]
    assert names == ["ecdhe", "rsa", "aes-256-gcm", "X25519MLKEM768", "ECDSA", "SHA384",
                     "ed25519", "TLSv1.3"]  # fmt: skip


def test_apache_continuation_and_protocol_algebra() -> None:
    text = (
        "SSLProtocol -all \\\n  +TLSv1.2 +TLSv1.3\nSSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n"
    )
    hits = list(parse_apache(text))
    assert [h.name for h in hits] == ["TLSv1.2", "TLSv1.3", "aes-256-gcm"]
    assert hits[0].line == 1


def test_java_properties_continuation() -> None:
    text = "! comment\njdk.tls.namedGroups=x25519, \\\n    secp384r1\nhttps.protocols TLSv1.2\n"
    hits = list(parse_java_security(text))
    assert [(h.name, h.line) for h in hits] == [("x25519", 2), ("secp384r1", 2), ("TLSv1.2", 4)]


def test_terraform_variants() -> None:
    text = """
resource "tls_private_key" "a" {
  algorithm = "RSA"
}
resource "tls_private_key" "b" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}
resource "azurerm_key_vault_key" "c" {
  key_type = "EC"
  curve    = "P-256K"
}
resource "azurerm_key_vault_key" "d" {
  key_type = "oct-HSM"
}
resource "aws_acm_certificate" "e" {
  key_algorithm = "EC_secp384r1"
}
resource "google_kms_crypto_key" "f" {
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}
resource "google_kms_crypto_key" "g" {
  version_template {
    algorithm = "SOMETHING_NEW"
  }
}
resource "aws_s3_bucket" "h" {
  bucket = "x"
}
"""
    assert _names(parse_terraform(text)) == [
        ("RSA", 2048),
        ("ECDSA", 384),
        ("secp256k1", None),
        ("AES", 256),
        ("secp384r1", None),
        ("ML-DSA-65", None),
        ("SOMETHING_NEW", None),
    ]


def test_config_findings_classify() -> None:
    clf = default_classifier()
    risks = [
        clf.classify_asset(o.crypto).quantum_risk.value
        for o in DET.detect(FIXTURES / "config" / "sshd_config", "sshd_config")
    ]
    assert "HYBRID" in risks
    assert "BROKEN_CLASSICAL" in risks
