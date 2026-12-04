"""Shared test helpers.

* ``expected_markers`` reads ``expect: rule_id[:key_size], ...`` markers from fixture comments
  (``expect-next:`` applies to the following line, for formats without inline comments).
* ``observed`` runs a detector and classifies its observations into the same shape.
* ``cert_dir`` generates certificates and keys at test time, so no private key is ever committed.
  Certificates that modern libraries refuse to create (SHA-1 signed) or that need OpenSSL >= 3.5
  (ML-DSA) are committed as *public certificates only* under ``tests/fixtures/certs``.
"""

import contextlib
import datetime as dt
import re
from collections import Counter
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from janus.core.classifier import default_classifier
from janus.detectors.base import Detector

FIXTURES = Path(__file__).parent / "fixtures"
Marker = tuple[int, str | None, int | None]
_MARK = re.compile(r"expect(?P<next>-next)?:\s*(?P<items>.+)$")


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_BOX = re.compile(r"[│╭╮╰╯─]")


def plain(text: str) -> str:
    """CLI output without colour codes, box borders or wrapping (rich styles output
    differently on CI terminals, e.g. GitHub Actions forces colour)."""
    return " ".join(_BOX.sub(" ", _ANSI.sub("", text)).split())


def expected_markers(path: Path) -> Counter[Marker]:
    out: Counter[Marker] = Counter()
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if "`expect:`" in line:
            continue  # prose describing the convention
        m = _MARK.search(line)
        if m is None:
            continue
        target = i + 1 if m.group("next") else i
        for item in m.group("items").split("*/")[0].split(","):
            rid, _, ks = item.strip().partition(":")
            out[(target, rid, int(ks) if ks else None)] += 1
    return out


def observed(det: Detector, path: Path) -> Counter[Marker]:
    clf = default_classifier()
    out: Counter[Marker] = Counter()
    for obs in det.detect(path, path.name):
        c = clf.classify_asset(obs.crypto)
        out[(obs.location.line or 0, c.rule_id, c.key_size)] += 1
    return out


# --------------------------------------------------------------------------- certificates

_NOW = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
_PEM = serialization.Encoding.PEM
_DER = serialization.Encoding.DER


def _cert(
    key: object, signer: object, algo: hashes.HashAlgorithm | None, cn: str
) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(1000)
        .not_valid_before(_NOW)
        .not_valid_after(_NOW + dt.timedelta(days=365))
        .sign(signer, algo)  # type: ignore[arg-type]
    )


@pytest.fixture(scope="session")
def cert_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("certs")
    rsa2048 = rsa.generate_private_key(65537, 2048)
    ec384 = ec.generate_private_key(ec.SECP384R1())
    ec256 = ec.generate_private_key(ec.SECP256R1())
    edkey = ed25519.Ed25519PrivateKey.generate()

    server = _cert(rsa2048, rsa2048, hashes.SHA256(), "server.example")
    ec_cert = _cert(ec384, ec384, hashes.SHA384(), "ec.example")
    (d / "server.pem").write_bytes(server.public_bytes(_PEM))
    (d / "ec.crt").write_bytes(ec_cert.public_bytes(_DER))
    (d / "ed.pem").write_bytes(_cert(edkey, edkey, None, "ed.example").public_bytes(_PEM))
    (d / "chain.pem").write_bytes(server.public_bytes(_PEM) + ec_cert.public_bytes(_PEM))
    (d / "certificate").write_bytes(server.public_bytes(_PEM))  # no extension -> sniffed

    pkcs8 = serialization.PrivateFormat.PKCS8
    trad = serialization.PrivateFormat.TraditionalOpenSSL
    none = serialization.NoEncryption()
    pw = serialization.BestAvailableEncryption(b"correct horse")
    (d / "key.pem").write_bytes(rsa2048.private_bytes(_PEM, pkcs8, none))
    (d / "enc.pem").write_bytes(rsa2048.private_bytes(_PEM, pkcs8, pw))
    (d / "legacy-enc.key").write_bytes(rsa2048.private_bytes(_PEM, trad, pw))
    (d / "priv.der").write_bytes(rsa2048.private_bytes(_DER, pkcs8, none))
    (d / "id_ed25519").write_bytes(
        edkey.private_bytes(_PEM, serialization.PrivateFormat.OpenSSH, none)
    )
    with contextlib.suppress(Exception):  # encrypted OpenSSH export needs optional bcrypt
        (d / "id_ecdsa").write_bytes(
            ec256.private_bytes(_PEM, serialization.PrivateFormat.OpenSSH, pw)
        )

    ssh = serialization.Encoding.OpenSSH
    ssh_fmt = serialization.PublicFormat.OpenSSH
    rsa3072 = rsa.generate_private_key(65537, 3072)
    (d / "authorized_keys").write_text(
        "# comment line\n"
        f'from="10.0.0.0/8" {rsa3072.public_key().public_bytes(ssh, ssh_fmt).decode()} ops\n'
        f"{edkey.public_key().public_bytes(ssh, ssh_fmt).decode()} dev@laptop\n",
        encoding="utf-8",
    )
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    (d / "x25519.pub").write_bytes(
        x25519.X25519PrivateKey.generate().public_key().public_bytes(_PEM, spki)
    )
    p521 = ec.generate_private_key(ec.SECP521R1())
    (d / "p521.der").write_bytes(p521.public_key().public_bytes(_DER, spki))
    (d / "store.p12").write_bytes(
        pkcs12.serialize_key_and_certificates(b"svc", rsa2048, server, [ec_cert], none)
    )
    (d / "locked.pfx").write_bytes(
        pkcs12.serialize_key_and_certificates(b"svc", rsa2048, server, None, pw)
    )
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csr.example")]))
        .sign(ec256, hashes.SHA256())
    )
    (d / "req.csr").write_bytes(csr.public_bytes(_PEM))
    params = dh.generate_parameters(generator=2, key_size=512)
    (d / "dhparam.pem").write_bytes(
        params.parameter_bytes(_PEM, serialization.ParameterFormat.PKCS3)
    )
    (d / "broken.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    (d / "readme.txt").write_text("RSA AES nothing to see", encoding="utf-8")
    return d
