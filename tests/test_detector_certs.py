"""Certificate / key detector tests (fixtures generated at test time, see conftest)."""

from pathlib import Path

import pytest

from janus.core.classifier import default_classifier
from janus.core.models import CryptoAssetType, QuantumRisk
from janus.detectors.certs.detector import CertificateDetector

DET = CertificateDetector()
B, V, W, S, U = (
    QuantumRisk.BROKEN_CLASSICAL,
    QuantumRisk.QUANTUM_VULNERABLE,
    QuantumRisk.QUANTUM_WEAKENED,
    QuantumRisk.PQC_SAFE,
    QuantumRisk.UNKNOWN,
)


def _found(path: Path) -> list[tuple[str | None, int | None, QuantumRisk]]:
    clf = default_classifier()
    out = []
    for o in DET.detect(path, path.name):
        c = clf.classify_asset(o.crypto)
        out.append((c.rule_id, c.key_size, c.quantum_risk))
    return out


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        ("server.pem", [("rsa", 2048, V), ("rsa", None, V), ("sha256", None, W)]),
        ("ec.crt", [("ec", 384, V), ("ecdsa", None, V), ("sha384", None, S)]),
        ("ed.pem", [("eddsa", None, V), ("eddsa", None, V)]),
        ("certificate", [("rsa", 2048, V), ("rsa", None, V), ("sha256", None, W)]),
        ("key.pem", [("rsa", 2048, V)]),
        ("enc.pem", [(None, None, U)]),
        ("legacy-enc.key", [("aes", 256, S), ("rsa", None, V)]),
        ("priv.der", [("rsa", 2048, V)]),
        ("id_ed25519", [("eddsa", None, V)]),
        ("authorized_keys", [("rsa", 3072, V), ("eddsa", None, V)]),
        ("x25519.pub", [("xdh", None, V)]),
        ("p521.der", [("ec", 521, V)]),
        ("req.csr", [("ec", 256, V), ("ecdsa", None, V), ("sha256", None, W)]),
        ("dhparam.pem", [("dh", 512, B)]),
        ("locked.pfx", [(None, None, U)]),
        ("broken.pem", []),
    ],
)
def test_generated_cert_fixtures(
    cert_dir: Path, file: str, expected: list[tuple[str | None, int | None, QuantumRisk]]
) -> None:
    assert _found(cert_dir / file) == expected


COMMITTED = Path(__file__).parent / "fixtures" / "certs"


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        ("legacy-sha1-rsa1024.pem", [("rsa", 1024, B), ("rsa", None, V), ("sha1", None, B)]),
        ("mldsa65.pem", [("ml-dsa", None, S), ("ml-dsa", None, S)]),
    ],
)
def test_committed_public_certificates(
    file: str, expected: list[tuple[str | None, int | None, QuantumRisk]]
) -> None:
    assert _found(COMMITTED / file) == expected


def test_mldsa_certificate_parameter_set_from_oid() -> None:
    clf = default_classifier()
    obs = list(DET.detect(COMMITTED / "mldsa65.pem", "mldsa65.pem"))
    assert [clf.classify_asset(o.crypto).parameter_set for o in obs] == ["65", "65"]
    assert obs[0].crypto.oid == "2.16.840.1.101.3.4.3.18"


def test_chain_reports_each_certificate_with_its_line(cert_dir: Path) -> None:
    obs = list(DET.detect(cert_dir / "chain.pem", "chain.pem"))
    lines = sorted({o.location.line for o in obs})
    assert len(lines) == 2
    assert lines[0] == 1


def test_pkcs12_without_password_lists_key_and_certs(cert_dir: Path) -> None:
    found = _found(cert_dir / "store.p12")
    assert ("rsa", 2048, V) in found
    assert ("ec", 384, V) in found  # the extra chain certificate


def test_encrypted_openssh_key_reports_cipher(cert_dir: Path) -> None:
    path = cert_dir / "id_ecdsa"
    if not path.exists():
        pytest.skip("encrypted OpenSSH export unavailable in this cryptography build")
    found = _found(path)
    assert found[0] == ("ec", 256, V)
    assert found[1][0] == "aes"


def test_certificate_metadata_and_no_key_material(cert_dir: Path) -> None:
    key_obs = next(iter(DET.detect(cert_dir / "server.pem", "server.pem")))
    assert key_obs.crypto.asset_type is CryptoAssetType.CERTIFICATE
    assert key_obs.crypto.properties["subject"] == "server.example"
    assert key_obs.crypto.properties["not_after"].startswith("2027-01-01")
    for f in cert_dir.iterdir():
        if not DET.accepts(f):
            continue
        for o in DET.detect(f, f.name):
            assert "PRIVATE KEY-----" not in (o.evidence or "")
            assert "MII" not in (o.evidence or "")  # no base64 DER material


def test_accepts(cert_dir: Path, tmp_path: Path) -> None:
    assert DET.accepts(cert_dir / "server.pem")
    assert DET.accepts(cert_dir / "authorized_keys")
    assert DET.accepts(cert_dir / "certificate")
    assert not DET.accepts(cert_dir / "readme.txt")
    plain = tmp_path / "LICENSE"
    plain.write_text("MIT", encoding="utf-8")
    assert not DET.accepts(plain)


def _pem(label: str, body: bytes) -> bytes:
    return b"-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label.encode(), body, label.encode())


def test_unparseable_inputs_do_not_raise(tmp_path: Path) -> None:
    cases = {
        "junk.der": b"\x30\x03\x02\x01",
        "junk.p12": b"not pkcs12",
        "bad-pub.pem": b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        "bad-csr.csr": _pem("CERTIFICATE REQUEST", b"AAAA"),
        "bad-ssh.key": _pem("OPENSSH PRIVATE KEY", b"bm90LW9wZW5zc2g="),
        "id_rsa.pub": b"ssh-rsa AAAAB3NzaC1yc2EAAAAbroken comment\n",
    }
    results = {}
    for name, data in cases.items():
        f = tmp_path / name
        f.write_bytes(data)
        results[name] = _found(f)
    assert results["junk.der"] == []
    assert results["junk.p12"] == [(None, None, U)]
    assert results["bad-pub.pem"] == [(None, None, U)]
    assert results["bad-csr.csr"] == []
    assert results["bad-ssh.key"] == []
    assert results["id_rsa.pub"] == [("rsa", None, V)]
