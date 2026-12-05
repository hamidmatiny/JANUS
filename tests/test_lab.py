"""PQC verification lab (ADR-0015). Real OpenSSL 3.5.9 (native image) with JANUS_LAB_TESTS=1.

Correctness before speed: round trips, negative tests (tampered ciphertext / message /
signature), NIST ACVP known-answer vectors, and sizes from real outputs vs FIPS 203/204/205.
"""

import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from janus.lab import pqc
from janus.lab.session import LabSession

pytestmark = pytest.mark.skipif(
    os.environ.get("JANUS_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set JANUS_LAB_TESTS=1 (and run Docker) for the PQC lab",
)
KAT_DIR = Path(__file__).parent.parent / "lab" / "kat"


@pytest.fixture(scope="module")
def lab() -> Iterator[LabSession]:
    with LabSession() as s:
        assert "OpenSSL 3.5" in s.run(["openssl", "version"])
        yield s


def _message(lab: LabSession, name: str = "msg.bin") -> Path:
    p = lab.path(name)
    p.write_bytes(b"JANUS lab message: firmware image v1.2.3\n")
    return p


# ------------------------------------------------------------------ ML-KEM-1024


def test_kem_round_trip(lab: LabSession) -> None:
    keys = pqc.keygen(lab, pqc.KEM, "kem")
    ct, ss = pqc.encapsulate(lab, keys, "rt")
    assert pqc.decapsulate(lab, keys, ct, "rt-dec") == ss.read_bytes()
    assert len(ss.read_bytes()) == 32


def test_kem_tampered_ciphertext_gives_a_different_secret(lab: LabSession) -> None:
    keys = pqc.keygen(lab, pqc.KEM, "kem-t")
    ct, ss = pqc.encapsulate(lab, keys, "tamper")
    original = ss.read_bytes()
    pqc.tamper(ct, offset=100)
    # FIPS 203 implicit rejection: decapsulation succeeds but yields an unrelated secret
    assert pqc.decapsulate(lab, keys, ct, "tamper-dec") != original


def test_kem_wrong_key_gives_a_different_secret(lab: LabSession) -> None:
    alice, mallory = pqc.keygen(lab, pqc.KEM, "alice"), pqc.keygen(lab, pqc.KEM, "mallory")
    ct, ss = pqc.encapsulate(lab, alice, "wk")
    assert pqc.decapsulate(lab, mallory, ct, "wk-dec") != ss.read_bytes()


# ------------------------------------------------------------------ ML-DSA-87, SLH-DSA


@pytest.mark.parametrize("alg", pqc.SIGNATURES)
def test_signature_round_trip(lab: LabSession, alg: str) -> None:
    keys = pqc.keygen(lab, alg, f"sig-{alg}")
    msg = _message(lab)
    assert pqc.verify(lab, keys, msg, pqc.sign(lab, keys, msg, f"rt-{alg}"))


@pytest.mark.parametrize("alg", pqc.SIGNATURES)
def test_tampered_message_fails_verification(lab: LabSession, alg: str) -> None:
    keys = pqc.keygen(lab, alg, f"tm-{alg}")
    msg = _message(lab, f"tm-{alg}.bin")
    sig = pqc.sign(lab, keys, msg, f"tm-{alg}")
    assert pqc.verify(lab, keys, msg, sig)  # baseline: untampered verifies
    pqc.tamper(msg, offset=5)
    assert not pqc.verify(lab, keys, msg, sig)


@pytest.mark.parametrize("alg", pqc.SIGNATURES)
def test_tampered_signature_fails_verification(lab: LabSession, alg: str) -> None:
    keys = pqc.keygen(lab, alg, f"ts-{alg}")
    msg = _message(lab, f"ts-{alg}.bin")
    sig = pqc.sign(lab, keys, msg, f"ts-{alg}")
    assert pqc.verify(lab, keys, msg, sig)
    pqc.tamper(sig, offset=40)
    assert not pqc.verify(lab, keys, msg, sig)


# ------------------------------------------------------------------ NIST ACVP known answers


@pytest.mark.parametrize("name", sorted(p.name for p in KAT_DIR.glob("*.json")))
def test_acvp_known_answer(lab: LabSession, name: str) -> None:
    kat = pqc.load_kat(KAT_DIR / name)
    exp_pub, exp_priv = pqc.kat_expected(kat)
    got_pub, got_priv = pqc.run_kat(lab, kat)
    assert got_pub == exp_pub, f"{kat['algorithm']} tcId {kat['tcId']}: public key differs"
    assert got_priv == exp_priv, f"{kat['algorithm']} tcId {kat['tcId']}: private key differs"


# ------------------------------------------------------------------ sizes vs FIPS tables


def test_sizes_from_real_outputs_match_the_standards(lab: LabSession) -> None:
    measured: dict[str, dict[str, int]] = {}
    kem = pqc.keygen(lab, pqc.KEM, "sz-kem")
    pub, priv = pqc.components(lab, kem)
    ct, ss = pqc.encapsulate(lab, kem, "sz")
    measured[pqc.KEM] = {
        "public_key": len(pub),
        "private_key": len(priv),
        "ciphertext": len(ct.read_bytes()),
        "shared_secret": len(ss.read_bytes()),
    }
    for alg in pqc.SIGNATURES:
        keys = pqc.keygen(lab, alg, f"sz-{alg}")
        pub, priv = pqc.components(lab, keys)
        sig = pqc.sign(lab, keys, _message(lab, f"sz-{alg}.bin"), f"sz-{alg}")
        measured[alg] = {"public_key": len(pub), "private_key": len(priv),
                         "signature": len(sig.read_bytes())}  # fmt: skip
    assert measured == pqc.EXPECTED_SIZES


def test_private_keys_do_not_outlive_the_session() -> None:
    with LabSession() as s:
        pqc.keygen(s, pqc.KEM, "ephemeral")
        workdir = s.workdir
        assert "PRIVATE KEY" in (workdir / "ephemeral.pem").read_text(encoding="utf-8")
    assert not workdir.exists()
