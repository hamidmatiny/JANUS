"""Binary (ELF) detector tests on synthetic ELF files (ADR-0008)."""

import math
import struct
from pathlib import Path

import pytest
from pydantic import ValidationError

from janus.core.classifier import default_classifier
from janus.core.models import QuantumRisk
from janus.detectors.base import PartialDetection
from janus.detectors.binary import BinaryAnalyzer, BinaryDetector
from janus.detectors.binary.elf import ElfParseError, parse_elf
from janus.detectors.binary.signatures import (
    LibraryCatalog,
    Signature,
    SignatureSet,
    load_library_catalog,
    load_signatures,
)
from janus.engine import scan
from tests.elf_builder import make_elf

SIGS = {s.id: s for s in load_signatures().signatures}


def _obs(data: bytes) -> list[tuple[str, str, int | None]]:
    return sorted(
        (o.crypto.properties["evidence_kind"], o.crypto.name, o.crypto.key_size)
        for o in BinaryAnalyzer().observe(data, "bin/x")
    )


# ------------------------------------------------------------------ evidence kinds


def test_dynamic_binary_linked_and_imported() -> None:
    data = make_elf(
        needed=("libcrypto.so.3", "libc.so.6"),
        imported=("EVP_aes_256_gcm", "EVP_sha256", "EVP_md5", "printf", "crypto_sign_detached"),
    )
    assert _obs(data) == [
        ("imported-api", "aes_256_gcm", None),
        ("imported-api", "md5", None),
        ("imported-api", "sha256", None),
        ("linked-library", "libcrypto.so.3", None),
    ]  # crypto_sign_detached is gated out: libsodium is not linked


def test_library_gate_opens_when_linked() -> None:
    data = make_elf(needed=("libsodium.so.23",), imported=("crypto_sign_detached",
                    "crypto_sign_keypair", "crypto_box_easy"))  # fmt: skip
    obs = BinaryAnalyzer().observe(data, "x")
    ed = [o for o in obs if o.crypto.name == "Ed25519"]
    assert len(ed) == 1  # grouped per algorithm
    assert ed[0].crypto.properties["symbols"] == "crypto_sign_detached,crypto_sign_keypair"
    assert {o.crypto.name for o in obs} == {"libsodium.so.23", "Ed25519", "X25519"}


def test_static_symbols_need_a_library_banner() -> None:
    banner = b"\x00OpenSSL 3.0.15 3 Sep 2024\x00"
    with_banner = make_elf(defined=("EVP_sha1", "main"), rodata=banner)
    assert _obs(with_banner) == [("static-symbol", "sha1", None), ("string", "OpenSSL", None)]
    [s] = [o for o in BinaryAnalyzer().observe(with_banner, "x") if o.crypto.name == "OpenSSL"]
    assert s.crypto.library_version == "3.0.15"
    # a program's own function called MD5 is not OpenSSL's MD5
    assert _obs(make_elf(defined=("MD5", "main"))) == []


def test_constants_mean_implementation_present() -> None:
    sha256 = SIGS["sha256-k"].patterns
    rodata = (
        SIGS["aes-sbox"].patterns[0]
        + b"\x00" * 7
        + next(p for p in sha256 if p.startswith(b"\x98\x2f\x8a\x42"))  # little-endian
        + struct.pack(">4Q", *SIGS["sha512-k"].values)  # big-endian
        + b"".join(v.to_bytes(8, "little") for v in reversed(SIGS["p256-prime"].values))
        + b"expand 32-byte k"
    )
    obs = BinaryAnalyzer().observe(make_elf(rodata=rodata), "fw/app")
    kinds = {o.crypto.properties["evidence_kind"] for o in obs}
    assert kinds == {"constant"}
    clf = default_classifier()
    got = {o.crypto.name: clf.classify_asset(o.crypto).quantum_risk for o in obs}
    assert got == {
        "AES": QuantumRisk.UNKNOWN,  # no key size from a table: needs review, never guessed
        "SHA-256": QuantumRisk.QUANTUM_WEAKENED,
        "SHA-512": QuantumRisk.PQC_SAFE,
        "P-256": QuantumRisk.QUANTUM_VULNERABLE,
        "ChaCha20": QuantumRisk.PQC_SAFE,
    }
    assert all(o.confidence == 0.5 for o in obs)
    assert all(o.location.byte_offset is not None for o in obs)


def test_one_constant_finding_per_algorithm() -> None:
    rodata = SIGS["aes-sbox"].patterns[0] + SIGS["aes-inv-sbox"].patterns[0]
    [aes] = BinaryAnalyzer().observe(make_elf(rodata=rodata), "x")
    assert aes.crypto.properties["signatures"] == "aes-inv-sbox,aes-sbox"


def test_linked_library_is_not_an_algorithm() -> None:
    [lib] = BinaryAnalyzer().observe(make_elf(needed=("libssl.so.3",)), "x")
    c = default_classifier().classify_asset(lib.crypto)
    assert (c.rule_id, c.quantum_risk) == (None, QuantumRisk.UNKNOWN)
    assert lib.crypto.library == "OpenSSL"


def test_malformed_elf_is_partial_not_fatal(tmp_path: Path) -> None:
    junk = b"\x7fELF" + b"\xff" * 60 + SIGS["md5-t"].patterns[0]
    with pytest.raises(PartialDetection) as exc:
        BinaryAnalyzer().observe(junk, "x")
    assert "malformed ELF" in str(exc.value)
    assert [o.crypto.name for o in exc.value.observations] == ["MD5"]
    f = tmp_path / "broken"
    f.write_bytes(junk)
    result = scan(tmp_path)
    assert [e.detector for e in result.errors] == ["binary"]
    assert [x.crypto_asset.name for x in result.findings] == ["MD5"]  # kept despite the error


def test_parse_elf_rejects_non_elf_and_bounds() -> None:
    with pytest.raises(ElfParseError):
        parse_elf(b"not an elf")
    info = parse_elf(make_elf(needed=("libcrypto.so.3",), imported=("EVP_md5",)))
    assert (info.machine, info.elf_class, info.has_symtab) == ("EM_X86_64", 64, False)


def test_detector_accepts_only_elf_under_cap(tmp_path: Path) -> None:
    elf, text = tmp_path / "svc", tmp_path / "notes.txt"
    elf.write_bytes(make_elf(needed=("libcrypto.so.3",)))
    text.write_text("\x7fEL", encoding="utf-8")
    det = BinaryDetector()
    assert det.accepts(elf)
    assert not det.accepts(text)
    assert not BinaryDetector(max_bytes=10).accepts(elf)
    assert [o.crypto.name for o in det.detect(elf, "svc")] == ["libcrypto.so.3"]


# ------------------------------------------------------------------ signature data is correct


def _gf_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
        b >>= 1
    return r


def _aes_sbox() -> list[int]:
    inv = [0] * 256
    for x in range(1, 256):
        inv[x] = next(y for y in range(1, 256) if _gf_mul(x, y) == 1)
    out = []
    for x in range(256):
        b = inv[x]
        s = b
        for i in range(1, 5):
            s ^= ((b << i) | (b >> (8 - i))) & 0xFF
        out.append(s ^ 0x63)
    return out


def _primes(n: int) -> list[int]:
    ps: list[int] = []
    k = 2
    while len(ps) < n:
        if all(k % p for p in ps):
            ps.append(k)
        k += 1
    return ps


def _iroot(n: int, k: int) -> int:
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            return x
        x = y


def _keccak_rc(rounds: int) -> list[int]:
    def rc_bit(t: int) -> int:
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        return r & 1

    out = []
    for i in range(rounds):
        v = 0
        for j in range(7):
            if rc_bit(j + 7 * i):
                v |= 1 << ((1 << j) - 1)
        out.append(v)
    return out


def _pi_hex(digits: int) -> str:
    one = 1 << (4 * (digits + 8))

    def arctan_inv(x: int) -> int:
        total, term, k, sign = 0, one // x, 1, 1
        while term:
            total += sign * (term // k)
            term //= x * x
            k += 2
            sign = -sign
        return total

    pi = 16 * arctan_inv(5) - 4 * arctan_inv(239)
    return format(pi >> 32, "x")[1 : 1 + digits]  # drop the leading "3"


def test_signature_values_match_their_definitions() -> None:
    assert SIGS["aes-sbox"].values == _aes_sbox()[:32]
    inv = [0] * 256
    for i, v in enumerate(_aes_sbox()):
        inv[v] = i
    assert SIGS["aes-inv-sbox"].values == inv[:32]
    ps = _primes(8)
    assert SIGS["sha256-k"].values == [_iroot(p << 96, 3) & 0xFFFFFFFF for p in ps]
    assert SIGS["sha256-h0"].values == [_iroot(p << 64, 2) & 0xFFFFFFFF for p in ps[:4]]
    assert SIGS["sha512-k"].values == [_iroot(p << 192, 3) & (2**64 - 1) for p in ps[:4]]
    assert SIGS["md5-t"].values == [int(abs(math.sin(i)) * 2**32) for i in range(1, 9)]
    assert SIGS["keccak-rc"].values == _keccak_rc(4)
    p256 = 2**256 - 2**224 + 2**192 + 2**96 - 1
    assert SIGS["p256-prime"].values == [(p256 >> (64 * k)) & (2**64 - 1) for k in (3, 2, 1, 0)]
    assert "".join(f"{v:08x}" for v in SIGS["blowfish-p"].values) == _pi_hex(32)
    te0 = SIGS["aes-te0"].values[0]
    s0 = _aes_sbox()[0]
    assert te0 == (_gf_mul(s0, 2) << 24) | (s0 << 16) | (s0 << 8) | _gf_mul(s0, 3)


def test_bundled_signatures_and_catalog_load() -> None:
    sigs = load_signatures()
    assert len(sigs.signatures) >= 12
    assert all(len(p) >= 16 for s in sigs.signatures for p in s.patterns)
    cat = load_library_catalog()
    assert cat.by_soname("libcrypto.so.3") is not None
    assert cat.by_soname("libmbedcrypto.so.16") is not None
    assert cat.by_soname("libcryptsetup.so.12") is None
    clf = default_classifier()
    for s in sigs.signatures:  # every algorithm name is understood by the policy, or UNKNOWN
        clf.classify(s.algorithm)


@pytest.mark.parametrize(
    ("sig", "message"),
    [
        ({"values": [1], "ascii": "x" * 16}, "exactly one"),
        ({"values": [1, 2]}, "needs `word_bits`"),
        ({"values": [256] * 16, "word_bits": 8}, "out of range"),
        ({"ascii": "short"}, ">= 16 bytes"),
    ],
)
def test_invalid_signatures(sig: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Signature.model_validate({"id": "x", "algorithm": "X", "source": "test source", **sig})


def test_duplicate_signature_ids_rejected() -> None:
    s = {"id": "a", "algorithm": "A", "ascii": "0123456789abcdef", "source": "test source"}
    with pytest.raises(ValidationError, match="duplicate"):
        SignatureSet.model_validate({"schema_version": 1, "version": "v", "signatures": [s, s]})


def test_catalog_banner_without_version_group() -> None:
    cat = LibraryCatalog.model_validate(
        {
            "schema_version": 1,
            "version": "v",
            "libraries": [
                {"id": "x", "name": "X", "banners": ["XLIB ready"], "source": "test source"}
            ],
        }
    )
    assert cat.libraries[0].banner(b"..XLIB ready..") == (2, None)
