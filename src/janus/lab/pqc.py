"""ML-KEM / ML-DSA / SLH-DSA operations through the pinned OpenSSL CLI (ADR-0015)."""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from janus.lab.session import LabError, LabSession

KEM = "ML-KEM-1024"
SIGNATURES = ("ML-DSA-87", "SLH-DSA-SHA2-256s")
_HEX = re.compile(r"^[0-9A-Fa-f]+$")
_LABEL = re.compile(r"^([a-z]+):\s*$")

# Expected sizes in bytes, transcribed from the standards (ADR-0015 cites the PDFs by SHA-256).
EXPECTED_SIZES: dict[str, dict[str, int]] = {
    # FIPS 203, Table 3 "Sizes (in bytes) of keys and ciphertexts of ML-KEM" (PDF p. 48)
    "ML-KEM-1024": {
        "public_key": 1568,
        "private_key": 3168,
        "ciphertext": 1568,
        "shared_secret": 32,
    },
    # FIPS 204, Table 2 "Sizes (in bytes) of keys and signatures of ML-DSA" (PDF p. 26)
    "ML-DSA-87": {"public_key": 2592, "private_key": 4896, "signature": 4627},
    # FIPS 205, Table 2 "SLH-DSA parameter sets" (PDF p. 53): n = 32, pk bytes 64, sig 29 792;
    # private key 4n bytes, Section 3.1 (PDF p. 19)
    "SLH-DSA-SHA2-256s": {"public_key": 64, "private_key": 128, "signature": 29792},
}
_PUB = {"ML-KEM-1024": "ek", "ML-DSA-87": "pub", "SLH-DSA-SHA2-256s": "pub"}
_PRIV = {"ML-KEM-1024": "dk", "ML-DSA-87": "priv", "SLH-DSA-SHA2-256s": "priv"}


def parse_components(text: str) -> dict[str, bytes]:
    """Raw key components from `openssl pkey -text` (label line, then aa:bb:.. hex lines)."""
    out: dict[str, bytes] = {}
    label: str | None = None
    for line in text.splitlines():
        m = _LABEL.match(line.strip())
        if m:
            label = m.group(1)
            out[label] = b""
            continue
        hexpart = line.strip().replace(":", "")
        if label is not None and line.startswith(" ") and hexpart and _HEX.match(hexpart):
            out[label] += bytes.fromhex(hexpart)
        elif line and not line.startswith(" "):
            label = None
    return {k: v for k, v in out.items() if v}


def tamper(path: Path, offset: int = 0) -> None:
    """Flip one bit in ``path`` and prove the bytes changed (a no-op tamper must not pass)."""
    data = bytearray(path.read_bytes())
    before = bytes(data)
    data[offset % len(data)] ^= 0x01
    path.write_bytes(bytes(data))
    if path.read_bytes() == before:
        raise LabError(f"tamper of {path.name} did not change it")


@dataclass
class Keys:
    algorithm: str
    private: str  # file name in the session workdir
    public: str


def keygen(s: LabSession, algorithm: str, name: str, seed_hex: str | None = None) -> Keys:
    argv = ["openssl", "genpkey", "-algorithm", algorithm, "-out", f"{name}.pem"]
    if seed_hex is not None:
        if not _HEX.match(seed_hex):
            raise LabError("seed must be hex")
        argv += ["-pkeyopt", f"hexseed:{seed_hex}"]
    s.run(argv)
    s.run(["openssl", "pkey", "-in", f"{name}.pem", "-pubout", "-out", f"{name}.pub.pem"])
    return Keys(algorithm, f"{name}.pem", f"{name}.pub.pem")


def components(s: LabSession, keys: Keys) -> tuple[bytes, bytes]:
    """(raw public key, raw private key) from the real OpenSSL output."""
    comp = parse_components(s.run(["openssl", "pkey", "-in", keys.private, "-text", "-noout"]))
    return comp[_PUB[keys.algorithm]], comp[_PRIV[keys.algorithm]]


def encapsulate(s: LabSession, keys: Keys, name: str) -> tuple[Path, Path]:
    s.run(["openssl", "pkeyutl", "-encap", "-pubin", "-inkey", keys.public,
           "-out", f"{name}.ct", "-secret", f"{name}.ss"])  # fmt: skip
    return s.path(f"{name}.ct"), s.path(f"{name}.ss")


def decapsulate(s: LabSession, keys: Keys, ct: Path, name: str) -> bytes:
    s.run(["openssl", "pkeyutl", "-decap", "-inkey", keys.private, "-in", ct.name,
           "-secret", f"{name}.ss"])  # fmt: skip
    return s.path(f"{name}.ss").read_bytes()


def sign(s: LabSession, keys: Keys, msg: Path, name: str) -> Path:
    s.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", keys.private, "-in", msg.name,
           "-out", f"{name}.sig"])  # fmt: skip
    return s.path(f"{name}.sig")


def verify(s: LabSession, keys: Keys, msg: Path, sig: Path) -> bool:
    return s.ok(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", keys.public,
                 "-in", msg.name, "-sigfile", sig.name])  # fmt: skip


# ------------------------------------------------------------------ known-answer tests


def load_kat(path: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return doc


def kat_seed(kat: dict[str, Any]) -> str:
    """OpenSSL hexseed for the vector: d||z (FIPS 203), xi (FIPS 204), SK.seed||SK.prf||PK.seed
    (FIPS 205 Algorithm 18 order)."""
    i = kat["inputs"]
    order = {"ML-KEM-1024": ("d", "z"), "ML-DSA-87": ("seed",),
             "SLH-DSA-SHA2-256s": ("skSeed", "skPrf", "pkSeed")}[kat["algorithm"]]  # fmt: skip
    return "".join(i[k] for k in order)


def kat_expected(kat: dict[str, Any]) -> tuple[bytes, bytes]:
    e = kat["expected"]
    pub, priv = ("ek", "dk") if kat["algorithm"] == "ML-KEM-1024" else ("pk", "sk")
    return bytes.fromhex(e[pub]), bytes.fromhex(e[priv])


def run_kat(s: LabSession, kat: dict[str, Any]) -> tuple[bytes, bytes]:
    """Generate the vector's key with OpenSSL; return its (public, private) raw bytes."""
    keys = keygen(s, kat["algorithm"], f"kat-{kat['tcId']}", kat_seed(kat))
    return components(s, keys)
