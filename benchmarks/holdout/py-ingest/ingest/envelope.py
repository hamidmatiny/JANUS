from __future__ import annotations

import hashlib
from dataclasses import dataclass

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import pss
from cryptography.hazmat.primitives import hashes as H
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(frozen=True)
class CryptoSettings:
    rsa_bits: int = 2048
    curve: str = "P-384"


class Envelope:
    """Envelope encryption for ingested batches."""

    def __init__(self, settings: CryptoSettings | None = None) -> None:
        self._settings = settings or CryptoSettings()

    def keypair(self):
        return RSA.generate(self._settings.rsa_bits)

    def signing_key(self):
        return ECC.generate(curve=self._settings.curve)

    def wrap(self, public_key, data: bytes) -> bytes:
        return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(data)

    def seal(self, key: bytes, data: bytes):
        cipher = AES.new(key, AES.MODE_GCM)
        return cipher.nonce, *cipher.encrypt_and_digest(data)

    def legacy_seal(self, data: bytes) -> bytes:
        return AES.new(b"0123456789abcdef", AES.MODE_ECB).encrypt(data)

    def sign(self, private_key, data: bytes) -> bytes:
        return pss.new(private_key).sign(SHA1.new(data))

    def derive(self, secret: bytes) -> bytes:
        return HKDF(algorithm=H.SHA512(), length=32, salt=None, info=b"ingest").derive(secret)


def checksum(blob: bytes) -> str:
    return hashlib.new("sha3_256", blob).hexdigest()
