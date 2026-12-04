"""Cryptographic helpers used by the billing service."""

import hashlib as hl
import hmac
import os

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SIGNING_KEY_BITS = 3072
PSS_HASH = hashes.SHA256()


def new_rsa_key(bits: int):
    return _rsa.generate_private_key(public_exponent=65537, key_size=bits)


def service_signing_key():
    return _rsa.generate_private_key(public_exponent=65537, key_size=SIGNING_KEY_BITS)


def archive_key():
    return new_rsa_key(4096)


def device_key():
    return ec.generate_private_key(ec.SECP256R1())


def sign_invoice(key, payload: bytes) -> bytes:
    pss = padding.PSS(mgf=padding.MGF1(PSS_HASH), salt_length=32)
    return key.sign(payload, pss, PSS_HASH)


def seal_record(plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return key, nonce, AESGCM(key).encrypt(nonce, plaintext, None)


def seal_stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, data, None)


def token_cipher(secret: bytes) -> Fernet:
    return Fernet(secret)


def derive_password_key(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=salt, iterations=100_000)
    return kdf.derive(password)


def webhook_signature(secret: bytes, body: bytes) -> str:
    return hmac.new(secret, body, hl.sha256).hexdigest()


def etag(body: bytes) -> str:
    return hl.md5(body, usedforsecurity=False).hexdigest()


def cache_key(parts: list[str]) -> str:
    return hl.blake2b("|".join(parts).encode(), digest_size=32).hexdigest()
