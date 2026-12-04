# Fixture: hashes passed to pyca/cryptography HMAC / KDF constructors take the mac / kdf usage.
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def derive(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=salt, iterations=600_000)  # expect: sha1
    return kdf.derive(password)


def expand(secret: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, b"ctx").derive(secret)  # expect: sha256


def tag(key: bytes, msg: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA1())  # expect: sha1
    h.update(msg)
    return h.finalize()


def digest(msg: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA1())  # expect: sha1
    h.update(msg)
    return h.finalize()
