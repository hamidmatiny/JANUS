"""Fixture: planted crypto usage. Each expected finding carries an `expect:` marker."""

import hashlib
import hmac
import os
import ssl

import oqs
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA as PyCryptoRSA
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BITS = 3072


def keys():
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # expect: rsa:1024
    strong = rsa.generate_private_key(65537, KEY_BITS)  # expect: rsa:3072
    curve = ec.generate_private_key(ec.SECP384R1())  # expect: ec:384
    sig = ec.ECDSA(hashes.SHA256())  # expect: ecdsa, sha256
    ed = ed25519.Ed25519PrivateKey.generate()  # expect: eddsa
    xk = x25519.X25519PrivateKey.generate()  # expect: xdh
    legacy = PyCryptoRSA.generate(2048)  # expect: rsa:2048
    return weak, strong, curve, sig, ed, xk, legacy


def symmetric():
    key = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(os.urandom(16)))  # expect: aes:128
    aead_key = AESGCM.generate_key(bit_length=256)  # expect: aes:256
    gcm = AESGCM(aead_key)  # expect: aes:256
    old = AES.new(os.urandom(24), AES.MODE_CBC)  # expect: aes:192
    return cipher, gcm, old


def hashing(data):
    a = hashlib.md5(data).hexdigest()  # expect: md5
    b = hashlib.sha1(data)  # expect: sha1
    c = hashlib.new("sha256", data)  # expect: sha256
    d = hmac.new(b"k", data, hashlib.sha1)  # expect: sha1
    e = hashlib.sha3_512(data)  # expect: sha3-512
    return a, b, c, d, e


def pqc():
    kem = oqs.KeyEncapsulation("ML-KEM-768")  # expect: ml-kem
    sig = oqs.Signature("ML-DSA-87")  # expect: ml-dsa
    return kem, sig


def tls():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: tls1.0
