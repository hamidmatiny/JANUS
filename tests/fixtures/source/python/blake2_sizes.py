# Fixture: BLAKE2 output size (digest_size in bytes, digest_bits in bits) drives the risk class.
import hashlib

from Crypto.Hash import BLAKE2b
from cryptography.hazmat.primitives import hashes

a = hashlib.blake2b(b"x", digest_size=32)  # expect: blake2b
b = hashlib.blake2b(b"x")  # expect: blake2b
c = hashlib.blake2b(b"x", digest_size=48)  # expect: blake2b
d = hashlib.blake2s(b"x", digest_size=16)  # expect: blake2s
e = hashes.BLAKE2b(64)  # expect: blake2b
f = BLAKE2b.new(digest_bits=160)  # expect: blake2b
