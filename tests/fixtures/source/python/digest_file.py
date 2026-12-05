# Fixture: hashlib.file_digest. Each expected finding carries an `expect:` marker.
import hashlib


def fingerprint(fh):
    return hashlib.file_digest(fh, "sha3_384").hexdigest()  # expect: sha3-384
