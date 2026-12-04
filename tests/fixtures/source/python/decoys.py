"""Decoy file: mentions algorithms everywhere but performs no cryptography.

RSA, AES-128, MD5, SHA-1, ECDSA and ML-KEM-768 appear in this docstring only.
hashlib.md5(b"x") and rsa.generate_private_key(key_size=1024) are just text here.
"""

# rsa.generate_private_key(public_exponent=65537, key_size=1024)  <- commented out
aes_count = 3
rsa_label = "RSA-2048 key"
md5sum_hint = "use hashlib.md5"


def md5(data):  # a local function that happens to share a name
    return len(data)


def sha256(x):
    return x


class Helper:
    def generate_private_key(self, key_size):
        return key_size


class Cipher:
    def get_instance(self, name):
        return name


rsa = Helper()
weak = rsa.generate_private_key(key_size=1024)
result = md5(b"abc")
other = sha256("AES/CBC/PKCS5Padding")
fake = Cipher().get_instance("DES")
print(f"Using {rsa_label} with AES and {aes_count} keys")
config = {"algorithm": "SHA1", "keySize": 1024}
