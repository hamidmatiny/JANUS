"""Certificate and key detector: X.509 (PEM/DER), CSRs, PKCS#8/PKCS#1/SEC1 keys, PKCS#12,
DH parameters, OpenSSH private keys and SSH public keys / authorized_keys.

Defensive rules (ADR-0005): JANUS never tries a password, never decrypts, and never copies key
material into evidence. Encrypted keys and stores are reported from unencrypted metadata
only (PEM label, DEK-Info cipher, OpenSSH header).
"""

import base64
import re
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.utils import CryptographyDeprecationWarning

with warnings.catch_warnings():
    # Detecting finite-field DH is the point; cryptography warns that FFDH is deprecated.
    warnings.simplefilter("ignore", CryptographyDeprecationWarning)
    from cryptography.hazmat.primitives.asymmetric import (
        dh,
        dsa,
        ec,
        ed448,
        ed25519,
        rsa,
        x448,
        x25519,
    )
    from cryptography.hazmat.primitives.serialization import (
        load_der_private_key,
        load_der_public_key,
        load_pem_parameters,
        load_pem_private_key,
        load_pem_public_key,
        load_ssh_public_key,
        pkcs12,
    )

from janus.core.models import AssetKind, CryptoAsset, CryptoAssetType, Location, Primitive
from janus.detectors.base import MAX_TEXT_BYTES, Detector, Observation, line_of
from janus.detectors.names import ssh_algorithm

# isinstance checks against cryptography's DSA/DH classes also emit FFDH/DSA deprecation
# warnings; detecting those legacy algorithms is exactly this module's job.
warnings.filterwarnings(
    "ignore", category=CryptographyDeprecationWarning, module=r"janus\.detectors\.certs\."
)

_EXTENSIONS = frozenset(
    {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".csr", ".req", ".cert"}
)
_SSH_NAMES = re.compile(
    r"^(?:id_(?:rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk)(?:\.pub)?|authorized_keys2?"
    r"|ssh_host_\w+_key(?:\.pub)?)$"
)
_SNIFF_LIMIT = 64 * 1024
_PEM_BLOCK = re.compile(
    rb"-----BEGIN (?P<label>[A-Z0-9 #]+)-----(?P<body>.*?)-----END (?P=label)-----", re.DOTALL
)
_SSH_PUB = re.compile(
    r"(?:^|\s)(?P<type>(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+|sk-[\w@.\-]+)"
    r"(?:-cert-v01@openssh\.com)?)\s+(?P<b64>AAAA[0-9A-Za-z+/=]+)"
)

# signature algorithm OID -> (signature algorithm, hash or None)
_SIG_OIDS: dict[str, tuple[str, str | None]] = {
    "1.2.840.113549.1.1.2": ("RSA", "MD2"),
    "1.2.840.113549.1.1.4": ("RSA", "MD5"),
    "1.2.840.113549.1.1.5": ("RSA", "SHA-1"),
    "1.2.840.113549.1.1.14": ("RSA", "SHA-224"),
    "1.2.840.113549.1.1.11": ("RSA", "SHA-256"),
    "1.2.840.113549.1.1.12": ("RSA", "SHA-384"),
    "1.2.840.113549.1.1.13": ("RSA", "SHA-512"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", None),
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"),
    "1.2.840.10045.4.3.1": ("ECDSA", "SHA-224"),
    "1.2.840.10045.4.3.2": ("ECDSA", "SHA-256"),
    "1.2.840.10045.4.3.3": ("ECDSA", "SHA-384"),
    "1.2.840.10045.4.3.4": ("ECDSA", "SHA-512"),
    "1.2.840.10040.4.3": ("DSA", "SHA-1"),
    "2.16.840.1.101.3.4.3.1": ("DSA", "SHA-224"),
    "2.16.840.1.101.3.4.3.2": ("DSA", "SHA-256"),
    "1.3.101.112": ("Ed25519", None),
    "1.3.101.113": ("Ed448", None),
    "1.2.156.10197.1.501": ("SM2", "SM3"),
}
_PQC_SIG_PREFIX = "2.16.840.1.101.3.4.3."  # ML-DSA (.17-.19) and SLH-DSA (.20-.31)


def _key_asset(
    key: object, asset_type: CryptoAssetType, props: dict[str, str]
) -> CryptoAsset | None:
    """Describe a public/private key object without touching its secret material."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return CryptoAsset(
            name="RSA",
            key_size=key.key_size,
            asset_type=asset_type,
            primitive=Primitive.PKE,
            properties=props,
        )
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return CryptoAsset(
            name=key.curve.name,
            key_size=key.curve.key_size,
            curve=key.curve.name,
            asset_type=asset_type,
            properties=props,
        )
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return CryptoAsset(
            name="DSA",
            key_size=key.key_size,
            asset_type=asset_type,
            primitive=Primitive.SIGNATURE,
            properties=props,
        )
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey, dh.DHParameters)):
        size = (
            key.parameter_numbers().p.bit_length()
            if isinstance(key, dh.DHParameters)
            else key.key_size
        )
        return CryptoAsset(
            name="DH",
            key_size=size,
            asset_type=asset_type,
            primitive=Primitive.KEY_AGREE,
            properties=props,
        )
    simple: dict[type, tuple[str, Primitive]] = {
        ed25519.Ed25519PublicKey: ("Ed25519", Primitive.SIGNATURE),
        ed25519.Ed25519PrivateKey: ("Ed25519", Primitive.SIGNATURE),
        ed448.Ed448PublicKey: ("Ed448", Primitive.SIGNATURE),
        ed448.Ed448PrivateKey: ("Ed448", Primitive.SIGNATURE),
        x25519.X25519PublicKey: ("X25519", Primitive.KEY_AGREE),
        x25519.X25519PrivateKey: ("X25519", Primitive.KEY_AGREE),
        x448.X448PublicKey: ("X448", Primitive.KEY_AGREE),
        x448.X448PrivateKey: ("X448", Primitive.KEY_AGREE),
    }
    for cls, (name, prim) in simple.items():
        if isinstance(key, cls):
            return CryptoAsset(name=name, asset_type=asset_type, primitive=prim, properties=props)
    return None


def _load_private_pem(data: bytes) -> object:
    return load_pem_private_key(data, password=None)


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    value = attrs[0].value if attrs else name.rfc4514_string()
    return value if isinstance(value, str) else value.decode(errors="replace")


class CertificateDetector(Detector):
    """Certificates, keys and key stores."""

    name = "certs"
    asset_kind = AssetKind.CERTIFICATE_STORE

    def accepts(self, path: Path) -> bool:
        if path.suffix.lower() in _EXTENSIONS or _SSH_NAMES.match(path.name):
            return path.stat().st_size <= MAX_TEXT_BYTES
        if path.suffix == "" and path.stat().st_size <= _SNIFF_LIMIT:
            head = path.read_bytes()[:_SNIFF_LIMIT]
            return b"-----BEGIN " in head or _SSH_PUB.search(head.decode("latin-1")) is not None
        return False

    def detect(self, path: Path, rel: str) -> Iterator[Observation]:
        data = path.read_bytes()
        if b"-----BEGIN " in data:
            yield from self._pem(data, rel)
            return
        text = data.decode("latin-1")
        if _SSH_PUB.search(text):
            yield from self._ssh_public(text, rel)
            return
        suffix = path.suffix.lower()
        if suffix in (".p12", ".pfx"):
            yield from self._pkcs12(data, rel)
        elif suffix in (".der", ".cer", ".crt", ".key", ".csr", ".req", ".cert"):
            yield from self._der(data, rel)

    # ------------------------------------------------------------------ PEM

    def _pem(self, data: bytes, rel: str) -> Iterator[Observation]:
        text = data.decode("latin-1")
        for m in _PEM_BLOCK.finditer(data):
            label = m.group("label").decode()
            block = m.group(0)
            line = line_of(text, m.start())
            loc = Location(path=rel, line=line)
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                try:
                    cert = x509.load_pem_x509_certificate(block.replace(b"TRUSTED ", b""))
                except ValueError:
                    continue
                yield from self._certificate(cert, loc)
            elif label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                try:
                    csr = x509.load_pem_x509_csr(block)
                except ValueError:
                    continue
                yield from self._csr(csr, loc)
            elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
                yield from self._loaded_key(load_pem_public_key, block, loc, label)
            elif label == "DH PARAMETERS":
                yield from self._loaded_key(load_pem_parameters, block, loc, label)
            elif label == "OPENSSH PRIVATE KEY":
                yield from self._openssh_private(m.group("body"), loc)
            elif label.endswith("PRIVATE KEY"):
                yield from self._private_pem(label, block, loc)

    def _private_pem(self, label: str, block: bytes, loc: Location) -> Iterator[Observation]:
        dek = re.search(rb"DEK-Info:\s*([A-Za-z0-9\-]+)", block)
        if dek is not None:
            yield Observation(
                crypto=CryptoAsset(
                    name=dek.group(1).decode(),
                    primitive=Primitive.BLOCK_CIPHER,
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                    properties={"role": "private-key-encryption"},
                ),
                location=loc,
                evidence=f"legacy encrypted PEM ({label}) DEK-Info cipher",
            )
        if label == "ENCRYPTED PRIVATE KEY" or dek is not None:
            fallback = re.match(r"^(RSA|EC|DSA) PRIVATE KEY$", label)
            name = {"EC": "EC"}.get(fallback.group(1), fallback.group(1)) if fallback else None
            yield Observation(
                crypto=CryptoAsset(
                    name=name or "encrypted private key (PKCS#8)",
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                    properties={"encrypted": "true"},
                ),
                location=loc,
                evidence=f"{label} (encrypted; not decrypted)",
                confidence=0.6,
            )
            return
        yield from self._loaded_key(_load_private_pem, block, loc, label, private=True)

    def _loaded_key(
        self,
        loader: Callable[[bytes], object],
        data: bytes,
        loc: Location,
        label: str,
        *,
        private: bool = False,
    ) -> Iterator[Observation]:
        try:
            key = loader(data)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            yield Observation(
                crypto=CryptoAsset(name=label, asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL),
                location=loc,
                evidence=f"{label} (unsupported or unparseable key type)",
                confidence=0.5,
            )
            return
        props = {"pem_label": label, "private": str(private).lower()}
        asset = _key_asset(key, CryptoAssetType.RELATED_CRYPTO_MATERIAL, props)
        if asset is not None:
            yield Observation(crypto=asset, location=loc, evidence=f"{label}")

    def _openssh_private(self, body: bytes, loc: Location) -> Iterator[Observation]:
        """Read the unencrypted OpenSSH header: cipher name and embedded public key."""
        try:
            raw = base64.b64decode(b"".join(body.split()))
        except ValueError:
            return
        magic = b"openssh-key-v1\x00"
        if not raw.startswith(magic):
            return
        off = len(magic)

        def take() -> bytes:
            nonlocal off
            n = int.from_bytes(raw[off : off + 4], "big")
            off += 4
            v = raw[off : off + n]
            off += n
            return v

        cipher, _kdf, _kdfopts = take().decode(), take(), take()
        off += 4  # number of keys
        pub = take()
        type_len = int.from_bytes(pub[:4], "big")
        key_type = pub[4 : 4 + type_len].decode(errors="replace")
        try:
            key = load_ssh_public_key(f"{key_type} {base64.b64encode(pub).decode()}".encode())
            asset = _key_asset(
                key,
                CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                {"format": "openssh-private", "encrypted": str(cipher != "none").lower()},
            )
        except (ValueError, UnsupportedAlgorithm):
            asset = None
        if asset is None:
            part = ssh_algorithm(key_type, Primitive.SIGNATURE)
            asset = CryptoAsset(name=part.name, asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL)
        yield Observation(crypto=asset, location=loc, evidence=f"OpenSSH private key ({key_type})")
        if cipher != "none":
            yield Observation(
                crypto=CryptoAsset(
                    name=ssh_algorithm(cipher, Primitive.BLOCK_CIPHER).name,
                    primitive=Primitive.BLOCK_CIPHER,
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                    properties={"role": "private-key-encryption"},
                ),
                location=loc,
                evidence=f"OpenSSH private key encrypted with {cipher}",
            )

    # ------------------------------------------------------------------ X.509

    def _certificate(self, cert: x509.Certificate, loc: Location) -> Iterator[Observation]:
        props = {
            "subject": _cn(cert.subject),
            "issuer": _cn(cert.issuer),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "serial": format(cert.serial_number, "x"),
        }
        ev = f"certificate CN={props['subject']} expires {props['not_after'][:10]}"
        yield from self._subject_key(cert, loc, props, ev, CryptoAssetType.CERTIFICATE)
        sig_hash: str | None = None
        try:
            h = cert.signature_hash_algorithm
            sig_hash = h.name if h is not None else None
        except UnsupportedAlgorithm:
            sig_hash = None
        yield from self._signature(cert.signature_algorithm_oid, sig_hash, loc, ev)

    def _csr(self, csr: x509.CertificateSigningRequest, loc: Location) -> Iterator[Observation]:
        ev = f"certificate request CN={_cn(csr.subject)}"
        yield from self._subject_key(
            csr, loc, {"subject": _cn(csr.subject)}, ev, CryptoAssetType.RELATED_CRYPTO_MATERIAL
        )
        try:
            h = csr.signature_hash_algorithm
            sig_hash = h.name if h is not None else None
        except UnsupportedAlgorithm:
            sig_hash = None
        yield from self._signature(csr.signature_algorithm_oid, sig_hash, loc, ev)

    def _subject_key(
        self,
        obj: x509.Certificate | x509.CertificateSigningRequest,
        loc: Location,
        props: dict[str, str],
        ev: str,
        asset_type: CryptoAssetType,
    ) -> Iterator[Observation]:
        asset: CryptoAsset | None = None
        try:
            asset = _key_asset(obj.public_key(), asset_type, props)
        except (UnsupportedAlgorithm, ValueError):
            asset = None
        if asset is None and isinstance(obj, x509.Certificate):
            oid = obj.public_key_algorithm_oid
            asset = CryptoAsset(
                name=getattr(oid, "_name", None) or oid.dotted_string,
                oid=oid.dotted_string,
                asset_type=asset_type,
                properties=props,
            )
        if asset is not None:
            yield Observation(crypto=asset, location=loc, evidence=ev)

    def _signature(
        self, oid: x509.ObjectIdentifier, sig_hash: str | None, loc: Location, ev: str
    ) -> Iterator[Observation]:
        dotted = oid.dotted_string
        sig, hash_name = _SIG_OIDS.get(dotted, (None, None))
        hash_name = hash_name or sig_hash
        if sig is None:
            name = getattr(oid, "_name", None) or dotted
            pqc = dotted.startswith(_PQC_SIG_PREFIX)
            yield Observation(
                crypto=CryptoAsset(name=name, oid=dotted, primitive=Primitive.SIGNATURE),
                location=loc,
                evidence=f"{ev}; signature {name}",
                confidence=1.0 if pqc else 0.7,
            )
            return
        sig_oid = dotted if sig in ("Ed25519", "Ed448") else None
        yield Observation(
            crypto=CryptoAsset(name=sig, oid=sig_oid, primitive=Primitive.SIGNATURE),
            location=loc,
            evidence=f"{ev}; signature {sig}",
        )
        if hash_name:
            yield Observation(
                crypto=CryptoAsset(
                    name=hash_name, primitive=Primitive.HASH, properties={"role": "signature-hash"}
                ),
                location=loc,
                evidence=f"{ev}; signature hash {hash_name}",
            )

    # ------------------------------------------------------------------ SSH public keys

    def _ssh_public(self, text: str, rel: str) -> Iterator[Observation]:
        for i, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            m = _SSH_PUB.search(line)
            if m is None:
                continue
            key_type, b64 = m.group("type"), m.group("b64")
            loc = Location(path=rel, line=i)
            asset: CryptoAsset | None = None
            try:
                key = load_ssh_public_key(f"{key_type} {b64}".encode())
                asset = _key_asset(
                    key,
                    CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                    {"format": "ssh-public", "ssh_type": key_type},
                )
            except (ValueError, UnsupportedAlgorithm):
                asset = None
            if asset is None:
                part = ssh_algorithm(key_type, Primitive.SIGNATURE)
                asset = CryptoAsset(
                    name=part.name,
                    primitive=Primitive.SIGNATURE,
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                )
            yield Observation(crypto=asset, location=loc, evidence=f"SSH public key {key_type}")

    # ------------------------------------------------------------------ binary formats

    def _pkcs12(self, data: bytes, rel: str) -> Iterator[Observation]:
        loc = Location(path=rel)
        try:
            key, cert, extra = pkcs12.load_key_and_certificates(data, None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            yield Observation(
                crypto=CryptoAsset(
                    name="PKCS#12 key store (password-protected)",
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                ),
                location=loc,
                evidence="PKCS#12 store is password-protected; contents not inspected",
                confidence=0.5,
            )
            return
        if key is not None:
            asset = _key_asset(key, CryptoAssetType.RELATED_CRYPTO_MATERIAL, {"store": "pkcs12"})
            if asset is not None:
                yield Observation(crypto=asset, location=loc, evidence="PKCS#12 private key")
        for c in [cert, *extra]:
            if c is not None:
                yield from self._certificate(c, loc)

    def _der(self, data: bytes, rel: str) -> Iterator[Observation]:
        loc = Location(path=rel)
        try:
            yield from self._certificate(x509.load_der_x509_certificate(data), loc)
            return
        except ValueError:
            pass
        try:
            yield from self._csr(x509.load_der_x509_csr(data), loc)
            return
        except ValueError:
            pass
        for loader, label, private in (
            (lambda: load_der_public_key(data), "DER PUBLIC KEY", False),
            (lambda: load_der_private_key(data, password=None), "DER PRIVATE KEY", True),
        ):
            try:
                key = loader()
            except (ValueError, TypeError, UnsupportedAlgorithm):
                continue
            asset = _key_asset(
                key,
                CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                {"format": label, "private": str(private).lower()},
            )
            if asset is not None:
                yield Observation(crypto=asset, location=loc, evidence=label)
            return
