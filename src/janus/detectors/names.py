"""Decompose composite crypto identifiers into individual algorithm observations.

This module *parses names*. It never decides risk: every name it returns is classified later
by ``janus.core.classifier`` using ``rules/algorithms.yaml``.

Handles:
- signature algorithm names: ``SHA256withRSA``, ``sha256WithRSAEncryption``, ``RSA-SHA256``,
  ``ecdsa-with-SHA384``
- TLS cipher suites in IANA (``TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256``) and OpenSSL
  (``ECDHE-RSA-AES128-GCM-SHA256``) spelling
- OpenSSL cipher strings (``HIGH:!aNULL:ECDHE-RSA-AES256-SHA``)
- SSH algorithm names (``aes256-gcm@openssh.com``, ``hmac-sha2-256-etm@openssh.com``)
"""

import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

import yaml

from janus.core.models import Primitive


@dataclass(frozen=True, slots=True)
class Part:
    """One algorithm extracted from a composite identifier."""

    name: str
    primitive: Primitive


_HASH = r"md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|sha3-?(?:224|256|384|512)"
_SIG_WITH = re.compile(
    rf"^(?P<hash>{_HASH})with(?P<sig>rsa(?:-?pss|andmgf1)?|ecdsa|dsa|sm2|plain-?ecdsa)"
    r"(?:encryption|-pss|-?andmgf1)?$",
    re.IGNORECASE,
)
_SIG_DASH = re.compile(rf"^(?P<sig>rsa(?:-pss)?|ecdsa|dsa)-(?P<hash>{_HASH})$", re.IGNORECASE)
_ECDSA_WITH = re.compile(rf"^ecdsa-with-(?P<hash>{_HASH})$", re.IGNORECASE)


def split_signature_algorithm(name: str) -> list[Part] | None:
    """``SHA256withRSA`` → [RSA (signature), SHA256 (hash)]. ``None`` if not composite."""
    key = name.strip().replace("/", "-").replace("_", "-")
    for rx in (_SIG_WITH, _SIG_DASH, _ECDSA_WITH):
        m = rx.match(key)
        if m:
            sig = m.groupdict().get("sig") or "ecdsa"
            sig = re.sub(r"(?i)^(rsa).*", r"\1", sig)
            sig = re.sub(r"(?i)^plain-?", "", sig)
            return [Part(sig, Primitive.SIGNATURE), Part(m.group("hash"), Primitive.HASH)]
    return None


# --------------------------------------------------------------------------- cipher suites

_AEAD_HINTS = ("GCM", "CCM", "POLY1305")
_IANA_SUITE = re.compile(r"^(?:TLS|SSL)_(?P<kx>.+?)_WITH_(?P<cipher>.+)_(?P<mac>[A-Z0-9]+)$")
_TLS13_SUITE = re.compile(
    r"^TLS_(?P<cipher>AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|AES_128_CCM(?:_8)?)_(?P<mac>SHA\d+)$"
)
_MAC_NAMES = {"SHA": "sha1", "MD5": "md5", "SHA256": "sha256", "SHA384": "sha384"}

_KX_TOKENS = {
    "ECDHE": "ecdhe",
    "EECDH": "ecdhe",
    "ECDH": "ecdh",
    "DHE": "dhe",
    "EDH": "dhe",
    "DH": "dh",
    "ADH": "dh",
    "AECDH": "ecdhe",
    "RSA": "rsa",
    "PSK": None,
    "SRP": None,
    "KRB5": None,
}
_AUTH_TOKENS = {"RSA": "rsa", "ECDSA": "ecdsa", "DSS": "dsa", "ANON": "anull", "NULL": "anull"}
_ANON_KX = {"ADH", "AECDH"}


def _iana_cipher(cipher: str) -> str:
    c = cipher.upper().replace("_CCM_8", "_CCM")
    c = c.replace("3DES_EDE_CBC", "3DES-EDE-CBC").replace("DES40_CBC", "EXPORT-DES40")
    return c.replace("_", "-").lower()


def _openssl_cipher(tokens: list[str]) -> str:
    joined = "-".join(tokens).upper()
    if joined.startswith("DES-CBC3"):
        return "3des-ede-cbc"
    m = re.match(r"^(AES|CAMELLIA|ARIA)(128|256)(?:-(GCM|CCM8?|CBC))?$", joined)
    if m:
        mode = (m.group(3) or "CBC").replace("CCM8", "CCM")
        return f"{m.group(1)}-{m.group(2)}-{mode}".lower()
    return joined.lower()


def split_cipher_suite(suite: str) -> list[Part]:
    """Decompose one TLS cipher suite into key exchange, authentication, cipher and MAC."""
    s = suite.strip().upper()
    if not s:
        return []
    if "EXPORT" in s or s.startswith("EXP-") or s.startswith("EXP1024-"):
        return [Part("export", Primitive.OTHER)]
    if s.startswith("NULL-"):
        return [Part("enull", Primitive.OTHER)]

    m13 = _TLS13_SUITE.match(s)
    if m13:
        return [Part(_iana_cipher(m13.group("cipher")), Primitive.AE)]

    parts: list[Part] = []
    m = _IANA_SUITE.match(s)
    if m:
        kx_tokens = m.group("kx").split("_")
        cipher = _iana_cipher(m.group("cipher"))
        mac = m.group("mac")
    else:
        tokens = s.split("-")
        kx_tokens = []
        while tokens and (tokens[0] in _KX_TOKENS or tokens[0] in _AUTH_TOKENS) and len(tokens) > 1:
            kx_tokens.append(tokens.pop(0))
            if len(kx_tokens) == 2:
                break
        mac = tokens.pop() if len(tokens) > 1 and tokens[-1] in (*_MAC_NAMES, "POLY1305") else ""
        if mac == "POLY1305":
            tokens.append(mac)
            mac = ""
        if not kx_tokens:
            kx_tokens = ["RSA"]  # OpenSSL suites without a kx prefix use static RSA key transport
        cipher = _openssl_cipher(tokens)

    kx = kx_tokens[0] if kx_tokens else ""
    auth = kx_tokens[1] if len(kx_tokens) > 1 else ("RSA" if kx == "RSA" else "")
    if kx in _ANON_KX or auth.upper() == "ANON":
        parts.append(Part("anull", Primitive.OTHER))
    kx_name = _KX_TOKENS.get(kx)
    if kx_name:
        parts.append(Part(kx_name, Primitive.PKE if kx == "RSA" else Primitive.KEY_AGREE))
    static_rsa = kx == "RSA" and auth == "RSA" and len(kx_tokens) == 1
    if auth.upper() in _AUTH_TOKENS and auth.upper() not in {"ANON", "NULL"} and not static_rsa:
        parts.append(Part(_AUTH_TOKENS[auth.upper()], Primitive.SIGNATURE))
    if cipher:
        aead = any(h in cipher.upper() for h in _AEAD_HINTS)
        parts.append(Part(cipher, Primitive.AE if aead else Primitive.BLOCK_CIPHER))
        if mac and not aead and mac in _MAC_NAMES:
            parts.append(Part(_MAC_NAMES[mac], Primitive.MAC))
    return parts


# --------------------------------------------------------------------------- cipher strings

_WEAK_KEYWORDS = {
    "EXPORT": "export",
    "EXP": "export",
    "ENULL": "enull",
    "NULL": "enull",
    "ANULL": "anull",
    "RC4": "rc4",
    "DES": "des",
    "3DES": "3des",
    "MD5": "md5",
    "ADH": "anull",
    "AECDH": "anull",
    "IDEA": "idea",
    "RC2": "rc2",
}


@cache
def _cipher_aliases() -> tuple[dict[str, frozenset[str]], dict[str, dict[str, str]]]:
    """OpenSSL 3.5.9 family keyword -> TLS 1.2 suites (generated, ADR-0022)."""
    path = resources.files("janus.rules").joinpath("openssl_cipher_aliases.yaml")
    doc: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    aliases = {k: frozenset(v) for k, v in doc["aliases"].items()}
    return aliases, doc["suites"]


def _keyword_suites(token: str) -> frozenset[str] | None:
    """Suites selected by a family keyword or ``A+B`` intersection; None if not one."""
    aliases, suites = _cipher_aliases()
    if token in suites:
        return frozenset({token})
    parts = token.split("+")
    if not all(p in aliases for p in parts):
        return None
    out = aliases[parts[0]]
    for p in parts[1:]:
        out = out & aliases[p]
    return out


_ENC = re.compile(r"^(?P<alg>[A-Za-z0-9]+?)(?P<mode>GCM|CCM8|CCM)?\((?P<bits>\d+)\)$")
_KX_PART = {"ECDH": "ecdhe", "ECDHEPSK": "ecdhe", "DH": "dhe", "DHEPSK": "dhe"}
_AU_PART = {"RSA": "rsa", "ECDSA": "ecdsa", "DSS": "dsa"}


def _suite_parts(attrs: dict[str, str]) -> list[Part]:
    """Algorithms of one suite from its ``openssl ciphers -v`` columns."""
    out: list[Part] = []
    kx, au, enc, mac = attrs["kx"], attrs["au"], attrs["enc"], attrs["mac"]
    if kx in _KX_PART:
        out.append(Part(_KX_PART[kx], Primitive.KEY_AGREE))
    elif kx in ("RSA", "RSAPSK"):
        out.append(Part("rsa", Primitive.PKE))
    if au == "None":
        out.append(Part("anull", Primitive.OTHER))
    elif au in _AU_PART and not (au == "RSA" and kx in ("RSA", "RSAPSK")):
        out.append(Part(_AU_PART[au], Primitive.SIGNATURE))
    aead = mac == "AEAD"
    if enc == "None":
        out.append(Part("enull", Primitive.OTHER))
    elif enc.startswith("CHACHA20/POLY1305"):
        out.append(Part("chacha20-poly1305", Primitive.AE))
    else:
        m = _ENC.match(enc)
        if m:
            name = f"{m.group('alg').lower()}-{m.group('bits')}"
            out.append(Part(name, Primitive.AE if aead else Primitive.BLOCK_CIPHER))
    if not aead and mac.upper() in ("SHA1", "SHA256", "SHA384", "MD5"):
        out.append(Part(mac.lower(), Primitive.MAC))
    return out


def parse_cipher_string(value: str) -> list[Part]:
    """Parse an OpenSSL cipher string, returning only what it *enables*.

    - Explicit suite names are split into their algorithms.
    - Algorithm-family keywords and ``A+B`` intersections (``EECDH+AESGCM``) are expanded to
      the TLS 1.2 suites OpenSSL 3.5.9 selects for them (vendored table, ADR-0022). Each such
      token reports one part per distinct algorithm across its surviving suites, after
      ``!x`` (permanent) and ``-x`` (until re-added) exclusions are applied.
    - Strength and default selectors (``HIGH``, ``DEFAULT``, ``ALL``...) do not name an
      algorithm and are skipped, as are ordering directives (``+x``, ``@STRENGTH``).
    - Keywords that enable weak suites (``EXPORT``, ``eNULL``, ``RC4``...) are reported as such.
    """
    _, suites = _cipher_aliases()
    out: list[list[Part] | frozenset[str]] = []  # per token: parts, or expanded suite set
    deleted: set[str] = set()
    for raw in re.split(r"[:,\s]+", value.strip().strip("'\"")):
        token = raw.strip()
        if not token or token[0] in "+@":
            continue
        if token[0] in "!-":
            gone = _keyword_suites(token[1:]) or frozenset()
            if token[0] == "!":
                deleted |= gone
            out = [s - gone if isinstance(s, frozenset) else s for s in out]
            continue
        upper = token.upper()
        if upper in _WEAK_KEYWORDS:
            name = _WEAK_KEYWORDS[upper]
            prim = Primitive.MAC if name == "md5" else Primitive.OTHER
            out.append([Part(name, prim)])
            continue
        selected = _keyword_suites(token) if "-" not in token or "+" in token else None
        if selected is not None:
            out.append(frozenset(selected - deleted))
        elif ("-" in token or upper.startswith(("TLS_", "SSL_"))) and "+" not in token:
            out.append(split_cipher_suite(token))
    parts: list[Part] = []
    for item in out:
        if isinstance(item, list):
            parts.extend(item)
            continue
        seen: set[str] = set()
        for suite in sorted(item):
            for p in _suite_parts(suites[suite]):
                if p.name not in seen:
                    seen.add(p.name)
                    parts.append(p)
    return parts


# --------------------------------------------------------------------------- SSH names

_SSH_HMAC = re.compile(
    r"^hmac-(?P<hash>sha1|sha2-256|sha2-512|sha256|sha512|md5|ripemd160)(?:-96)?(?:-etm)?$"
)


def ssh_algorithm(name: str, primitive: Primitive) -> Part:
    """Normalise one SSH algorithm identifier (vendor suffixes, cert/sk variants, HMACs)."""
    n = name.strip().lstrip("+-^").lower()
    n = re.sub(r"@[a-z0-9.\-]+$", "", n)
    n = re.sub(r"-cert-v0[0-9]$", "", n)
    n = re.sub(r"^sk-", "", n)
    m = _SSH_HMAC.match(n)
    if m:
        return Part(m.group("hash"), Primitive.MAC)
    return Part(n, primitive)
