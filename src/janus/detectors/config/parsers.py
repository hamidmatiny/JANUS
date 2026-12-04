"""Config-file parsers. Each yields ``ConfigHit``s (what is *enabled*), never risk classes.

Formats: OpenSSH (sshd_config / ssh_config), nginx, Apache httpd (mod_ssl), OpenSSL
configuration (openssl.cnf), Java security properties (java.security / *.properties),
Terraform KMS / key resources (AWS, GCP, Azure, hashicorp/tls).
"""

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field

from janus.core.models import CryptoAssetType, Primitive
from janus.detectors.names import Part, parse_cipher_string, split_cipher_suite, ssh_algorithm


@dataclass(frozen=True, slots=True)
class ConfigHit:
    line: int
    name: str
    primitive: Primitive = Primitive.UNKNOWN
    key_size: int | None = None
    asset_type: CryptoAssetType = CryptoAssetType.ALGORITHM
    directive: str = ""
    text: str = ""
    props: dict[str, str] = field(default_factory=dict)


def _strip_comment(line: str) -> str:
    out, quote = [], ""
    for ch in line:
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#":
            break
        out.append(ch)
    return "".join(out).strip()


def _tokens(text: str) -> list[str]:
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


def _hits(parts: list[Part], line: int, directive: str, text: str) -> Iterator[ConfigHit]:
    for p in parts:
        yield ConfigHit(line, p.name, p.primitive, directive=directive, text=text)


def _protocol(name: str, line: int, directive: str, text: str) -> ConfigHit:
    return ConfigHit(
        line,
        name,
        Primitive.OTHER,
        asset_type=CryptoAssetType.PROTOCOL,
        directive=directive,
        text=text,
    )


def _list_hits(
    values: str, sep: str, prim: Primitive, line: int, directive: str, text: str
) -> Iterator[ConfigHit]:
    for v in values.split(sep):
        v = v.strip().strip("'\"")
        if v and v.lower() != "auto" and v[0] not in "!-":
            yield ConfigHit(line, v, prim, directive=directive, text=text)


# --------------------------------------------------------------------------- OpenSSH

_SSH_DIRECTIVES: dict[str, Primitive] = {
    "kexalgorithms": Primitive.KEY_AGREE,
    "ciphers": Primitive.BLOCK_CIPHER,
    "macs": Primitive.MAC,
    "hostkeyalgorithms": Primitive.SIGNATURE,
    "pubkeyacceptedalgorithms": Primitive.SIGNATURE,
    "pubkeyacceptedkeytypes": Primitive.SIGNATURE,
    "casignaturealgorithms": Primitive.SIGNATURE,
    "hostbasedacceptedalgorithms": Primitive.SIGNATURE,
    "hostbasedkeytypes": Primitive.SIGNATURE,
}


def parse_ssh_config(text: str) -> Iterator[ConfigHit]:
    for i, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        m = re.match(r"^(\S+?)\s*(?:=|\s)\s*(.+)$", line)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2).strip()
        if key == "protocol" and "1" in re.split(r"[,\s]+", value):
            yield _protocol("ssh1", i, "Protocol", raw.strip())
        prim = _SSH_DIRECTIVES.get(key)
        if prim is None:
            continue
        for item in value.split(","):
            item = item.strip()
            if not item or item.startswith("-"):
                continue  # "-alg" removes from the default set
            part = ssh_algorithm(item, prim)
            yield ConfigHit(i, part.name, part.primitive, directive=m.group(1), text=raw.strip())


# --------------------------------------------------------------------------- nginx


def _nginx_statements(text: str) -> Iterator[tuple[int, str]]:
    buf: list[str] = []
    start = 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        while line:
            if not buf:
                start = i
            idx = min((line.find(c) for c in ";{}" if c in line), default=-1)
            if idx < 0:
                buf.append(line)
                break
            buf.append(line[:idx])
            stmt = " ".join(buf).strip()
            if stmt:
                yield start, stmt
            buf = []
            line = line[idx + 1 :].strip()


_NGINX_PROTOCOLS = re.compile(r"^(?:proxy_|grpc_|uwsgi_)?ssl_protocols$")
_NGINX_CIPHERS = re.compile(r"^(?:proxy_|grpc_|uwsgi_)?ssl_ciphers$")


def parse_nginx(text: str) -> Iterator[ConfigHit]:
    lines = text.splitlines()
    for line_no, stmt in _nginx_statements(text):
        tokens = _tokens(stmt)
        if not tokens:
            continue
        directive = tokens[0]
        src = lines[line_no - 1].strip()
        if _NGINX_PROTOCOLS.match(directive):
            for proto in tokens[1:]:
                yield _protocol(proto, line_no, directive, src)
        elif _NGINX_CIPHERS.match(directive):
            yield from _hits(parse_cipher_string(" ".join(tokens[1:])), line_no, directive, src)
        elif directive == "ssl_ecdh_curve" and len(tokens) > 1:
            yield from _list_hits(tokens[1], ":", Primitive.KEY_AGREE, line_no, directive, src)
        elif directive == "ssl_conf_command" and len(tokens) > 2:
            yield from _openssl_command(tokens[1], " ".join(tokens[2:]), line_no, src)


def _openssl_command(cmd: str, value: str, line: int, src: str) -> Iterator[ConfigHit]:
    """Shared semantics of OpenSSL SSL_CONF commands (nginx ssl_conf_command, Apache
    SSLOpenSSLConfCmd, openssl.cnf system_default sections)."""
    key = cmd.lower()
    if key in ("groups", "curves"):
        yield from _list_hits(value, ":", Primitive.KEY_AGREE, line, cmd, src)
    elif key in ("cipherstring", "ciphersuites"):
        yield from _hits(parse_cipher_string(value), line, cmd, src)
    elif key == "minprotocol":
        yield _protocol(value.strip(), line, cmd, src)
    elif key in ("signaturealgorithms", "sigalgs"):
        for item in value.split(":"):
            for piece in item.split("+"):
                if piece.strip():
                    yield ConfigHit(
                        line, piece.strip(), Primitive.SIGNATURE, directive=cmd, text=src
                    )


# --------------------------------------------------------------------------- Apache httpd

_APACHE_ALL = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]


def _apache_protocols(tokens: list[str]) -> list[str]:
    enabled: list[str] = []
    for tok in tokens:
        op, name = (tok[0], tok[1:]) if tok[:1] in "+-" else ("+", tok)
        names = _APACHE_ALL if name.lower() == "all" else [name]
        for n in names:
            if op == "-":
                enabled = [e for e in enabled if e.lower() != n.lower()]
            elif n.lower() not in (e.lower() for e in enabled):
                enabled.append(n)
    return enabled


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = i
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        yield start, buf + raw
        buf = ""
    if buf:
        yield start, buf


def parse_apache(text: str) -> Iterator[ConfigHit]:
    for line_no, raw in _logical_lines(text):
        line = _strip_comment(raw)
        tokens = _tokens(line)
        if not tokens:
            continue
        directive, key = tokens[0], tokens[0].lower()
        src = raw.strip()
        if key in ("sslprotocol", "sslproxyprotocol"):
            for proto in _apache_protocols(tokens[1:]):
                yield _protocol(proto, line_no, directive, src)
        elif key in ("sslciphersuite", "sslproxyciphersuite") and len(tokens) > 1:
            spec = tokens[2] if len(tokens) > 2 and tokens[1] in ("SSL", "TLSv1.3") else tokens[1]
            yield from _hits(parse_cipher_string(spec), line_no, directive, src)
        elif key == "sslopensslconfcmd" and len(tokens) > 2:
            yield from _openssl_command(tokens[1], " ".join(tokens[2:]), line_no, src)


def parse_webserver(text: str) -> Iterator[ConfigHit]:
    """``.conf`` files may be nginx or Apache; their directive names do not overlap."""
    yield from parse_nginx(text)
    yield from parse_apache(text)


# --------------------------------------------------------------------------- openssl.cnf


def parse_openssl_cnf(text: str) -> Iterator[ConfigHit]:
    for i, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        m = re.match(r"^([A-Za-z.]+)\s*=\s*(.+)$", line)
        if m:
            yield from _openssl_command(m.group(1), m.group(2).strip(), i, raw.strip())


# --------------------------------------------------------------------------- Java security


def _properties(text: str) -> Iterator[tuple[int, str, str]]:
    for line_no, raw in _logical_lines(text):
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        m = re.match(r"^([^=:\s]+)\s*[=:\s]\s*(.*)$", line)
        if m:
            yield line_no, m.group(1), m.group(2)


def parse_java_security(text: str) -> Iterator[ConfigHit]:
    for line_no, key, value in _properties(text):
        src = f"{key}={value}"[:200]
        k = key.lower()
        if k == "jdk.tls.namedgroups":
            yield from _list_hits(value, ",", Primitive.KEY_AGREE, line_no, key, src)
        elif k in ("jdk.tls.client.protocols", "jdk.tls.server.protocols", "https.protocols"):
            for proto in value.split(","):
                if proto.strip():
                    yield _protocol(proto.strip(), line_no, key, src)
        elif k in ("jdk.tls.client.ciphersuites", "jdk.tls.server.ciphersuites"):
            for suite in value.split(","):
                yield from _hits(split_cipher_suite(suite.strip()), line_no, key, src)


# --------------------------------------------------------------------------- Terraform

_TF_RESOURCE = re.compile(r'^[ \t]*resource\s+"(?P<type>[\w-]+)"\s+"(?P<name>[\w-]+)"\s*\{', re.M)
_TF_ATTR = re.compile(r'^[ \t]*(?P<k>\w+)[ \t]*=[ \t]*(?:"(?P<s>[^"]*)"|(?P<n>\d+))', re.M)


def _block_body(text: str, open_idx: int) -> str:
    depth, quote = 0, False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch == '"' and text[i - 1] != "\\":
            quote = not quote
        elif not quote and ch == "{":
            depth += 1
        elif not quote and ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    return text[open_idx + 1 :]


_AWS_SPECS: list[tuple[str, str, int | None, Primitive]] = [
    (r"^RSA_(\d+)$", "RSA", None, Primitive.PKE),
    (r"^ECC_NIST_P(\d+)$", "ECDSA", None, Primitive.SIGNATURE),
    (r"^ECC_SECG_P256K1$", "secp256k1", None, Primitive.SIGNATURE),
    (r"^SYMMETRIC_DEFAULT$", "AES-256-GCM", None, Primitive.AE),
    (r"^HMAC_(\d+)$", "SHA-{0}", None, Primitive.MAC),
    (r"^ML_DSA_(\d+)$", "ML-DSA-{0}", None, Primitive.SIGNATURE),
    (r"^SM2$", "SM2", None, Primitive.SIGNATURE),
    (r"^EC_(prime256v1|secp384r1|secp521r1)$", "{0}", None, Primitive.SIGNATURE),
]
_GCP_SPECS: list[tuple[str, str, int | None, Primitive]] = [
    (r"^GOOGLE_SYMMETRIC_ENCRYPTION$", "AES-256-GCM", None, Primitive.AE),
    (r"^AES_(128|256)_(GCM|CBC|CTR)$", "AES-{0}-{1}", None, Primitive.AE),
    (
        r"^RSA_(?:SIGN_(?:PSS|PKCS1|RAW_PKCS1)|DECRYPT_OAEP)_(\d+)(?:_SHA\d+)?$",
        "RSA",
        None,
        Primitive.PKE,
    ),
    (r"^EC_SIGN_P(\d+)_SHA\d+$", "ECDSA", None, Primitive.SIGNATURE),
    (r"^EC_SIGN_SECP256K1_SHA256$", "secp256k1", None, Primitive.SIGNATURE),
    (r"^EC_SIGN_ED25519$", "Ed25519", None, Primitive.SIGNATURE),
    (r"^HMAC_SHA(\d+)$", "SHA-{0}", None, Primitive.MAC),
    (r"^PQ_SIGN_ML_DSA_(\d+)$", "ML-DSA-{0}", None, Primitive.SIGNATURE),
    (
        r"^PQ_SIGN_(?:HASH_)?SLH_DSA_(SHA2_\d+[SF])(?:_SHA\d+)?$",
        "SLH-DSA-{0}",
        None,
        Primitive.SIGNATURE,
    ),
    (r"^ML_KEM_(\d+)$", "ML-KEM-{0}", None, Primitive.KEM),
]


def _vendor(
    value: str, specs: list[tuple[str, str, int | None, Primitive]]
) -> tuple[str, int | None, Primitive]:
    for pattern, template, _, prim in specs:
        m = re.match(pattern, value)
        if m:
            groups = m.groups()
            name = template.format(*groups)
            key_size = int(groups[0]) if template in ("RSA", "ECDSA") and groups else None
            return name, key_size, prim
    return value, None, Primitive.UNKNOWN


def parse_terraform(text: str) -> Iterator[ConfigHit]:
    for m in _TF_RESOURCE.finditer(text):
        rtype = m.group("type")
        body_start = m.end() - 1
        body = _block_body(text, body_start)
        base_line = text.count("\n", 0, m.start()) + 1
        attrs: dict[str, tuple[str, int]] = {}
        for a in _TF_ATTR.finditer(body):
            line = text.count("\n", 0, body_start + 1 + a.start()) + 1
            attrs[a.group("k")] = (a.group("s") if a.group("s") is not None else a.group("n"), line)
        props = {"resource": f"{rtype}.{m.group('name')}"}
        yield from _terraform_resource(rtype, attrs, base_line, props)


def _terraform_resource(
    rtype: str, attrs: dict[str, tuple[str, int]], base_line: int, props: dict[str, str]
) -> Iterator[ConfigHit]:
    def hit(
        name: str, ks: int | None, prim: Primitive, line: int, directive: str, value: str
    ) -> ConfigHit:
        return ConfigHit(
            line, name, prim, ks, directive=directive, text=f'{directive} = "{value}"', props=props
        )

    if rtype == "aws_kms_key":
        spec, line = (
            attrs.get("customer_master_key_spec")
            or attrs.get("key_spec")
            or ("SYMMETRIC_DEFAULT", base_line)
        )
        name, ks, prim = _vendor(spec, _AWS_SPECS)
        yield hit(name, ks, prim, line, "key_spec", spec)
    elif rtype == "aws_acm_certificate" and "key_algorithm" in attrs:
        spec, line = attrs["key_algorithm"]
        name, ks, prim = _vendor(spec, _AWS_SPECS)
        yield hit(name, ks, prim, line, "key_algorithm", spec)
    elif rtype == "google_kms_crypto_key" and "algorithm" in attrs:
        spec, line = attrs["algorithm"]
        name, ks, prim = _vendor(spec, _GCP_SPECS)
        yield hit(name, ks, prim, line, "algorithm", spec)
    elif rtype == "azurerm_key_vault_key" and "key_type" in attrs:
        ktype, line = attrs["key_type"]
        base = ktype.upper().removesuffix("-HSM")
        if base == "RSA":
            size = attrs.get("key_size", ("2048", line))[0]
            yield hit("RSA", int(size), Primitive.PKE, line, "key_type", ktype)
        elif base == "EC":
            curve = attrs.get("curve", ("P-256", line))[0]
            yield hit(
                curve.replace("P-256K", "secp256k1"),
                None,
                Primitive.SIGNATURE,
                line,
                "curve",
                curve,
            )
        elif base in ("OCT", "OCT-HSM"):
            size = attrs.get("key_size", ("256", line))[0]
            yield hit("AES", int(size), Primitive.BLOCK_CIPHER, line, "key_type", ktype)
    elif rtype == "tls_private_key" and "algorithm" in attrs:
        algo, line = attrs["algorithm"]
        if algo.upper() == "RSA":
            bits = attrs.get("rsa_bits", ("2048", line))[0]
            yield hit("RSA", int(bits), Primitive.PKE, line, "algorithm", algo)
        elif algo.upper() == "ECDSA":
            curve = attrs.get("ecdsa_curve", ("P224", line))[0]
            yield hit(
                "ECDSA",
                int(re.sub(r"\D", "", curve) or 0) or None,
                Primitive.SIGNATURE,
                line,
                "ecdsa_curve",
                curve,
            )
        else:
            yield hit(algo, None, Primitive.SIGNATURE, line, "algorithm", algo)
