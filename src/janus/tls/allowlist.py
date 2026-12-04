"""Deny-by-default TLS target allowlist (ADR-0012).

A target is probed only if (1) its hostname matches an entry exactly and the port is allowed
(checked BEFORE any DNS query), and (2) every resolved address lies in that entry's networks.
The handshake then connects to a verified address, so DNS rebinding cannot redirect it.
"""

import ipaddress
import re
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8"]


class RefusedError(Exception):
    """The target is not allowed; nothing was (or will be) sent to it."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def normalise_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def valid_hostname(host: str) -> bool:
    return is_ip(host) or bool(_HOSTNAME.match(host))


class AllowedTarget(_Strict):
    host: str
    ports: list[int] = Field(default_factory=lambda: [443], min_length=1)
    networks: list[str] = Field(min_length=1)

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        h = normalise_host(v)
        if "*" in h or not valid_hostname(h):
            raise ValueError(f"invalid host {v!r} (exact names or IP literals only, no wildcards)")
        return h

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in v):
            raise ValueError("ports must be 1-65535")
        return v

    @field_validator("networks")
    @classmethod
    def _networks(cls, v: list[str]) -> list[str]:
        for n in v:
            ipaddress.ip_network(n, strict=False)
        return v

    def contains(self, addr: str) -> bool:
        ip = ipaddress.ip_address(addr)
        return any(ip in ipaddress.ip_network(n, strict=False) for n in self.networks)


class Allowlist(_Strict):
    schema_version: Literal[1]
    targets: list[AllowedTarget] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        hosts = [t.host for t in self.targets]
        if len(hosts) != len(set(hosts)):
            raise ValueError("each host may appear only once")
        return self

    def check_host(self, host: str, port: int) -> AllowedTarget:
        """Step 1 (no network): exact host match and allowed port, or RefusedError."""
        h = normalise_host(host)
        entry = next((t for t in self.targets if t.host == h), None)
        if entry is None:
            raise RefusedError(f"refused: {h!r} is not in the TLS allowlist (deny by default)")
        if port not in entry.ports:
            raise RefusedError(f"refused: port {port} is not allowed for {h!r} ({entry.ports})")
        return entry

    @staticmethod
    def check_addresses(entry: AllowedTarget, addresses: list[str]) -> list[str]:
        """Step 2: every resolved address must be allowed. Returns them sorted."""
        if not addresses:
            raise RefusedError(f"refused: {entry.host!r} did not resolve")
        bad = sorted(a for a in set(addresses) if not entry.contains(a))
        if bad:
            raise RefusedError(
                f"refused: {entry.host!r} resolves to {bad}, outside the allowed networks "
                f"{entry.networks} (all addresses must be allowed; DNS rebinding guard)"
            )
        return sorted(set(addresses), key=lambda a: (ipaddress.ip_address(a).version, a))


DEFAULT_ALLOWLIST = Allowlist(
    schema_version=1,
    targets=[
        AllowedTarget(
            host="localhost", ports=[443, 4433, 8443], networks=["127.0.0.0/8", "::1/128"]
        ),
        AllowedTarget(host="127.0.0.1", ports=[443, 4433, 8443], networks=["127.0.0.0/8"]),
        AllowedTarget(host="::1", ports=[443, 4433, 8443], networks=["::1/128"]),
        AllowedTarget(host="tls-classic", ports=[443, 4433, 8443], networks=PRIVATE),
        AllowedTarget(host="tls-hybrid", ports=[443, 4433, 8443], networks=PRIVATE),
    ],
)


def load_allowlist(path: Path | None) -> Allowlist:
    if path is None:
        return DEFAULT_ALLOWLIST
    try:
        return Allowlist.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise RefusedError(f"invalid allowlist {path}: {exc}") from exc


def parse_endpoint(text: str) -> tuple[str, int]:
    """'host:port', '[v6]:port' or 'host' (port 443) -> (normalised host, port)."""
    t = text.strip()
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port_s = rest.removeprefix(":") or "443"
    elif t.count(":") == 1:
        host, port_s = t.split(":")
    else:
        host, port_s = t, "443"
    if not port_s.isdigit() or not 1 <= int(port_s) <= 65535:
        raise RefusedError(f"refused: invalid port in {text!r}")
    h = normalise_host(host)
    if not valid_hostname(h):
        raise RefusedError(f"refused: invalid host in {text!r}")
    return h, int(port_s)
