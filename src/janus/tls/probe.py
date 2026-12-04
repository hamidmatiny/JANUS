"""Normal TLS handshakes via OpenSSL >= 3.5 in a digest-pinned container (ADR-0012).

No shell anywhere: every container is started with an argv list, and every argument is
validated (IP address, hostname, port, fixed group lists). Each handshake is time-limited
inside the container (`timeout`) and on the host (subprocess timeout).
"""

import ipaddress
import re
import subprocess
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from janus.tls.allowlist import is_ip, valid_hostname

PROBER_IMAGE = (  # OpenSSL 3.5.9 on Alpine 3.24.4
    "alpine/openssl@sha256:b5d60ce9b9a318fa4efda9b0cd2111fa1e536342072885e8e2ce37c40f653ed9"
)
RESOLVER_IMAGE = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
PLATFORM = "linux/amd64"
CLASSICAL_GROUPS = "X25519:P-256:P-384:P-521"
PQC_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024"
DEFAULT_MAX_PROBES = 3
DEFAULT_TIMEOUT_S = 10
MIN_OPENSSL = (3, 5)
_NETWORK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)

Runner = Callable[[list[str], float], tuple[int, str]]


class TLSProbeError(RuntimeError):
    """Probing cannot run (wrong OpenSSL, docker missing, probe limit, bad argument)."""


def docker_runner(argv: list[str], timeout: float) -> tuple[int, str]:
    try:
        proc = subprocess.run(  # noqa: S603 - argv list, no shell
            argv, capture_output=True, text=True, timeout=timeout, check=False,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except FileNotFoundError as exc:
        raise TLSProbeError("docker not found on PATH (TLS probing needs Docker)") from exc
    except subprocess.TimeoutExpired:
        return 124, "host-side timeout"
    return proc.returncode, proc.stdout + proc.stderr


@dataclass(frozen=True)
class Handshake:
    ok: bool
    protocol: str | None = None
    cipher: str | None = None
    group: str | None = None
    group_bits: int | None = None
    certs_pem: tuple[str, ...] = ()
    error: str | None = None


def parse_s_client(output: str) -> Handshake:
    """Parse `openssl s_client -showcerts` output (OpenSSL 3.5)."""
    m = re.search(r"^New, (\S+), Cipher is (\S+)", output, re.M)
    if m is None or m.group(2) == "(NONE)":
        alert = re.search(r"(alert [a-z ]+|connect:errno=\d+|Connection refused)", output)
        return Handshake(ok=False, error=alert.group(1) if alert else "no handshake")
    protocol, cipher = m.group(1), m.group(2)
    group, bits = None, None
    g = re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.M)
    if g:
        group = g.group(1)
    else:
        t = re.search(
            r"^(?:Peer|Server) Temp Key: ([^,\n]+)(?:, ([^,\n]+))?, (\d+) bits", output, re.M
        )
        if t:
            kind, curve, bits = t.group(1).strip(), t.group(2), int(t.group(3))
            group = curve.strip() if kind == "ECDH" and curve else kind
    return Handshake(
        ok=True,
        protocol=protocol,
        cipher=cipher,
        group=group,
        group_bits=bits,
        certs_pem=tuple(_PEM.findall(output)),
    )


def _base(network: str | None) -> list[str]:
    args = [
        "docker", "run", "--rm", "--platform", PLATFORM,
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "65534:65534", "--pids-limit", "64", "--memory", "256m",
    ]  # fmt: skip
    if network is not None:
        args += ["--network", network]
    return args


@dataclass
class Prober:
    network: str | None = None
    runner: Runner = docker_runner
    timeout_s: int = DEFAULT_TIMEOUT_S
    max_probes: int = DEFAULT_MAX_PROBES
    _count: Counter[str] = field(default_factory=Counter)

    def __post_init__(self) -> None:
        if self.network is not None and not _NETWORK.match(self.network):
            raise TLSProbeError(f"invalid docker network name {self.network!r}")
        if not 1 <= self.max_probes <= DEFAULT_MAX_PROBES:
            raise TLSProbeError(f"max_probes must be 1..{DEFAULT_MAX_PROBES}")
        if not 1 <= self.timeout_s <= DEFAULT_TIMEOUT_S:
            raise TLSProbeError(f"timeout must be 1..{DEFAULT_TIMEOUT_S} s")

    def version_check(self) -> str:
        """Spec: OpenSSL >= 3.5 and ML-KEM listed, or a clear error."""
        rc, out = self.runner(
            [*_base(None), "--network", "none", "--entrypoint", "openssl", PROBER_IMAGE, "version"],
            60,
        )
        m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
        if rc != 0 or m is None or (int(m.group(1)), int(m.group(2))) < MIN_OPENSSL:
            raise TLSProbeError(f"prober needs OpenSSL >= 3.5, got: {out.strip()[:120]!r}")
        rc, kems = self.runner(
            [*_base(None), "--network", "none", "--entrypoint", "openssl", PROBER_IMAGE,
             "list", "-kem-algorithms"],
            60,
        )  # fmt: skip
        if rc != 0 or "ML-KEM" not in kems:
            raise TLSProbeError(
                "prober OpenSSL does not list ML-KEM (`openssl list -kem-algorithms`)"
            )
        return m.group(0)

    def resolve(self, host: str) -> list[str]:
        """Addresses for ``host`` as seen from the probe network (IP literals pass through)."""
        if is_ip(host):
            return [host]
        if not valid_hostname(host):
            raise TLSProbeError(f"invalid hostname {host!r}")
        rc, out = self.runner(
            [*_base(self.network), "--entrypoint", "getent", RESOLVER_IMAGE, "ahosts", host], 30
        )
        if rc != 0:
            return []
        addrs = {line.split()[0] for line in out.splitlines() if line.strip()}
        return sorted(a for a in addrs if is_ip(a))

    def handshake(self, ip: str, port: int, servername: str, groups: str | None) -> Handshake:
        """One ordinary client hello offering ``groups`` (None = OpenSSL defaults)."""
        if self._count[servername] >= self.max_probes:
            raise TLSProbeError(
                f"per-host probe limit ({self.max_probes}) reached for {servername}"
            )
        addr = ipaddress.ip_address(ip)  # raises on anything that is not an IP
        if not 1 <= port <= 65535 or not valid_hostname(servername):
            raise TLSProbeError("invalid port or server name")
        if groups not in (None, CLASSICAL_GROUPS, PQC_GROUPS):
            raise TLSProbeError("only the fixed JANUS group lists may be offered")
        self._count[servername] += 1
        connect = f"[{addr}]:{port}" if addr.version == 6 else f"{addr}:{port}"
        argv = [
            *_base(self.network), "--entrypoint", "timeout", PROBER_IMAGE,
            str(self.timeout_s), "openssl", "s_client", "-connect", connect, "-showcerts",
        ]  # fmt: skip
        if not is_ip(servername):
            argv += ["-servername", servername]  # SNI only for names, never IP literals
        if groups is not None:
            argv += ["-groups", groups]
        _, out = self.runner(argv, self.timeout_s + 30)
        return parse_s_client(out)
