"""TLS probing (ADR-0012) without Docker: allowlist, rebinding guard, prober argv, parsing.

A fake runner stands in for `docker run` and records every call, so the tests can prove that
refused targets cause no DNS query or handshake at all.
"""

import datetime as dt
import re
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from janus.cli import EXIT_REFUSED, app
from janus.core.models import QuantumRisk
from janus.engine import merge, scan, scan_tls
from janus.tls.allowlist import (
    DEFAULT_ALLOWLIST,
    Allowlist,
    RefusedError,
    load_allowlist,
    parse_endpoint,
)
from janus.tls.probe import (
    CLASSICAL_GROUPS,
    PQC_GROUPS,
    PROBER_IMAGE,
    RESOLVER_IMAGE,
    Prober,
    TLSProbeError,
    parse_s_client,
)
from janus.tls.scanner import preflight, scan_endpoints
from tests.conftest import FIXTURES, plain

runner = CliRunner()


def _pem() -> str:
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tls-classic")])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(7).not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=2)).sign(key, hashes.SHA256())
    )  # fmt: skip
    return cert.public_bytes(serialization.Encoding.PEM).decode()


PEM = _pem()
CLASSIC = f"""CONNECTED(00000003)
---
Server certificate
{PEM}---
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
"""
HYBRID = """CONNECTED(00000003)
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
"""
ECDHE12 = """Server Temp Key: ECDH, prime256v1, 256 bits
New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
"""
FAIL = "28EB:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure\n"


class FakeDocker:
    """Records argv; answers resolver/version/handshake calls from canned outputs."""

    def __init__(self, resolve: dict[str, list[str]], servers: dict[str, dict[str | None, str]]):
        self.resolve, self.servers, self.calls = resolve, servers, []  # type: ignore[var-annotated]

    def __call__(self, argv: list[str], timeout: float) -> tuple[int, str]:
        self.calls.append(argv)
        if "version" in argv:
            return 0, "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)\n"
        if "-kem-algorithms" in argv:
            return 0, "{ 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768 } @ default\n"
        if "getent" in argv:
            host = argv[-1]
            addrs = self.resolve.get(host, [])
            return (0, "".join(f"{a}  STREAM {host}\n" for a in addrs)) if addrs else (2, "")
        ip_port = argv[argv.index("-connect") + 1]
        groups = argv[argv.index("-groups") + 1] if "-groups" in argv else None
        return 0, self.servers[ip_port].get(groups, FAIL)

    @property
    def handshakes(self) -> list[list[str]]:
        return [c for c in self.calls if "s_client" in c]


def _fake() -> FakeDocker:
    return FakeDocker(
        {"tls-classic": ["172.19.0.2"], "tls-hybrid": ["172.19.0.3"]},
        {
            "172.19.0.2:4433": {None: CLASSIC, CLASSICAL_GROUPS: CLASSIC},
            "172.19.0.3:4433": {None: HYBRID, PQC_GROUPS: HYBRID},
        },
    )


# ------------------------------------------------------------------ allowlist


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("tls-classic:4433", ("tls-classic", 4433)),
        ("LOCALHOST", ("localhost", 443)),
        ("[::1]:8443", ("::1", 8443)),
        ("::1", ("::1", 443)),
        ("Example.COM.:443", ("example.com", 443)),
    ],
)
def test_parse_endpoint(text: str, expected: tuple[str, int]) -> None:
    assert parse_endpoint(text) == expected


@pytest.mark.parametrize("text", ["host:99999", "host:abc", "bad_host!:443", ""])
def test_parse_endpoint_rejects(text: str) -> None:
    with pytest.raises(RefusedError):
        parse_endpoint(text)


def test_deny_by_default_and_ports() -> None:
    DEFAULT_ALLOWLIST.check_host("tls-classic", 4433)
    with pytest.raises(RefusedError, match="not in the TLS allowlist"):
        DEFAULT_ALLOWLIST.check_host("example.com", 443)
    with pytest.raises(RefusedError, match="port 22 is not allowed"):
        DEFAULT_ALLOWLIST.check_host("localhost", 22)
    with pytest.raises(RefusedError, match="not in the TLS allowlist"):
        DEFAULT_ALLOWLIST.check_host("tls-classic.evil.example", 4433)  # exact match only


def test_every_resolved_address_must_be_allowed() -> None:
    entry = DEFAULT_ALLOWLIST.check_host("tls-classic", 4433)
    assert Allowlist.check_addresses(entry, ["172.19.0.3", "172.19.0.2"]) == [
        "172.19.0.2", "172.19.0.3",
    ]  # fmt: skip
    with pytest.raises(RefusedError, match="outside the allowed networks"):
        Allowlist.check_addresses(entry, ["172.19.0.2", "8.8.8.8"])  # mixed answer
    with pytest.raises(RefusedError, match="did not resolve"):
        Allowlist.check_addresses(entry, [])
    local = DEFAULT_ALLOWLIST.check_host("localhost", 443)
    with pytest.raises(RefusedError, match="rebinding"):
        Allowlist.check_addresses(local, ["10.0.0.5"])  # localhost must stay on loopback


def test_allowlist_file_validation(tmp_path: Path) -> None:
    good = tmp_path / "t.yaml"
    good.write_text("schema_version: 1\ntargets:\n  - {host: api.internal, ports: [8443], "
                    "networks: [10.1.0.0/16]}\n", encoding="utf-8")  # fmt: skip
    al = load_allowlist(good)
    assert al.check_host("API.internal", 8443).networks == ["10.1.0.0/16"]
    for bad in ("{host: '*.internal', networks: [10.0.0.0/8]}", "{host: a, networks: [nope]}",
                "{host: a, ports: [0], networks: [10.0.0.0/8]}"):  # fmt: skip
        f = tmp_path / "b.yaml"
        f.write_text(f"schema_version: 1\ntargets: [{bad}]\n", encoding="utf-8")
        with pytest.raises(RefusedError, match="invalid allowlist"):
            load_allowlist(f)


# ------------------------------------------------------------------ parsing


def test_parse_s_client_outputs() -> None:
    c = parse_s_client(CLASSIC)
    assert (c.ok, c.protocol, c.cipher, c.group, c.group_bits) == (
        True, "TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519", 253,
    )  # fmt: skip
    assert len(c.certs_pem) == 1
    h = parse_s_client(HYBRID)
    assert (h.group, h.certs_pem) == ("X25519MLKEM768", ())
    e = parse_s_client(ECDHE12)
    assert (e.protocol, e.group, e.group_bits) == ("TLSv1.2", "prime256v1", 256)
    f = parse_s_client(FAIL)
    assert (f.ok, f.error) == (False, "alert handshake failure")
    assert parse_s_client("New, TLSv1.3, Cipher is (NONE)\n").ok is False


# ------------------------------------------------------------------ prober


def test_prober_argv_is_locked_down_and_shell_free() -> None:
    fake = _fake()
    p = Prober(network="janus-tls_default", runner=fake)
    p.handshake("172.19.0.2", 4433, "tls-classic", None)
    p.handshake("172.19.0.2", 4433, "tls-classic", CLASSICAL_GROUPS)
    argv = fake.handshakes[0]
    joined = " ".join(argv)
    for flag in ("--rm", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                 "--user 65534:65534", "--pids-limit 64", "--network janus-tls_default",
                 "--platform linux/amd64", PROBER_IMAGE, "-connect 172.19.0.2:4433",
                 "-servername tls-classic", "timeout"):  # fmt: skip
        assert flag in joined, flag
    assert "sh" not in argv
    assert "-c" not in argv  # never a shell
    assert "-groups" in fake.handshakes[1]
    assert "@sha256:" in PROBER_IMAGE
    assert "@sha256:" in RESOLVER_IMAGE


def test_prober_limits_and_validation() -> None:
    p = Prober(runner=_fake(), max_probes=2)
    p.handshake("172.19.0.2", 4433, "tls-classic", None)
    p.handshake("172.19.0.2", 4433, "tls-classic", CLASSICAL_GROUPS)
    with pytest.raises(TLSProbeError, match="probe limit"):
        p.handshake("172.19.0.2", 4433, "tls-classic", PQC_GROUPS)
    q = Prober(runner=_fake())
    with pytest.raises(ValueError):  # noqa: PT011 - ipaddress raises a plain ValueError
        q.handshake("tls-classic", 4433, "tls-classic", None)  # hostname where an IP must be
    with pytest.raises(TLSProbeError, match="fixed JANUS group lists"):
        q.handshake("172.19.0.2", 4433, "tls-classic", "X25519:ffdhe1024")
    with pytest.raises(TLSProbeError, match="invalid docker network"):
        Prober(network="bad;rm -rf /")
    with pytest.raises(TLSProbeError, match="max_probes"):
        Prober(max_probes=10)
    with pytest.raises(TLSProbeError, match="timeout"):
        Prober(timeout_s=60)
    v6 = _fake()
    v6.servers["[::1]:443"] = {None: HYBRID}
    Prober(runner=v6).handshake("::1", 443, "::1", None)
    assert "-connect" in v6.handshakes[0]
    assert "[::1]:443" in v6.handshakes[0]
    assert "-servername" not in v6.handshakes[0]  # no SNI for IP literals


@pytest.mark.parametrize(
    ("version", "kems", "message"),
    [("OpenSSL 3.0.13 30 Jan 2024", "ML-KEM", "needs OpenSSL >= 3.5"),
     ("OpenSSL 3.5.0 8 Apr 2025", "X25519 only", "does not list ML-KEM")],
)  # fmt: skip
def test_version_check(version: str, kems: str, message: str) -> None:
    def run(argv: list[str], timeout: float) -> tuple[int, str]:
        return 0, version if "version" in argv else kems

    with pytest.raises(TLSProbeError, match=message):
        Prober(runner=run).version_check()


# ------------------------------------------------------------------ scanner


def test_scan_classifies_classic_and_hybrid() -> None:
    fake = _fake()
    result = scan_tls(
        ["tls-classic:4433", "tls-hybrid:4433"], allowlist=DEFAULT_ALLOWLIST,
        prober=Prober(network="janus-tls_default", runner=fake),
    )  # fmt: skip
    groups = {
        f.location.endpoint: f for f in result.findings
        if f.crypto_asset.properties.get("tls_probe") == "default"
        and f.crypto_asset.primitive.value == "key-agree"
    }  # fmt: skip
    assert groups["tls-classic:4433"].quantum_risk is QuantumRisk.QUANTUM_VULNERABLE
    assert groups["tls-hybrid:4433"].quantum_risk is QuantumRisk.HYBRID
    assert groups["tls-hybrid:4433"].crypto_asset.properties["classical_accepted"] == "false"
    assert groups["tls-hybrid:4433"].crypto_asset.properties["pqc_accepted"] == "true"
    certs = [f for f in result.findings if f.crypto_asset.properties.get("tls_role")]
    assert {(f.crypto_asset.name, f.crypto_asset.key_size) for f in certs} >= {("RSA", 2048)}
    assert all(f.location.endpoint and f.location.path is None for f in result.findings)
    # connections went to the verified addresses, never to a hostname
    targets = {c[c.index("-connect") + 1] for c in fake.handshakes}
    assert targets == {"172.19.0.2:4433", "172.19.0.3:4433"}
    assert len(fake.handshakes) == 6  # 3 normal handshakes per host, no more


def test_hybrid_server_that_also_accepts_classical_is_flagged() -> None:
    fake = _fake()
    fake.servers["172.19.0.3:4433"][CLASSICAL_GROUPS] = CLASSIC  # downgradable by the client
    out = scan_endpoints(["tls-hybrid:4433"], DEFAULT_ALLOWLIST, Prober(runner=fake))
    probes = {
        (o.crypto.name, o.crypto.properties["tls_probe"])
        for o in out.observations
        if "tls_probe" in o.crypto.properties and o.crypto.primitive.value == "key-agree"
    }
    assert probes == {("X25519MLKEM768", "default"), ("X25519", "classical-only")}


def test_failed_default_handshake_is_an_error_not_a_crash() -> None:
    fake = _fake()
    fake.servers["172.19.0.2:4433"] = {}
    out = scan_endpoints(["tls-classic:4433"], DEFAULT_ALLOWLIST, Prober(runner=fake))
    assert out.observations == []
    assert out.errors == [("tls-classic:4433", "default handshake failed: alert handshake failure")]


def test_refused_targets_cause_no_network_activity() -> None:
    fake = _fake()
    with pytest.raises(RefusedError, match="not in the TLS allowlist"):
        scan_endpoints(["tls-classic:4433", "example.com:443"], DEFAULT_ALLOWLIST,
                       Prober(runner=fake))  # fmt: skip
    assert fake.calls == []  # not even the version check or a DNS lookup


def test_rebinding_guard_refuses_before_any_handshake() -> None:
    fake = _fake()
    fake.resolve["tls-classic"] = ["172.19.0.2", "169.254.169.254"]  # metadata-service address
    with pytest.raises(RefusedError, match="outside the allowed networks"):
        scan_endpoints(["tls-classic:4433"], DEFAULT_ALLOWLIST, Prober(runner=fake))
    assert fake.handshakes == []
    with pytest.raises(RefusedError):
        preflight(["10.0.0.1:443"], DEFAULT_ALLOWLIST)


def test_merge_file_and_tls_scans() -> None:
    files = scan(FIXTURES / "config" / "nginx.conf")
    tls = scan_tls(["tls-hybrid:4433"], allowlist=DEFAULT_ALLOWLIST, prober=Prober(runner=_fake()))
    both = merge(files, tls)
    assert len(both.findings) == len(files.findings) + len(tls.findings)
    assert {a.kind.value for a in both.assets} == {"config", "tls_endpoint"}
    with pytest.raises(ValueError, match="different rules versions"):
        merge(files, tls.model_copy(update={"rules_version": "other"}))


# ------------------------------------------------------------------ CLI


def test_cli_refuses_non_allowlisted_host(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(argv: list[str], timeout: float) -> tuple[int, str]:
        raise AssertionError("docker must not be called for a refused target")

    monkeypatch.setattr("janus.tls.probe.docker_runner", boom)
    r = runner.invoke(app, ["scan", "--tls", "example.com:443"])
    assert r.exit_code == EXIT_REFUSED
    assert "refused: 'example.com' is not in the TLS allowlist" in r.output


def test_cli_requires_a_target_or_tls() -> None:
    r = runner.invoke(app, ["scan"])
    assert r.exit_code == 2
    assert "TARGET path and/or --tls" in plain(r.output)


def test_compose_and_ci_pin_the_prober_image() -> None:

    root = Path(__file__).parent.parent
    compose = (root / "docker" / "tls-compose.yaml").read_text(encoding="utf-8")
    images = re.findall(r"^\s*image:\s*(\S+)", compose, flags=re.M)
    assert images == [PROBER_IMAGE]  # one shared anchor, digest-pinned
    assert "-----BEGIN" not in compose  # certificates are generated at start-up
    ci = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "JANUS_TLS_TESTS" in ci
    assert "tests/test_tls_docker.py" in ci
