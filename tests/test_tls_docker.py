"""Real TLS probing against the compose servers (ADR-0012). Runs only with JANUS_TLS_TESTS=1.

docker/tls-compose.yaml starts a classical server (RSA-2048 cert, X25519/P-256) and a hybrid
server (ML-DSA-87 cert, X25519MLKEM768 only), both OpenSSL 3.5 images pinned by digest, with
certificates generated at start-up.
"""

import os
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from janus.cli import EXIT_REFUSED, app
from janus.core.models import QuantumRisk
from janus.engine import scan_tls
from janus.tls.allowlist import DEFAULT_ALLOWLIST, AllowedTarget, Allowlist, RefusedError
from janus.tls.probe import Prober

pytestmark = pytest.mark.skipif(
    os.environ.get("JANUS_TLS_TESTS") != "1" or shutil.which("docker") is None,
    reason="set JANUS_TLS_TESTS=1 (and run Docker) for real TLS probing tests",
)
COMPOSE = Path(__file__).parent.parent / "docker" / "tls-compose.yaml"
NETWORK = "janus-tls_default"
runner = CliRunner()


@pytest.fixture(scope="module", autouse=True)
def servers() -> Iterator[None]:
    up = ["docker", "compose", "-f", str(COMPOSE), "up", "-d", "--wait"]
    subprocess.run(up, check=True, capture_output=True, timeout=600)
    yield
    if os.environ.get("JANUS_KEEP_TLS_SERVERS") != "1":
        down = ["docker", "compose", "-f", str(COMPOSE), "down", "-v"]
        subprocess.run(down, check=False, capture_output=True, timeout=300)


def _wait_until_resolves(host: str, timeout_s: float = 30.0) -> None:
    """Docker's embedded DNS can lag a --force-recreate; wait (test-only) until ``host``
    resolves on the probe network, so the allowlist sees the new container's address."""
    resolver = Prober(network=NETWORK)
    deadline = time.monotonic() + timeout_s
    while not resolver.resolve(host):
        if time.monotonic() > deadline:
            pytest.fail(f"{host!r} did not resolve on {NETWORK} within {timeout_s:.0f} s")
        time.sleep(1)


def _key_exchange(endpoint: str, findings: list) -> QuantumRisk:  # type: ignore[type-arg]
    [g] = [f for f in findings if f.location.endpoint == endpoint
           and f.crypto_asset.properties.get("tls_probe") == "default"
           and f.crypto_asset.primitive.value == "key-agree"]  # fmt: skip
    return g.quantum_risk


def test_prober_openssl_version_check() -> None:
    assert Prober().version_check().startswith("OpenSSL 3.")


def test_classic_is_vulnerable_and_hybrid_is_hybrid() -> None:
    result = scan_tls(["tls-classic:4433", "tls-hybrid:4433"], allowlist=DEFAULT_ALLOWLIST,
                      prober=Prober(network=NETWORK))  # fmt: skip
    assert result.errors == []
    assert _key_exchange("tls-classic:4433", result.findings) is QuantumRisk.QUANTUM_VULNERABLE
    assert _key_exchange("tls-hybrid:4433", result.findings) is QuantumRisk.HYBRID
    names = {(f.location.endpoint, f.crypto_asset.name) for f in result.findings}
    assert ("tls-classic:4433", "RSA") in names
    assert ("tls-hybrid:4433", "ML-DSA-87") in names
    hybrid = [f for f in result.findings if f.location.endpoint == "tls-hybrid:4433"
              and f.crypto_asset.name == "X25519MLKEM768"]  # fmt: skip
    assert hybrid[0].crypto_asset.properties["classical_accepted"] == "false"


def test_resolved_address_outside_allowlist_is_refused_before_probing() -> None:
    narrow = Allowlist(schema_version=1, targets=[
        AllowedTarget(host="tls-classic", ports=[4433], networks=["10.0.0.0/8"])])  # fmt: skip
    with pytest.raises(RefusedError, match="outside the allowed networks"):
        scan_tls(["tls-classic:4433"], allowlist=narrow, prober=Prober(network=NETWORK))


def test_cli_refuses_and_probes() -> None:
    refused = runner.invoke(app, ["scan", "--tls", "example.com:443"])
    assert refused.exit_code == EXIT_REFUSED
    ok = runner.invoke(app, ["scan", "--tls", "tls-hybrid:4433", "--tls-network", NETWORK,
                             "-f", "json"])  # fmt: skip
    assert ok.exit_code == 0, ok.output
    assert "X25519MLKEM768" in ok.output


def test_following_the_plan_moves_the_endpoint_from_vulnerable_to_hybrid(tmp_path: Path) -> None:
    """Close the loop (ADR-0015): scan -> plan -> apply its transition -> rescan -> janus diff."""
    import json
    import re
    from datetime import date

    from janus.risk.plan import build_plan

    allow = Allowlist(schema_version=1, targets=[
        AllowedTarget(host="tls-migrate", ports=[4433], networks=["172.16.0.0/12", "10.0.0.0/8",
                                                                   "192.168.0.0/16"])])  # fmt: skip
    endpoint = "tls-migrate:4433"
    recreate = ["docker", "compose", "-f", str(COMPOSE), "up", "-d", "--wait",
                "--force-recreate", "tls-migrate"]  # fmt: skip
    classical = {k: v for k, v in os.environ.items() if k != "MIGRATE_GROUPS"}
    subprocess.run(recreate, check=True, capture_output=True, timeout=600, env=classical)
    _wait_until_resolves("tls-migrate")
    before = scan_tls([endpoint], allowlist=allow, prober=Prober(network=NETWORK))
    assert _key_exchange(endpoint, before.findings) is QuantumRisk.QUANTUM_VULNERABLE

    plan, _ = build_plan(before, as_of=date(2026, 12, 4))
    [item] = [i for g in plan.groups for i in g.items if i.usage.value == "key-agree"]
    assert item.replacement == "ML-KEM-1024"
    group = re.search(r"X25519MLKEM768", item.transition)  # the plan's transition option
    assert group is not None, item.transition

    env = {**os.environ, "MIGRATE_GROUPS": group.group(0)}
    subprocess.run(recreate, check=True, capture_output=True, timeout=600, env=env)
    _wait_until_resolves("tls-migrate")
    after = scan_tls([endpoint], allowlist=allow, prober=Prober(network=NETWORK))
    assert _key_exchange(endpoint, after.findings) is QuantumRisk.HYBRID

    a, b = tmp_path / "before.json", tmp_path / "after.json"
    a.write_text(before.model_dump_json(), encoding="utf-8")
    b.write_text(after.model_dump_json(), encoding="utf-8")
    r = runner.invoke(app, ["diff", str(a), str(b), "-f", "json"])
    assert r.exit_code == 0, r.output
    d = json.loads(r.output)
    assert [(e["location"], e["algorithm"], e["quantum_risk"]) for e in d["fixed"]] == [
        (endpoint, "X25519 / X448 (ECDH on Montgomery curves) [25519]", "QUANTUM_VULNERABLE"),
    ]  # fmt: skip
    assert [(e["location"], e["algorithm"], e["quantum_risk"]) for e in d["new"]] == [
        (endpoint, "X25519MLKEM768", "HYBRID"),
    ]  # fmt: skip
    assert d["changed"] == []
