"""Real TLS probing against the compose servers (ADR-0012). Runs only with JANUS_TLS_TESTS=1.

docker/tls-compose.yaml starts a classical server (RSA-2048 cert, X25519/P-256) and a hybrid
server (ML-DSA-87 cert, X25519MLKEM768 only), both OpenSSL 3.5 images pinned by digest, with
certificates generated at start-up.
"""

import os
import shutil
import subprocess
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
