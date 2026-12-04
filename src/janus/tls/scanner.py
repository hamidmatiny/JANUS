"""Allowlist-gated TLS endpoint scan -> observations (ADR-0012)."""

import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from janus.core.models import CryptoAsset, CryptoAssetType, Location, Primitive
from janus.detectors.base import Observation
from janus.detectors.certs.detector import CertificateDetector
from janus.detectors.names import split_cipher_suite
from janus.tls.allowlist import Allowlist, parse_endpoint
from janus.tls.probe import CLASSICAL_GROUPS, PQC_GROUPS, Handshake, Prober


@dataclass
class TLSScanOutcome:
    observations: list[Observation] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)  # (endpoint, message)
    openssl: str | None = None


def preflight(endpoints: list[str], allowlist: Allowlist) -> list[tuple[str, int]]:
    """Step 1 for ALL endpoints before any network activity: refuse the run on any miss."""
    parsed = [parse_endpoint(e) for e in endpoints]
    for host, port in parsed:
        allowlist.check_host(host, port)
    return parsed


def _obs(endpoint: str, crypto: CryptoAsset, evidence: str) -> Observation:
    return Observation(crypto=crypto, location=Location(endpoint=endpoint), evidence=evidence)


def _cert_observations(endpoint: str, pem: str) -> list[Observation]:
    with tempfile.TemporaryDirectory(prefix="janus-tls-") as d:
        path = Path(d) / "leaf.pem"
        path.write_text(pem + "\n", encoding="ascii")
        found = list(CertificateDetector().detect(path, "leaf.pem"))
    return [
        Observation(
            crypto=o.crypto.model_copy(
                update={"properties": {**o.crypto.properties, "tls_role": "server-certificate"}}
            ),
            location=Location(endpoint=endpoint),
            evidence=f"server certificate: {o.evidence}",
            confidence=o.confidence,
        )
        for o in found
    ]


def _group_obs(endpoint: str, hs: Handshake, probe: str, extra: dict[str, str]) -> Observation:
    group = hs.group or "unknown"
    return _obs(
        endpoint,
        CryptoAsset(
            name=group,
            primitive=Primitive.KEY_AGREE,
            key_size=hs.group_bits if group in ("DH", "ffdhe") else None,
            properties={"tls_probe": probe, **extra},
        ),
        f"{probe} handshake negotiated key exchange {group}",
    )


def scan_endpoints(endpoints: list[str], allowlist: Allowlist, prober: Prober) -> TLSScanOutcome:
    targets = preflight(endpoints, allowlist)  # raises RefusedError before any DNS/handshake
    out = TLSScanOutcome(openssl=prober.version_check())
    for host, port in targets:
        endpoint = f"{host}:{port}"
        entry = allowlist.check_host(host, port)
        verified = allowlist.check_addresses(entry, prober.resolve(host))  # every IP checked
        ip = verified[0]  # connect to a verified address: no second resolution
        default = prober.handshake(ip, port, host, None)
        if not default.ok:
            out.errors.append((endpoint, f"default handshake failed: {default.error}"))
            continue
        classical = prober.handshake(ip, port, host, CLASSICAL_GROUPS)
        pqc = prober.handshake(ip, port, host, PQC_GROUPS)
        accepted = {
            "classical_accepted": str(classical.ok).lower(),
            "pqc_accepted": str(pqc.ok).lower(),
            "address": ip,
        }
        if default.protocol:
            out.observations.append(
                _obs(
                    endpoint,
                    CryptoAsset(
                        name=default.protocol,
                        asset_type=CryptoAssetType.PROTOCOL,
                        properties={"tls_probe": "default"},
                    ),
                    f"protocol {default.protocol}",
                )
            )
        if default.group:
            out.observations.append(_group_obs(endpoint, default, "default", accepted))
        if default.cipher:
            for part in split_cipher_suite(default.cipher):
                out.observations.append(
                    _obs(
                        endpoint,
                        CryptoAsset(
                            name=part.name,
                            primitive=part.primitive,
                            properties={"tls_probe": "default"},
                        ),
                        f"cipher suite {default.cipher}",
                    )
                )
        if default.certs_pem:
            out.observations += _cert_observations(endpoint, default.certs_pem[0])
        if classical.ok and classical.group and classical.group != default.group:
            # the server still lets classical-only clients in: quantum-vulnerable fallback
            out.observations.append(_group_obs(endpoint, classical, "classical-only", accepted))
    return out
