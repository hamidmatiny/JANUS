# ADR-0012: TLS endpoint probing: allowlist-gated, containerised, normal handshakes only

- Status: accepted
- Date: 2026-12-04

## Context

Phase 6 inventories live TLS endpoints:
- the negotiated key-exchange group;
- whether classical-only and PQC-hybrid clients are accepted;
- the cipher suite and protocol version;
- the certificate's key and signature algorithms.

This is the only part of JANUS that sends packets to other machines, so the defensive-only
rule (CLAUDE.md rule 6) applies directly:

- JANUS refuses hosts not in `janus-targets.yaml`;
- it never breaks, downgrades or exploits anything;
- it only observes.

The probing OpenSSL must support ML-KEM hybrids (OpenSSL ≥ 3.5), which the user's host
OpenSSL may not.

Threats to the allowlist itself:
- **DNS rebinding:** a name that resolves to an allowed address at check time and an internal
  one at connect time.
- **Multi-address answers** that mix allowed and disallowed IPs.
- **IP-literal tricks.**
- **Redirects.**

## Options

1. **Python `ssl` module on the host.** Python's OpenSSL linkage varies and often lacks
   ML-KEM groups, and the results would differ per machine.
2. **Host `openssl s_client`.** Same problem: the version is outside our control.
3. **`openssl s_client` from a digest-pinned OpenSSL 3.5 container,** with resolution and
   the allowlist checked *before* any handshake, and the connection pinned to the verified IP.

## Decision

Option 3.

### Images (pinned by digest, `--platform linux/amd64`)

- **Prober and test servers:**
  `alpine/openssl@sha256:b5d60ce9b9a318fa4efda9b0cd2111fa1e536342072885e8e2ce37c40f653ed9`.
  It is OpenSSL 3.5.9 (29 Sep 2026) on Alpine 3.24.4; `openssl list -kem-algorithms` shows
  ML-KEM-512/768/1024 and `-signature-algorithms` shows ML-DSA-44/65/87.
- **Resolver:**
  `alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f` (Alpine
  3.22), for `getent ahosts` inside the target's Docker network. Compose service names only
  resolve there.

**Version check (from the spec).** Before the first probe, JANUS runs `openssl version` and
`openssl list -kem-algorithms` in the prober image. Probing fails with a clear error unless
the version is ≥ 3.5 and ML-KEM is listed.

### Allowlist: deny by default (`janus-targets.yaml`)

```yaml
schema_version: 1
targets:
  - host: tls-classic          # exact name (case-insensitive) or IP literal; no wildcards
    ports: [4433]              # allowed ports (default [443])
    networks: ["172.16.0.0/12", "10.0.0.0/8", "192.168.0.0/16"]   # allowed resolved IPs
```

Without a file, the built-in default allows:

| Host | Allowed addresses |
|---|---|
| `localhost`, `127.0.0.1` | `127.0.0.0/8` |
| `::1` | `::1/128` |
| `tls-classic`, `tls-hybrid` (JANUS's compose test services) | the private ranges above |

All on ports 443, 4433 and 8443.

A target `host:port` is probed only if all of these hold, in order:
1. **The hostname matches an entry exactly, and the port is in its `ports`.** This is checked
   before any DNS query, so a refused host causes no network traffic at all.
2. **Resolution returns at least one address,** and **every** address lies in the entry's
   `networks`. If one A or AAAA record is outside, the whole target is refused, which defeats
   mixed answers.
3. **The handshake connects to a verified address** (`-connect <ip>:<port>`, with
   `-servername <host>` for SNI), the lowest one in sorted order. No second resolution
   happens, so rebinding between check and use is impossible.

A refused target makes `janus scan` exit with code 4 and a message naming the rule that
refused it. Nothing is probed in that run.

### Probes: normal TLS handshakes only

Per endpoint, at most `max_probes_per_host` handshakes (default 3, may only be lowered).
Each is an ordinary client hello offering a fixed set of groups:

| Probe | `-groups` | Learns |
|---|---|---|
| `default` | OpenSSL 3.5 defaults (`X25519MLKEM768` first) | Negotiated group, cipher, protocol and leaf certificate (`-showcerts`) |
| `classical-only` | `X25519:P-256:P-384:P-521` | Whether the server still accepts classical key exchange |
| `pqc-only` | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024` | Whether the server accepts hybrid or PQC key exchange |

These are **never sent:**
- protocol-version downgrades (`-ssl3`, `-tls1`);
- weak or export cipher offers;
- renegotiation or heartbeat requests;
- malformed messages;
- repeated or fast probing.

There are **no redirects:** TLS has none, and JANUS never speaks HTTP.

**Timeouts.** Each handshake runs under `timeout 10` inside the container plus a host-side
`subprocess` timeout, and the container is killed on expiry.

**Container controls:**
- isolation: `--rm`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`,
  `--user 65534:65534`;
- resources: `--pids-limit 64`, `--memory 256m`;
- network: the target's Docker network (`--tls-network NAME`) or the default bridge.

### Findings

Detector `tls`, asset kind `tls_endpoint`, `Location.endpoint = "host:port"`:

- **From the default handshake:** the protocol version, the negotiated group, the cipher
  suite parts, and the leaf certificate. The certificate's subject key, signature and hash
  come from the existing certs detector (ADR-0005), re-located to the endpoint.
- **From `classical-only`:** if it succeeds and the default handshake was not already
  classical, the accepted classical group is a finding with `properties.tls_probe =
  classical-only`. The server still lets classical-only clients in, which is
  QUANTUM_VULNERABLE.
- **From `pqc-only`:** recorded as `properties.pqc_accepted = true|false` on the endpoint's
  group finding.

Classification still comes only from `algorithms.yaml`. A classic server negotiates X25519 or
ECDHE, so it classifies QUANTUM_VULNERABLE. A hybrid-only server negotiates X25519MLKEM768 and
refuses classical-only clients, so it classifies HYBRID.

## Consequences

- **Docker is required for TLS probing,** as it already is for firmware extraction. The
  probing OpenSSL is identical on every machine and in CI.
- **Probing from the host's own network namespace is not supported on macOS:** Docker
  Desktop's `--network host` is the VM. Local targets should be exposed on a Docker network
  (the compose test setup does this).
- **CI coverage.** Integration tests (`JANUS_TLS_TESTS=1`) start the two compose servers
  (`docker/tls-compose.yaml`, images pinned by digest, certificates generated at container
  start, no keys committed) and check that classic → QUANTUM_VULNERABLE and
  hybrid → HYBRID. A dedicated CI job runs them.
