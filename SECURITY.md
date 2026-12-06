# Security policy

## Supported versions

JANUS is pre-1.0. Only the **latest 0.x release** receives security fixes. A fix ships as a new
patch or minor release, not as a backport.

| Version | Supported |
|---|---|
| latest 0.x release | yes |
| older releases | no |

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/hamidmatiny/JANUS/security/advisories/new>).

Do not open a public issue, pull request or discussion for a suspected vulnerability.

A useful report includes:
- the affected version (`janus --version`) and how JANUS was run (CLI, container image or
  GitHub Action);
- the steps or input that reproduce the problem;
- what you expected and what happened;
- the impact you see, for example a scan escaping its target directory, the TLS allowlist
  being bypassed, the firmware sandbox being escaped, or unescaped content in an HTML report.

## What to expect

JANUS is maintained by volunteers, on a best-effort basis:

- **Acknowledgement** within 7 days.
- **An initial assessment** (confirmed, needs more information, or not a vulnerability) within
  14 days.
- **For confirmed issues:** a fix or mitigation plan agreed with you, and a coordinated
  disclosure date, normally within 90 days of the report.
- **Credit** in the advisory and the CHANGELOG, unless you ask not to be named.

## Benchmark manifests are not dependencies

Manifests under `benchmarks/` pin old library versions on purpose:
- `package.json`, `requirements.txt`, `pom.xml` and `go.mod` files;
- they are **scan inputs** that measure JANUS's dependency detector.

They are never installed, built or shipped, and nothing in JANUS imports them. Dependabot
alerts raised from these manifests are not vulnerabilities in JANUS, and they are dismissed or
auto-triaged as such. JANUS's own dependencies are `pyproject.toml` and `uv.lock` at the
repository root.

## Scope

In scope: the JANUS code in this repository, its container image
(`ghcr.io/hamidmatiny/janus`) and its GitHub Action (`action.yml`).

Out of scope:
- vulnerabilities in third-party dependencies (report those upstream; Dependabot tracks
  updates here);
- findings JANUS reports about other software. JANUS is an inventory tool, and a finding is
  not a vulnerability in JANUS.
