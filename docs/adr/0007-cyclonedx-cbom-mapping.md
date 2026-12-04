# ADR-0007: CycloneDX 1.6 CBOM output and the vendored schema

- Status: accepted
- Date: 2026-12-04

## Context

JANUS's primary machine-readable output is a Cryptography Bill of Materials (CBOM) in
CycloneDX 1.6. Consumers (Dependency-Track, CycloneDX tooling, auditors) must be able to rely
on it being schema-valid, and nothing JANUS found may silently disappear in the conversion.
Validation must run offline (zero-cost rule: no network at scan or test time).

## Options

**Schema source**

1. Fetch the schema at run time: needs network, and the result can change underneath us.
2. Use the `cyclonedx-python-lib` model classes: a large dependency whose CBOM support lags the
   spec, and it still needs a separate schema validation step.
3. Vendor the official JSON schema files, pin them by tag and hash, and validate with
   `jsonschema`.

**Component granularity**

- (a) One component per finding: simple, but a 10,000-finding repo would produce 10,000
  identical "SHA-256" components.
- (b) One component per distinct classified crypto asset, with each finding recorded as an
  `evidence.occurrences[]` entry. This is how the CycloneDX CBOM guide models repeated use.

## Decision

Schema option 3 and granularity (b).

### Vendored schema

The files live in `src/janus/cbom/schema/`. They ship with the wheel, so `janus` can validate
offline.

| File | Source (tag `1.6.2` of CycloneDX/specification) | SHA-256 |
|---|---|---|
| `bom-1.6.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6.2/schema/bom-1.6.schema.json | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `spdx.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6.2/schema/spdx.schema.json | `c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6` |
| `jsf-0.82.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6.2/schema/jsf-0.82.schema.json | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

`1.6.2` is the latest patch release of the 1.6 line (released 2026-06-02). The two side files
are referenced by `bom-1.6.schema.json` through relative `$ref`s. They are loaded into a
`referencing` registry, so validation never touches the network. A test re-hashes all three
files against the table above, so a silent edit fails CI.

Validation uses `jsonschema` (MIT), a runtime dependency, with the Draft 7 validator the
schema declares. `janus` validates every CBOM before writing it and refuses to write an
invalid one.

### Mapping (finding → CBOM)

- **Document:**
  - `bomFormat: CycloneDX`, `specVersion: "1.6"`, `version: 1`.
  - `serialNumber` is a UUIDv5 of target and scan start time, so the same scan always
    produces the same serial.
  - `metadata.timestamp` is the scan time. `metadata.tools.components` lists JANUS.
  - `metadata.component` is the scanned target.
  - `metadata.properties` carries `janus:rules_version` and `janus:scan_result_schema`.
- **Component identity:** one component per distinct
  `(asset type, rule id or name, display name, primitive, key size, parameter set, mode,
  curve, OID, risk, CNSA flag)`. Certificates are distinct per `(file, subject, serial)`.
  `bom-ref` is a readable slug plus a short hash of that key.
- **`cryptoProperties.assetType`:**
  - `protocol` when the matching rule's `asset_type` is `protocol` (TLS/SSL/SSH versions,
    export and NULL suites);
  - `certificate` for certificate findings;
  - `related-crypto-material` for keys and CSRs;
  - `algorithm` otherwise.
- **algorithm:**
  - `primitive`, `curve` and `oid` are filled directly.
  - `mode` is filled when it is in the 1.6 enum, otherwise `other`.
  - `parameterSetIdentifier` is the parameter set, or else the key size. This follows the
    spec's own example: "128" in AES-128.
  - `classicalSecurityLevel`, `nistQuantumSecurityLevel` and `cryptoFunctions` are omitted.
    JANUS does not know them from observation, and inventing them would break the "no
    invented numbers" rule.
- **certificate:**
  - `subjectName`, `issuerName`, `notValidAfter` and `certificateFormat: X.509` are filled.
  - `subjectPublicKeyRef` points to the algorithm component of the key, created if no
    finding produced it.
- **related-crypto-material:**
  - `type` is `private-key`, `public-key` or `unknown`, from the detector's properties.
  - `size` is the key size.
  - `algorithmRef` points to the key's algorithm component.
- **protocol:** `type` is `tls` or `ssh` and `version` the protocol version (e.g. `1.2`).
  Anything else is `unknown`.
- **Classification:** the JANUS verdict travels as component `properties` in the `janus:`
  namespace: `quantum_risk`, `cnsa2_compliant`, `rule_id`, `rules_version`, `replacement` and
  `note`. CycloneDX 1.6 has no field for quantum-risk class.
- **Occurrences:**
  - Every finding becomes exactly one `evidence.occurrences[]` entry on its component.
  - `bom-ref` is `finding:<finding id>`, `location` is the path or endpoint, and `line` is
    the line number.
  - `offset` is the byte offset when known. `symbol` is the API name for source findings.
  - `additionalContext` holds the detector and the evidence string.
- **Dependencies:** the target `dependsOn` every crypto component, and certificate components
  `dependsOn` their key's algorithm component.

### Round-trip guarantee

The tests assert, for every fixture scan:

- schema validity;
- the number of occurrences equals the number of findings;
- every finding id appears exactly once;
- every `bom-ref` is unique;
- every reference (`dependsOn`, `subjectPublicKeyRef`, `algorithmRef`) resolves.

## Consequences

- **Upgrading.** Moving to CycloneDX 1.7 means vendoring new files, updating this ADR's
  table, and re-running the round-trip tests. The mapping code is isolated in `janus.cbom`.
- **Plain readers still get everything.** Consumers that ignore `janus:` properties still get
  a valid, standard CBOM with algorithms, certificates, protocols and where each was found.
- **Library data is partial.** Dependency findings for general-purpose libraries (e.g.
  `pyca/cryptography`) become `algorithm` components with primitive `unknown`, carrying the
  library name and version in their occurrence context. Proper `library` components with
  purls are left for Phase 8, when the CBOM is linked to an SBOM.
