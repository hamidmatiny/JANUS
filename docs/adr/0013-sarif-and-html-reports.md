# ADR-0013: SARIF 2.1.0 and self-contained HTML reports

- Status: accepted
- Date: 2026-12-04

## Context

Two more outputs. **SARIF** feeds GitHub code scanning and other SAST consumers. **HTML** is
for humans: summary, top priorities, per-asset drill-down and deadline view.

Both render text that comes from scanned, untrusted files (paths, evidence lines, subject
names), so they are an injection surface. SARIF also has to be accepted by GitHub, which
wants schema-valid documents with repository-relative paths.

## Decision

### SARIF 2.1.0 (`janus report -f sarif`)

**The schema is vendored** at `src/janus/report/schema/sarif-schema-2.1.0.json`:

| Source | SHA-256 |
|---|---|
| https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` |

It is JSON Schema draft-04 and is validated with `Draft4Validator`, offline. Every generated
document is validated before it is written, and the tests validate the fixture outputs. A
test re-hashes the file against this table.

**Mapping:**
- **One run.** `tool.driver` is `janus`, its version and `informationUri`. There is one
  `rule` per matched `algorithms.yaml` id (`JANUS.<rule_id>`), plus `JANUS.unmatched`.
- **Rule metadata.** Each rule has a short description, the replacement hint as `help`, and
  `properties.security-severity` derived from R, the risk value in `risk_model.yaml`.
- **Which findings become results:** only findings that need action, matching the plan
  (ADR-0010). CNSA-compliant findings are skipped.
- **`level`:** BROKEN → `error`; VULNERABLE → `error`; UNKNOWN or WEAKENED → `warning`;
  HYBRID or SAFE-but-non-CNSA → `note`.
- **Locations:** `physicalLocation.artifactLocation.uri` is the finding's path, relative and
  POSIX, with `uriBaseId: "%SRCROOT%"`. For firmware it is the image path, and the inner path
  goes in the message. `region.startLine` is set when a line is known. Absolute paths are
  never emitted, and a test enforces this.
- **Endpoint findings** (TLS) have no file and are omitted from SARIF: GitHub code scanning
  rejects results without a location. They appear in JSON, CBOM, Markdown and HTML.
- **Fingerprints.** `partialFingerprints["janusFindingId/v1"]` is the stable finding id
  (ADR-0005), so GitHub tracks results across runs.

### HTML (`janus report -f html`)

- **Escaping.** Rendered with Jinja2 using an explicit `Environment(autoescape=True)`. There
  is no `|safe`, no `Markup` from scanned data, and no `autoescape false` block. A test feeds
  a file name and an evidence string containing `<script>`, quotes and `onmouseover=`
  attributes, then parses the output: no `<script>` element, and no `on*` attribute anywhere.
- **Self-contained:**
  - inline CSS only;
  - no JavaScript, fonts, images or remote stylesheets;
  - `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`.
  A test parses the output and fails on any `src`, `href` or `<link>` pointing to an external
  URL, and it checks for the CSP meta tag.
- **Content:**
  - summary counts by risk class;
  - the top-priority table, from the plan (ADR-0010), so `--as-of` applies (defaulting to
    today in the CLI, as for `janus plan`);
  - a per-asset drill-down, using `<details>`, which needs no JavaScript;
  - the deadline view (2030 / 2031);
  - linked libraries and scan errors.

## Consequences

- **Both outputs are safe to open or upload** even when a scanned repository contains
  hostile file names.
- **SARIF uploads land in GitHub code scanning** with stable fingerprints. TLS results stay
  out of SARIF by design.
- **No interactivity.** The HTML stays static: no client-side sorting or search, by
  decision, because no JavaScript means no script-injection class at all.
