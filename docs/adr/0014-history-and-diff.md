# ADR-0014: Scan history (SQLite) and `janus diff`

- Status: accepted
- Date: 2026-12-04

## Context

Migration is measured over time: what is new since the last scan, what was fixed, and what
changed classification (for example, after a rules update). Finding IDs are already stable
(ADR-0005: detector, location, name and parameters, plus an occurrence index for repeats),
so the diff can match on IDs instead of fuzzy-matching locations.

## Decision

- **History:** `janus scan … --history janus-history.db` appends the ScanResult to a local
  SQLite database (stdlib `sqlite3`). The table is
  `scans(id INTEGER PRIMARY KEY, target TEXT, started_at TEXT, rules_version TEXT, findings INTEGER, result_json TEXT)`.
  No server, no network.
- **`janus diff A B`:** A and B are ScanResult JSON files, or history ids together with
  `--history DB`. Findings are matched by `Finding.id`:

  | Bucket | Rule |
  |---|---|
  | **new** | id in B, not in A |
  | **fixed** | id in A, not in B |
  | **changed** | id in both, but any of risk class, CNSA flag, rule id, key size or replacement differs. The fields that changed are listed with old → new values. |

  Everything else is unchanged and only counted.
- **Determinism.** Each bucket is sorted by `(path or endpoint, line, finding id)`. The
  output has no timestamps beyond the two scans' own metadata. JSON uses sorted keys;
  Markdown is also available.
- **Exit codes:**
  - `0` by default, including when new findings exist;
  - `--fail-on-new` returns `1` when B has new findings that need action (not
    CNSA-compliant), for CI gating;
  - unreadable inputs return `2`.

## Consequences

- **Moved code shows up as fixed + new, not as "moved".** A location change changes the
  finding id. This is honest, but noisier than fuzzy matching. Phase 8 can add an optional
  "moved" heuristic on top without changing the ids.
- **Rules-only changes are visible.** A rules-version bump shows up in "changed", with the
  classification diff and the same ids.
- **Size.** The history database grows by one ScanResult JSON per scan; there is no pruning
  in v1.
