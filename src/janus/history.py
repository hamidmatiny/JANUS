"""Local scan history in SQLite (ADR-0014). Stdlib only; no server, no network."""

import sqlite3
from contextlib import closing
from pathlib import Path

from janus.core.models import ScanResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    started_at TEXT,
    rules_version TEXT NOT NULL,
    findings INTEGER NOT NULL,
    result_json TEXT NOT NULL
)
"""


class HistoryError(LookupError):
    """The history database or the requested scan does not exist."""


def save(db: Path, result: ScanResult) -> int:
    """Append ``result``; returns its history id."""
    with closing(sqlite3.connect(db)) as con, con:
        con.execute(_SCHEMA)
        cur = con.execute(
            "INSERT INTO scans (target, started_at, rules_version, findings, result_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                result.target,
                result.started_at.isoformat() if result.started_at else None,
                result.rules_version,
                len(result.findings),
                result.model_dump_json(),
            ),
        )
        return int(cur.lastrowid or 0)


def load(db: Path, scan_id: int) -> ScanResult:
    if not db.is_file():
        raise HistoryError(f"history database {db} does not exist")
    with closing(sqlite3.connect(db)) as con:
        row = con.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HistoryError(f"scan {scan_id} not found in {db}")
    return ScanResult.model_validate_json(row[0])


def listing(db: Path) -> list[tuple[int, str, str | None, str, int]]:
    if not db.is_file():
        return []
    with closing(sqlite3.connect(db)) as con:
        rows = con.execute(
            "SELECT id, target, started_at, rules_version, findings FROM scans ORDER BY id"
        ).fetchall()
    return [(int(r[0]), str(r[1]), r[2], str(r[3]), int(r[4])) for r in rows]
