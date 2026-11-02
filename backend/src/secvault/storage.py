from __future__ import annotations

import sqlite3
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secvault.config import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH
from secvault.native_bridge import RawFinding

VALID_STATUSES = {"open", "suppressed", "fixed"}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


class ScanStorage:
    def __init__(
        self,
        db_path: Path | None = None,
        schema_path: Path | None = None,
    ) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        self.schema_path = schema_path or DEFAULT_SCHEMA_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_db(self) -> None:
        schema = self.schema_path.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(schema)

    def save_scan(
        self,
        *,
        target: str,
        target_type: str,
        engine: str,
        files_scanned: int,
        duration_ms: float,
        findings: list[RawFinding],
    ) -> dict[str, Any]:
        counts = Counter(f.severity for f in findings)
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    target, target_type, engine, files_scanned,
                    total_findings, critical_count, high_count,
                    medium_count, low_count, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target,
                    target_type,
                    engine,
                    files_scanned,
                    len(findings),
                    counts.get("critical", 0),
                    counts.get("high", 0),
                    counts.get("medium", 0),
                    counts.get("low", 0),
                    round(duration_ms, 2),
                    now,
                ),
            )
            scan_id = int(cur.lastrowid)
            conn.executemany(
                """
                INSERT INTO findings (
                    scan_id, rule_id, cwe, severity, category,
                    file_path, line, column_num, entropy, message,
                    snippet, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                [
                    (
                        scan_id,
                        f.rule_id,
                        f.cwe,
                        f.severity,
                        f.category,
                        f.file_path,
                        f.line,
                        f.column,
                        round(f.entropy, 3),
                        f.message,
                        f.snippet,
                        now,
                    )
                    for f in findings
                ],
            )
        result = self.get_scan(scan_id)
        if result is None:
            raise RuntimeError(f"Failed to load persisted scan {scan_id}")
        return result

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            scan = conn.execute(
                "SELECT * FROM scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
            if scan is None:
                return None
            findings = conn.execute(
                """
                SELECT * FROM findings
                WHERE scan_id = ?
                ORDER BY
                    CASE severity
                        WHEN 'critical' THEN 4
                        WHEN 'high' THEN 3
                        WHEN 'medium' THEN 2
                        ELSE 1
                    END DESC,
                    line ASC,
                    id ASC
                """,
                (scan_id,),
            ).fetchall()
        payload = dict(scan)
        payload["findings"] = [dict(f) for f in findings]
        return payload

    def update_finding_status(self, finding_id: int, status: str) -> dict[str, Any] | None:
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Expected one of {sorted(VALID_STATUSES)}")
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE findings SET status = ? WHERE id = ?",
                (status, finding_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
        return dict(row) if row is not None else None
