"""SQLite storage. Parameterised queries only; no credentials, cookies or file contents are stored."""
from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from typing import Any

from app.database.models import SCHEMA, ScanRecord

SCAN_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._memory_conn: sqlite3.Connection | None = None
        self.init()

    # one short-lived connection per operation keeps threading simple and safe
    def _connect(self) -> sqlite3.Connection:
        if self.path == ":memory:":
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._memory_conn.row_factory = sqlite3.Row
            return self._memory_conn
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _run(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        conn = self._connect()
        try:
            cur = conn.execute(sql, params)
            rows = cur.fetchall()
            conn.commit()
            return rows
        finally:
            if self.path != ":memory:":
                conn.close()

    def init(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            if self.path != ":memory:":
                conn.close()

    # ------------------------------------------------------------------ writes
    def create_scan(self, scan_id: str, target_url: str, host: str) -> None:
        self._run(
            "INSERT INTO scans (id, target_url, host, created_at, status, progress, progress_message) VALUES (?,?,?,?,?,?,?)",
            (scan_id, target_url[:2048], host[:253], _now(), "running", 0, "Queued"),
        )

    def update_progress(self, scan_id: str, progress: int, message: str) -> None:
        self._run("UPDATE scans SET progress=?, progress_message=? WHERE id=? AND status='running'",
                  (max(0, min(100, int(progress))), message[:200], scan_id))

    def complete_scan(self, scan_id: str, result: dict[str, Any]) -> None:
        sc = result["score"]
        counts = sc["severity_counts"]
        self._run(
            """UPDATE scans SET status='completed', finished_at=?, progress=100, progress_message='Completed',
               score=?, rating=?, risk_level=?, total_findings=?, critical_count=?, high_count=?, medium_count=?, low_count=?,
               result_json=? WHERE id=?""",
            (_now(), sc["score"], sc["rating"], sc["risk_level"], sc["total_findings"], counts["critical"], counts["high"],
             counts["medium"], counts["low"], json.dumps(result, ensure_ascii=False), scan_id),
        )

    def fail_scan(self, scan_id: str, error: str) -> None:
        self._run("UPDATE scans SET status='failed', finished_at=?, error=?, progress_message='Failed' WHERE id=?",
                  (_now(), error[:500], scan_id))

    def fail_interrupted_scans(self) -> int:
        rows = self._run("SELECT COUNT(*) AS n FROM scans WHERE status='running'")
        n = rows[0]["n"]
        if n:
            self._run("UPDATE scans SET status='failed', finished_at=?, error=?, progress_message='Failed' WHERE status='running'",
                      (_now(), "The server restarted while this scan was running."))
        return n

    # ------------------------------------------------------------------ reads
    @staticmethod
    def _to_record(row: sqlite3.Row) -> ScanRecord:
        d = dict(row)
        raw = d.pop("result_json")
        return ScanRecord(result=json.loads(raw) if raw else None, **d)

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        if not SCAN_ID_RE.match(scan_id or ""):
            return None
        rows = self._run("SELECT * FROM scans WHERE id=?", (scan_id,))
        return self._to_record(rows[0]) if rows else None

    def list_history(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(200, int(limit)))
        rows = self._run("SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,))
        return [self._to_record(r).summary() for r in rows]

    def compare(self, a: str, b: str) -> dict[str, Any] | None:
        ra, rb = self.get_scan(a), self.get_scan(b)
        if not ra or not rb or not ra.result or not rb.result:
            return None
        fa = {f["key"]: f for f in ra.result["findings"]}
        fb = {f["key"]: f for f in rb.result["findings"]}
        brief = lambda f: {"key": f["key"], "title": f["title"], "severity": f["severity"]}
        return {
            "a": ra.summary(), "b": rb.summary(),
            "score_delta": (rb.score or 0) - (ra.score or 0),
            "resolved": [brief(fa[k]) for k in fa if k not in fb],
            "new": [brief(fb[k]) for k in fb if k not in fa],
            "unchanged": [brief(fb[k]) for k in fb if k in fa],
        }
