"""Data models and SQL schema for stored scans."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id               TEXT PRIMARY KEY,
    target_url       TEXT NOT NULL,
    host             TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    finished_at      TEXT,
    status           TEXT NOT NULL CHECK (status IN ('running','completed','failed')),
    progress         INTEGER NOT NULL DEFAULT 0,
    progress_message TEXT NOT NULL DEFAULT '',
    score            INTEGER,
    rating           TEXT,
    risk_level       TEXT,
    total_findings   INTEGER,
    critical_count   INTEGER,
    high_count       INTEGER,
    medium_count     INTEGER,
    low_count        INTEGER,
    error            TEXT,
    result_json      TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_host ON scans (host);
"""


@dataclass
class ScanRecord:
    id: str
    target_url: str
    host: str
    created_at: str
    finished_at: str | None
    status: str
    progress: int
    progress_message: str
    score: int | None
    rating: str | None
    risk_level: str | None
    total_findings: int | None
    critical_count: int | None
    high_count: int | None
    medium_count: int | None
    low_count: int | None
    error: str | None
    result: dict[str, Any] | None

    def summary(self) -> dict[str, Any]:
        """Row shape used by the history list (no large result payload)."""
        return {
            "scan_id": self.id, "target_url": self.target_url, "host": self.host,
            "created_at": self.created_at, "finished_at": self.finished_at, "status": self.status,
            "score": self.score, "rating": self.rating, "risk_level": self.risk_level,
            "total_findings": self.total_findings, "critical": self.critical_count, "high": self.high_count,
            "medium": self.medium_count, "low": self.low_count, "error": self.error,
        }
