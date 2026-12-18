"""Machine-readable report: the stored scan result, wrapped with metadata. No re-scan, no placeholders."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app.config import APP_NAME, APP_VERSION
from app.database.models import ScanRecord


def build_json_report(record: ScanRecord) -> dict[str, Any]:
    if record.status != "completed" or record.result is None:
        raise ValueError("Only completed scans can be exported.")
    return {
        "report": {"generator": f"{APP_NAME} {APP_VERSION}", "format_version": 1,
                   "exported_at": datetime.now(timezone.utc).isoformat(),
                   "source": "Stored results of an actual scan; nothing in this file is sample data."},
        "scan": record.result,
    }


def render_json_report(record: ScanRecord) -> bytes:
    return json.dumps(build_json_report(record), indent=2, ensure_ascii=False).encode("utf-8")
