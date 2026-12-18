"""Report downloads (PDF / JSON) generated from the stored scan result."""
from __future__ import annotations

import logging
import re

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response

from app.reports.json_report import render_json_report
from app.reports.pdf_report import render_pdf_report

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api")


@router.get("/report/{scan_id}")
def get_report(scan_id: str, request: Request, format: str = Query("json")):
    fmt = format.lower()
    if fmt not in ("json", "pdf"):
        raise HTTPException(status_code=400, detail="format must be 'json' or 'pdf'.")
    record = request.app.state.db.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if record.status != "completed" or record.result is None:
        raise HTTPException(status_code=409, detail="This scan has not completed, so no report is available.")
    host = re.sub(r"[^A-Za-z0-9.-]", "_", record.host)[:60]
    filename = f"security-report-{host}-{record.id[:8]}.{fmt}"
    try:
        if fmt == "json":
            content, media = render_json_report(record), "application/json"
        else:
            content, media = render_pdf_report(record), "application/pdf"
    except Exception:      # noqa: BLE001
        log.exception("report generation failed for %s", scan_id)
        raise HTTPException(status_code=500, detail="Report generation failed. See the server log.")
    return Response(content=content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})
