"""Scan API: start a scan, poll its status, history, compare, health."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.config import APP_NAME, APP_VERSION
from app.scan_service import (
    AuthorizationRequired,
    InvalidTarget,
    RateLimitExceeded,
    ServerBusy,
)

router = APIRouter(prefix="/api")


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="http(s) URL of a site you are authorised to test")
    authorized: bool = Field(False, description="Must be true: you own the target or have written permission to test it")


def _client_id(request: Request) -> str:
    # The direct peer address is used on purpose; X-Forwarded-For is client controlled and not trusted.
    return request.client.host if request.client else "unknown"


@router.post("/scan", status_code=202)
def start_scan(body: ScanRequest, request: Request):
    service = request.app.state.service
    try:
        scan_id = service.start_scan(body.url, body.authorized, _client_id(request))
    except AuthorizationRequired as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except InvalidTarget as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except RateLimitExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)})
    except ServerBusy as exc:
        raise HTTPException(status_code=503, detail=str(exc), headers={"Retry-After": "30"})
    return JSONResponse(status_code=202, content={"scan_id": scan_id, "status": "running"})


@router.get("/scan/{scan_id}")
def get_scan(scan_id: str, request: Request):
    record = request.app.state.db.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    payload = {
        "scan_id": record.id, "status": record.status, "progress": record.progress,
        "progress_message": record.progress_message, "target_url": record.target_url,
        "created_at": record.created_at, "finished_at": record.finished_at, "error": record.error,
    }
    if record.status == "completed":
        payload["result"] = record.result
    return payload


@router.get("/history")
def history(request: Request, limit: int = Query(50, ge=1, le=200)):
    return {"scans": request.app.state.db.list_history(limit)}


@router.get("/compare")
def compare(request: Request, a: str = Query(...), b: str = Query(...)):
    comparison = request.app.state.db.compare(a, b)
    if comparison is None:
        raise HTTPException(status_code=404, detail="Both scans must exist and be completed.")
    return comparison


@router.get("/health")
def health():
    return {"status": "ok", "app": APP_NAME, "version": APP_VERSION, "time": datetime.now(timezone.utc).isoformat()}
