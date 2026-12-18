"""FastAPI application factory."""
from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import APP_NAME, APP_VERSION, Settings, load_settings
from app.database.db import Database
from app.routes import report_routes, scan_routes
from app.scan_service import ScanService

APP_DIR = Path(__file__).resolve().parent

# Strict CSP for the dashboard itself. Bootstrap CSS and Chart.js are loaded from jsDelivr.
DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net; "
    "img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; connect-src 'self'; object-src 'none'; "
    "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)


def create_app(settings: Settings | None = None, db: Database | None = None, run_scans_in_thread: bool = True) -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = settings or load_settings()
    db = db or Database(settings.db_path)
    interrupted = db.fail_interrupted_scans()
    if interrupted:
        logging.getLogger(__name__).warning("marked %d interrupted scan(s) as failed", interrupted)

    app = FastAPI(title=APP_NAME, version=APP_VERSION,
                  description="Non-invasive website security scanner. Use only on sites you are authorised to test.")
    app.state.settings = settings
    app.state.db = db
    app.state.service = ScanService(settings, db, run_in_thread=run_scans_in_thread)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if not path.startswith(("/docs", "/redoc", "/openapi.json")):
            response.headers.setdefault("Content-Security-Policy", DASHBOARD_CSP)
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.include_router(scan_routes.router)
    app.include_router(report_routes.router)
    app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(APP_DIR / "templates" / "index.html", media_type="text/html")

    return app
