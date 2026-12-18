"""Application service: everything the API does, independent of FastAPI (so it is unit-testable)."""
from __future__ import annotations

import logging
import threading
import uuid

from app.config import Settings
from app.database.db import Database
from app.scanner.engine import ScanEngine, ScanError
from app.security.rate_limiter import ConcurrencyLimiter, SlidingWindowRateLimiter
from app.security.ssrf_protection import BlockedTargetError, DNSResolutionError, resolve_host
from app.security.url_validator import URLValidationError, parse_and_validate_url

log = logging.getLogger(__name__)


class AuthorizationRequired(Exception):
    pass


class InvalidTarget(Exception):
    """URL is malformed, resolves to a blocked address, or cannot be resolved."""


class RateLimitExceeded(Exception):
    def __init__(self, retry_after: float):
        super().__init__("Too many scans started. Please wait before trying again.")
        self.retry_after = int(retry_after) + 1


class ServerBusy(Exception):
    pass


class ScanService:
    def __init__(self, settings: Settings, db: Database, run_in_thread: bool = True):
        self.settings = settings
        self.db = db
        self.run_in_thread = run_in_thread
        self.rate_limiter = SlidingWindowRateLimiter(settings.rate_limit_scans, settings.rate_limit_window)
        self.concurrency = ConcurrencyLimiter(settings.max_concurrent_scans)

    def start_scan(self, url: str, authorized: bool, client_id: str) -> str:
        if authorized is not True:
            raise AuthorizationRequired("You must confirm that you own the target or have explicit permission to test it.")
        allowed, retry = self.rate_limiter.check(client_id)
        if not allowed:
            raise RateLimitExceeded(retry)
        try:
            target = parse_and_validate_url(url, self.settings)
            resolve_host(target.host, target.port, self.settings)
        except (URLValidationError, BlockedTargetError, DNSResolutionError) as exc:
            raise InvalidTarget(str(exc)) from exc
        if not self.concurrency.try_acquire():
            raise ServerBusy("The scanner is busy with other scans. Please try again in a minute.")

        scan_id = uuid.uuid4().hex
        try:
            self.db.create_scan(scan_id, url.strip(), target.host)
        except Exception:
            self.concurrency.release()
            raise
        if self.run_in_thread:
            threading.Thread(target=self._worker, args=(scan_id, url), name=f"scan-{scan_id[:8]}", daemon=True).start()
        else:
            self._worker(scan_id, url)
        return scan_id

    def _worker(self, scan_id: str, url: str) -> None:
        try:
            engine = ScanEngine(self.settings)
            result = engine.run(url, progress=lambda pct, msg: self.db.update_progress(scan_id, pct, msg), scan_id=scan_id)
            self.db.complete_scan(scan_id, result)
        except ScanError as exc:
            self.db.fail_scan(scan_id, str(exc))
        except Exception:      # noqa: BLE001
            log.exception("scan %s crashed", scan_id)
            self.db.fail_scan(scan_id, "An unexpected internal error occurred. See the server log for details.")
        finally:
            self.concurrency.release()
