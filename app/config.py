"""Central configuration for the Website Security Scanner.

All limits that keep scans safe and polite (timeouts, size caps, rate limits)
live here so they are easy to audit.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from app import __version__

BASE_DIR = Path(__file__).resolve().parent.parent
APP_NAME = "Website Security Scanner"
APP_VERSION = __version__


@dataclass(frozen=True)
class PathSpec:
    """One public path the exposed-path checker may request."""

    path: str
    label: str
    # kind: public | security_txt | sensitive_file | admin | directory | status_page
    kind: str
    # peek=True lets the checker read a few KB (in memory, never stored) to look
    # for directory-listing / status-page signatures. Never used for sensitive files.
    peek: bool = False


DEFAULT_PATHS: tuple[PathSpec, ...] = (
    PathSpec("/robots.txt", "robots.txt", "public"),
    PathSpec("/sitemap.xml", "sitemap.xml", "public"),
    PathSpec("/.well-known/security.txt", "security.txt (RFC 9116)", "security_txt"),
    PathSpec("/.env", "Environment file", "sensitive_file"),
    PathSpec("/backup.zip", "Backup archive", "sensitive_file"),
    PathSpec("/config.php.bak", "Configuration backup", "sensitive_file"),
    PathSpec("/admin/", "Admin area", "admin", peek=True),
    PathSpec("/uploads/", "Uploads directory", "directory", peek=True),
    PathSpec("/.git/HEAD", "Git repository metadata", "sensitive_file"),
    PathSpec("/server-status", "Apache server status page", "status_page", peek=True),
)

_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/\-]*$")


@dataclass(frozen=True)
class Settings:
    # --- storage -----------------------------------------------------------
    db_path: str = str(BASE_DIR / "data" / "scanner.db")
    reports_dir: str = str(BASE_DIR / "reports")

    # --- outbound request limits ------------------------------------------
    user_agent: str = f"WebsiteSecurityScanner/{APP_VERSION} (authorized, non-invasive security assessment)"
    connect_timeout: float = 8.0
    read_timeout: float = 10.0
    total_request_deadline: float = 20.0   # hard cap for one request incl. body
    max_redirects: int = 5
    max_body_bytes: int = 512 * 1024       # main HTML page cap
    peek_bytes: int = 4096                 # cap for signature peeks on non-sensitive paths
    request_min_interval: float = 0.15     # pause between any two requests to the target
    scan_timeout: float = 240.0            # whole-scan wall clock limit

    # --- exposed path checker ---------------------------------------------
    paths: tuple[PathSpec, ...] = DEFAULT_PATHS
    max_paths: int = 25
    path_delay: float = 0.4                # extra pause between path probes

    # --- target policy ----------------------------------------------------
    allowed_ports: tuple[int, ...] | None = (80, 443, 8080, 8443)
    http_port: int = 80                    # port used for the HTTP->HTTPS redirect probe
    ca_file: str | None = None             # extra trust anchor (tests / private CAs)
    # TESTS ONLY. When True the SSRF guard accepts loopback/private targets so the
    # automated test-suite can scan local servers. There is deliberately no API,
    # CLI flag or environment variable that enables it.
    allow_private_targets: bool = False

    # --- API protection ----------------------------------------------------
    rate_limit_scans: int = 5              # scans per client per window
    rate_limit_window: int = 60            # seconds
    max_concurrent_scans: int = 3


def _extra_paths_from_env() -> tuple[PathSpec, ...]:
    raw = os.environ.get("WSS_EXTRA_PATHS", "")
    extra: list[PathSpec] = []
    for item in raw.split(","):
        item = item.strip()
        if item and _SAFE_PATH_RE.match(item) and ".." not in item:
            extra.append(PathSpec(item, f"Custom path {item}", "sensitive_file"))
    return tuple(extra)


def load_settings() -> Settings:
    """Build settings from defaults plus a few safe environment overrides."""
    paths = DEFAULT_PATHS + _extra_paths_from_env()
    kwargs: dict = {"paths": paths}
    if os.environ.get("WSS_DB_PATH"):
        kwargs["db_path"] = os.environ["WSS_DB_PATH"]
    if os.environ.get("WSS_MAX_CONCURRENT_SCANS", "").isdigit():
        kwargs["max_concurrent_scans"] = max(1, min(10, int(os.environ["WSS_MAX_CONCURRENT_SCANS"])))
    if os.environ.get("WSS_RATE_LIMIT_SCANS", "").isdigit():
        kwargs["rate_limit_scans"] = max(1, min(60, int(os.environ["WSS_RATE_LIMIT_SCANS"])))
    return Settings(**kwargs)
