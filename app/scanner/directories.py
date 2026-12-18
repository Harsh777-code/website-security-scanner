"""Safe exposed-path checker.

Safety properties
-----------------
* Only paths from the configured list are requested (hard cap ``settings.max_paths``).
* Redirects are NOT followed; a 3xx is just reported.
* Sensitive-looking paths (``.env``, backups, ``.git/HEAD`` ...) are requested with
  ``Range: bytes=0-0`` and the response body is **never read**. Only status code,
  Content-Type and size metadata are used.
* A few non-sensitive paths (``/admin/``, ``/uploads/``, ``/server-status``) may be
  "peeked" (<= ``settings.peek_bytes`` bytes, in memory) to recognise a directory
  listing or status page. The bytes are discarded; only a yes/no result is kept.
* Requests are paced, time limited, and the scan backs off on HTTP 429.

An HTTP 200 is *not* proof of a vulnerability. The module reports what it observed
and, for sensitive paths, asks for manual verification.
"""
from __future__ import annotations

import re
import secrets
import time
from typing import Any, Callable

from app.config import PathSpec
from app.scanner.types import CheckResult, Finding, ModuleResult
from app.security.safe_client import REDIRECT_STATUSES, HTTPResponse, RequestFailed, SafeHTTPClient
from app.security.ssrf_protection import BlockedTargetError
from app.security.url_validator import ValidatedURL

CATEGORY = "Exposed paths"
_HTML_TYPES = {"text/html", "application/xhtml+xml"}


def _slug(path: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", path.lower()).strip("_") or "root"


def _media_type(resp: HTTPResponse) -> str:
    return (resp.header("content-type") or "").split(";")[0].strip().lower()


def _size(resp: HTTPResponse) -> int | None:
    cr = resp.header("content-range")
    if cr:
        m = re.search(r"/(\d+)\s*$", cr)
        if m:
            return int(m.group(1))
    cl = resp.header("content-length")
    if cl and cl.isdigit():
        return int(cl)
    return None


def _outcome(status: int) -> str:
    if status in (200, 204, 206, 416):
        return "accessible"
    if status in REDIRECT_STATUSES:
        return "redirect"
    if status in (401, 403):
        return "restricted"
    if status in (404, 410):
        return "not_found"
    if status == 429:
        return "rate_limited"
    if status >= 500:
        return "server_error"
    return "other"


def _finding(spec: PathSpec, severity: str, title: str, description: str, evidence: dict[str, Any],
             why: str, fix: str, example: str = "") -> Finding:
    return Finding(key=f"path.{_slug(spec.path)}", title=title, severity=severity, category=CATEGORY,
                   description=description, why_it_matters=why, remediation=fix, example=example, evidence=evidence)


def _assess(spec: PathSpec, entry: dict[str, Any], peeked_listing: bool, peeked_status: bool):
    """Return (check_status, detail, finding|None) for one probed path."""
    outcome, status, ctype = entry["outcome"], entry["status_code"], entry["content_type"]
    ev = {"path": spec.path, "status_code": status, "content_type": ctype, "content_length": entry["content_length"]}

    if outcome == "rate_limited":
        return "not_tested", "The server answered HTTP 429 (rate limited); the path was not assessed.", None
    if outcome == "server_error":
        return "info", f"The server answered HTTP {status}; the result is not conclusive.", None
    if outcome == "other":
        return "info", f"HTTP {status}: no clear access result.", None
    if outcome == "catch_all":
        return "passed", "HTTP 200, but the server returns the same type of page for any unknown path (catch-all). Not treated as exposed.", None
    if outcome == "redirect":
        return "info", f"Redirect detected (HTTP {status}) to {entry['redirect_to'] or 'an unknown location'}.", None

    if spec.kind == "security_txt":
        if outcome == "accessible":
            return "passed", "security.txt is published.", None
        f = Finding("path.security_txt.missing", "No security.txt published", "info", CATEGORY,
                    "No /.well-known/security.txt file was found. This is an optional best practice, not a vulnerability.",
                    "A security.txt tells researchers how to report vulnerabilities responsibly.",
                    "Publish a security.txt following RFC 9116.",
                    "Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59Z", ev)
        return "info", "Not found (optional best practice).", f
    if spec.kind == "public":
        if outcome == "accessible":
            return "info", "Accessible. Public by design; review that it does not list sensitive paths.", None
        return "info", f"Not available (HTTP {status}).", None

    if outcome in ("not_found", "restricted"):
        word = "Access restricted" if outcome == "restricted" else "Not found"
        return "passed", f"{word} (HTTP {status}).", None

    # outcome == accessible from here on
    if spec.kind == "sensitive_file":
        if ctype in _HTML_TYPES:
            f = _finding(spec, "low", f"{spec.path} returns an HTML page (verify manually)",
                         f"HTTP {status} with Content-Type {ctype}. This is often a custom error page or login redirect rather than the real file; contents were not read.",
                         ev, "If this really is the sensitive file it could leak secrets; the HTML content type makes that unlikely but it cannot be excluded without manual review.",
                         f"Request {spec.path} manually in a browser and confirm that it does not expose configuration, credentials or source code. Return 404/403 for it.")
            return "failed", f"HTTP {status} ({ctype}): likely an error page, manual review recommended.", f
        f = _finding(spec, "high", f"Potentially exposed sensitive file: {spec.path}",
                     f"The server answered HTTP {status} with Content-Type '{ctype or 'unknown'}' (size {entry['content_length'] if entry['content_length'] is not None else 'unknown'} bytes). File contents were deliberately not read. An HTTP 200 does not prove a vulnerability, but this path normally must not be public.",
                     ev, "Files such as environment files, backups or repository metadata frequently contain credentials, API keys or source code that attackers can use directly.",
                     f"Verify manually. If the file is real, remove it from the web root, block the path at the web server, and rotate any secrets it may have contained.",
                     "# nginx\nlocation ~ /\\.(env|git) { deny all; return 404; }\nlocation ~* \\.(bak|zip|sql)$ { deny all; return 404; }")
        return "failed", f"HTTP {status} ({ctype or 'unknown type'}): potentially exposed, manual verification required.", f

    if spec.kind in ("admin", "directory") and peeked_listing:
        f = _finding(spec, "medium", f"Directory listing enabled at {spec.path}",
                     f"The response to {spec.path} looks like an automatically generated directory index.",
                     ev, "Directory listings reveal file names and structure, helping attackers find backups, uploads or internal files.",
                     "Disable directory indexing for the web server.", "# nginx\nautoindex off;\n# Apache\nOptions -Indexes")
        return "failed", "Directory listing signature detected.", f
    if spec.kind == "status_page" and peeked_status:
        f = _finding(spec, "high", "Apache server-status page is publicly accessible",
                     "The response contains the Apache Server Status signature.", ev,
                     "The page exposes request URLs, client IP addresses and server internals.",
                     "Restrict /server-status to localhost or trusted addresses, or disable mod_status.",
                     "<Location \"/server-status\">\n  Require local\n</Location>")
        return "failed", "Apache server-status signature detected.", f
    if spec.kind == "status_page":
        f = _finding(spec, "low", "/server-status returns content (verify manually)",
                     f"HTTP {status} without the Apache status signature; the page may be unrelated or custom.", ev,
                     "Status pages can expose internal details if they are real.",
                     "Confirm what this URL serves and restrict it if it is an internal status page.")
        return "failed", f"HTTP {status}: manual review recommended.", f
    if spec.kind == "admin":
        f = _finding(spec, "low", "Admin area is reachable from the internet",
                     f"{spec.path} answered HTTP {status}. This is informational: many sites intentionally expose a login page.", ev,
                     "A publicly reachable admin interface is a target for password guessing and exploit attempts.",
                     "Ensure strong authentication (MFA), rate limiting and, where possible, IP allow-listing for admin interfaces.")
        return "failed", f"HTTP {status}: reachable, verify that access control is in place.", f
    return "info", f"Accessible (HTTP {status}); no directory-listing signature was found.", None


def check_paths(client: SafeHTTPClient, root: ValidatedURL, settings, progress: Callable[[int, int], None] | None = None) -> ModuleResult:
    result = ModuleResult(module="paths")
    specs = list(settings.paths)[: settings.max_paths]
    data: dict[str, Any] = {"base_url": root.origin, "entries": [], "baseline": None,
                            "limits": {"max_paths": settings.max_paths, "delay_seconds": settings.path_delay,
                                       "bodies_read": "never for sensitive files; <=%d bytes in memory for 3 non-sensitive pages" % settings.peek_bytes},
                            "note": "HTTP 200 means a path responded, not that a vulnerability exists. File contents are never read or stored."}
    result.data = data

    # ---- baseline: how does this server answer for a path that cannot exist?
    baseline = None
    try:
        probe = root.with_path(f"/wss-baseline-{secrets.token_hex(6)}")
        resp = client.request(probe, "GET", {"Range": "bytes=0-0"}, max_body=0)
        baseline = {"status_code": resp.status, "content_type": _media_type(resp)}
        data["baseline"] = baseline
    except BlockedTargetError as exc:
        return ModuleResult.skipped("paths", str(exc), [(f"path.{_slug(s.path)}", s.label, CATEGORY) for s in specs])
    except RequestFailed as exc:
        reason = f"Could not reach the site to test paths ({exc.message})"
        res = ModuleResult.skipped("paths", reason, [(f"path.{_slug(s.path)}", s.label, CATEGORY) for s in specs])
        res.data = data
        return res
    catch_all = baseline["status_code"] in (200, 206)

    consecutive_failures = 0
    rate_limited = 0
    abort_reason = ""
    for i, spec in enumerate(specs):
        cid = f"path.{_slug(spec.path)}"
        name = f"{spec.path}"
        if abort_reason:
            result.add(CheckResult(cid, name, CATEGORY, "not_tested", abort_reason))
            data["entries"].append({"path": spec.path, "label": spec.label, "kind": spec.kind, "status_code": None,
                                    "outcome": "not_tested", "content_type": None, "content_length": None,
                                    "redirect_to": None, "assessment": abort_reason, "severity": None})
            continue
        time.sleep(settings.path_delay)
        if progress:
            progress(i, len(specs))
        try:
            if spec.peek:
                resp = client.request(root.with_path(spec.path), "GET", None, max_body=settings.peek_bytes)
            else:
                resp = client.request(root.with_path(spec.path), "GET", {"Range": "bytes=0-0"}, max_body=0)
            consecutive_failures = 0
        except (RequestFailed, BlockedTargetError) as exc:
            msg = exc.message if isinstance(exc, RequestFailed) else str(exc)
            consecutive_failures += 1
            detail = f"Not tested: {msg}"
            result.add(CheckResult(cid, name, CATEGORY, "not_tested", detail))
            data["entries"].append({"path": spec.path, "label": spec.label, "kind": spec.kind, "status_code": None,
                                    "outcome": "not_tested", "content_type": None, "content_length": None,
                                    "redirect_to": None, "assessment": detail, "severity": None})
            if consecutive_failures >= 3:
                abort_reason = "Not tested: several consecutive connection failures, remaining paths skipped."
            continue

        outcome = _outcome(resp.status)
        ctype = _media_type(resp)
        peeked_listing = peeked_status = False
        if spec.peek and resp.body_read and outcome == "accessible":
            sample = resp.body[: settings.peek_bytes].lower()
            peeked_listing = b"index of /" in sample or b"<title>index of" in sample
            peeked_status = b"apache server status" in sample
        if outcome == "accessible" and catch_all and baseline and ctype == baseline["content_type"] and not (peeked_listing or peeked_status):
            outcome = "catch_all"
        entry = {"path": spec.path, "label": spec.label, "kind": spec.kind, "status_code": resp.status, "outcome": outcome,
                 "content_type": ctype or None, "content_length": _size(resp),
                 "redirect_to": (resp.header("location") or "")[:200] or None, "assessment": "", "severity": None}
        status, detail, finding = _assess(spec, entry, peeked_listing, peeked_status)
        entry["assessment"] = detail
        entry["severity"] = finding.severity if finding else None
        data["entries"].append(entry)
        result.add(CheckResult(cid, name, CATEGORY, status, detail), finding)

        if resp.status == 429:
            rate_limited += 1
            if rate_limited >= 2:
                abort_reason = "Not tested: the server is rate limiting requests (HTTP 429); remaining paths skipped."
            else:
                time.sleep(2.0)
    if progress:
        progress(len(specs), len(specs))
    data["tested"] = sum(1 for e in data["entries"] if e["outcome"] != "not_tested")
    return result
