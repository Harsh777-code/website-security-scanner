"""Scan orchestration: runs every module against one authorised host."""
from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from app.config import APP_NAME, APP_VERSION, Settings
from app.scanner.cookies import analyze_cookies
from app.scanner.directories import _slug, check_paths
from app.scanner.headers import HEADER_ORDER, analyze_headers
from app.scanner.misconfigurations import analyze_disclosure, analyze_mixed_content
from app.scanner.redirects import analyze_redirects, host_variants
from app.scanner.scoring import calculate_score
from app.scanner.tls import analyze_tls
from app.scanner.types import SEVERITY_RANK, CheckResult, Finding, ModuleResult
from app.security.safe_client import SafeHTTPClient
from app.security.ssrf_protection import BlockedTargetError, DNSResolutionError, resolve_host
from app.security.url_validator import URLValidationError, parse_and_validate_url

log = logging.getLogger(__name__)
ProgressFn = Callable[[int, str], None]

STATIC_LIMITATIONS = [
    "Only passive, read-only checks are performed. No payloads are sent and no vulnerabilities are exploited.",
    "DNS information is limited to the A/AAAA addresses the operating system resolves (no CNAME/MX/TXT enumeration).",
    "TLS: only the protocol negotiated with this scanner is reported; supported protocol versions and cipher suites are not enumerated.",
    "Only one page (the URL entered) and a short, fixed list of well-known paths are requested; the site is not crawled.",
    "File contents of potentially sensitive paths are never read, so an HTTP 200 there needs manual verification.",
    "Redirects to other hosts are not followed because only the host you entered is authorised.",
    "Checks that could not run are marked 'Not tested' and do not affect the score.",
    "The score is an educational heuristic, not a security certification.",
]


class ScanError(Exception):
    """Fatal problem: the scan cannot produce a meaningful result."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ScanEngine:
    def __init__(self, settings: Settings):
        self.settings = settings

    def run(self, url: str, progress: ProgressFn | None = None, scan_id: str | None = None) -> dict[str, Any]:
        s = self.settings
        report = progress or (lambda pct, msg: None)
        started = _now()
        t0 = time.monotonic()
        scan_id = scan_id or uuid.uuid4().hex
        modules: dict[str, ModuleResult] = {}
        limitations = list(STATIC_LIMITATIONS)

        def time_left() -> bool:
            return (time.monotonic() - t0) < s.scan_timeout

        # ------------------------------------------------------------ 1. validate
        report(3, "Validating URL")
        try:
            target = parse_and_validate_url(url, s)
        except URLValidationError as exc:
            raise ScanError(str(exc)) from exc

        report(8, "Resolving DNS and validating destination")
        try:
            ips = resolve_host(target.host, target.port, s)
        except (BlockedTargetError, DNSResolutionError) as exc:
            raise ScanError(str(exc)) from exc
        dns = ModuleResult(module="dns")
        dns.add(CheckResult("dns.resolve", "DNS resolution", "DNS", "passed", f"Resolved to {len(ips)} public address(es)."))
        dns.data = {"hostname": target.host, "addresses": [{"ip": ip, "version": 6 if ":" in ip else 4} for ip in ips],
                    "note": "Only A/AAAA addresses are retrieved; other record types are not queried."}
        modules["dns"] = dns

        client = SafeHTTPClient(s)

        # ------------------------------------------------------------ 2. TLS
        tls_port = target.port if target.scheme == "https" else (443 if target.port == s.http_port or target.port == 80 else None)
        report(15, "Inspecting TLS certificate")
        if tls_port is None:
            modules["tls"] = ModuleResult.skipped(
                "tls", "The URL uses plain HTTP on a non-standard port, so the matching HTTPS port is unknown.",
                [("tls.https_available", "HTTPS available", "TLS / SSL"), ("tls.certificate_trust", "Certificate trusted and matches hostname", "TLS / SSL"),
                 ("tls.expiry", "Certificate expiry", "TLS / SSL"), ("tls.protocol", "Negotiated TLS protocol", "TLS / SSL")])
            modules["tls"].data = {"state": "not_tested", "state_label": "Not tested", "host": target.host, "port": None}
        else:
            modules["tls"] = self._guard("tls", lambda: analyze_tls(target.host, tls_port, s))

        # ------------------------------------------------------------ 3. main request
        main = target
        if target.scheme == "http" and tls_port and modules["tls"].data.get("https_available"):
            main = target.with_scheme("https", tls_port)
            limitations.append("You entered an http:// URL; because HTTPS is available the HTTPS version was analysed.")

        report(30, "Fetching page and response headers")
        fetched = client.fetch(main, max_body=s.max_body_bytes, allowed_hosts=host_variants(target.host))
        final = fetched.final
        main_ok = fetched.ok or (final is not None and fetched.stopped_reason is not None)
        if fetched.stopped_reason == "cross_host_redirect":
            limitations.append("The page redirected to another host; it was not followed and only the redirect response was analysed.")
        if final is not None and final.body_truncated:
            limitations.append(f"The page body was larger than {s.max_body_bytes // 1024} KiB and was only partially analysed.")

        final_url = final.url if final else main.url
        is_https = final_url.startswith("https://")
        root_for_paths = None
        if final is not None:
            try:
                root_for_paths = parse_and_validate_url(final.url, s).with_path("/")
            except URLValidationError:
                root_for_paths = None
        if root_for_paths is None or root_for_paths.host not in host_variants(target.host):
            root_for_paths = main.with_path("/")

        # ------------------------------------------------------------ 4. headers / cookies / disclosure / mixed
        header_ids = [(f"header.{h.lower()}", h, "HTTP security headers") for h in HEADER_ORDER]
        if main_ok and final is not None:
            hdrs = final.headers_combined()
            report(42, "Analysing HTTP security headers")
            modules["headers"] = self._guard("headers", lambda: analyze_headers(hdrs, is_https), header_ids)

            report(50, "Analysing cookies")
            cookie_lines = [v for resp in fetched.chain for v in resp.header_all("set-cookie")]
            modules["cookies"] = self._guard("cookies", lambda: analyze_cookies(cookie_lines, is_https),
                                             [("cookie.secure", "Secure flag", "Cookie security"), ("cookie.httponly", "HttpOnly flag", "Cookie security"),
                                              ("cookie.samesite", "SameSite attribute", "Cookie security")])
            html_text = None
            ctype = (final.header("content-type") or "")
            if final.body_read and "html" in ctype.lower():
                html_text = final.body.decode("utf-8", errors="replace")
            report(56, "Checking information disclosure")
            modules["disclosure"] = self._guard("disclosure", lambda: analyze_disclosure(hdrs, bool(cookie_lines), html_text))
            report(60, "Inspecting HTML for mixed content")
            modules["mixed_content"] = self._guard(
                "mixed_content",
                lambda: analyze_mixed_content(html_text, final.url, ctype, final.body_truncated, is_https, hdrs.get("content-security-policy")),
                [("mixed.content", "Mixed content (HTTP resources on an HTTPS page)", "Misconfiguration & disclosure")])
        else:
            reason = "The page could not be retrieved: " + (fetched.error.message if fetched.error else "no response received")
            if fetched.error and fetched.error.kind == "tls_verification":
                reason += " (certificate verification is never disabled, so the page content was not analysed)"
            modules["headers"] = ModuleResult.skipped("headers", reason, header_ids)
            modules["headers"].data = {"headers": [], "scanned_over": None}
            modules["cookies"] = ModuleResult.skipped("cookies", reason, [("cookie.secure", "Secure flag", "Cookie security"),
                                                      ("cookie.httponly", "HttpOnly flag", "Cookie security"), ("cookie.samesite", "SameSite attribute", "Cookie security")])
            modules["cookies"].data = {"cookies": [], "count": 0}
            modules["disclosure"] = ModuleResult.skipped("disclosure", reason, [("disclosure.server", "Server", "Misconfiguration & disclosure")])
            modules["disclosure"].data = {"disclosed": []}
            modules["mixed_content"] = ModuleResult.skipped("mixed_content", reason, [("mixed.content", "Mixed content (HTTP resources on an HTTPS page)", "Misconfiguration & disclosure")])
            modules["mixed_content"].data = {"limitations": []}

        # ------------------------------------------------------------ 5. redirects
        report(66, "Testing HTTP to HTTPS redirect")
        if time_left():
            modules["redirects"] = self._guard("redirects", lambda: analyze_redirects(client, target.host, s, fetched.hops))
        else:
            modules["redirects"] = ModuleResult.skipped("redirects", "Scan time limit reached.", [("redirect.http_to_https", "HTTP redirects to HTTPS", "Redirects & transport")])

        # ------------------------------------------------------------ 6. exposed paths
        path_ids = [(f"path.{_slug(p.path)}", p.path, "Exposed paths") for p in list(s.paths)[: s.max_paths]]
        if main_ok and time_left():
            def on_path(i: int, n: int) -> None:
                report(70 + int(22 * i / max(n, 1)), f"Checking public paths ({min(i + 1, n)}/{n})")
            report(70, "Checking public paths")
            modules["paths"] = self._guard("paths", lambda: check_paths(client, root_for_paths, s, on_path), path_ids)
        else:
            why = "The site could not be reached over a verified connection." if not main_ok else "Scan time limit reached."
            modules["paths"] = ModuleResult.skipped("paths", why, path_ids)
            modules["paths"].data = {"entries": [], "baseline": None}

        # ------------------------------------------------------------ 7. reachability sanity
        reached = bool(main_ok or modules["tls"].data.get("https_available")
                       or modules["redirects"].data.get("state") in ("redirects_to_https", "no_redirect", "stays_http"))
        if not reached:
            raise ScanError("The target could not be reached (no HTTP or HTTPS service responded). Check the URL and try again.")

        # ------------------------------------------------------------ 8. score + assemble
        report(96, "Calculating score")
        all_checks: list[CheckResult] = []
        all_findings: list[Finding] = []
        for m in modules.values():
            all_checks += m.checks
            all_findings += m.findings
        scoring = calculate_score(all_findings, all_checks)

        unique_findings: dict[str, Finding] = {}
        for f in all_findings:
            if f.key not in unique_findings:
                unique_findings[f.key] = f
        findings_sorted = sorted(unique_findings.values(), key=lambda f: (SEVERITY_RANK[f.severity], f.key))

        finished = _now()
        modules_out = {name: {"status": m.status, "reason": m.reason, "data": m.data} for name, m in modules.items()}
        result = {
            "scan_id": scan_id,
            "tool": {"name": APP_NAME, "version": APP_VERSION},
            "status": "completed",
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "duration_seconds": round(time.monotonic() - t0, 2),
            "target": {
                "input_url": url.strip()[:2048],
                "scanned_url": main.url,
                "final_url": final_url,
                "host": target.host,
                "port": target.port,
                "resolved_ips": ips,
                "main_response": {"status": final.status, "reason": final.reason, "tls_version": final.tls_version, "elapsed_ms": final.elapsed_ms} if final else None,
            },
            "score": scoring,
            "findings": [f.to_dict() for f in findings_sorted],
            "checks": [c.to_dict() for c in all_checks],
            "modules": modules_out,
            "limitations": limitations,
        }
        report(100, "Done")
        return result

    @staticmethod
    def _guard(name: str, fn: Callable[[], ModuleResult], checks: list[tuple[str, str, str]] | None = None) -> ModuleResult:
        """Run one module; an unexpected bug becomes 'not tested', never a fake result."""
        try:
            return fn()
        except Exception:      # noqa: BLE001 - deliberate: one module must not abort the scan
            log.exception("scanner module %s crashed", name)
            return ModuleResult.skipped(name, "An internal error occurred while running this check (details are in the server log).",
                                        checks or [(f"{name}.internal", name, "Internal")], status="error")
