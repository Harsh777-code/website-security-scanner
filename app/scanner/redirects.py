"""HTTP -> HTTPS redirect analysis and redirect-chain review."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from app.scanner.types import CheckResult, Finding, ModuleResult
from app.security.safe_client import REDIRECT_STATUSES, SafeHTTPClient
from app.security.url_validator import ValidatedURL

CATEGORY = "Redirects & transport"


def host_variants(host: str) -> set[str]:
    """The authorised host plus its www/non-www twin."""
    base = host[4:] if host.startswith("www.") else host
    return {host, base, "www." + base}


def analyze_redirects(client: SafeHTTPClient, host: str, settings, main_hops: list | None = None) -> ModuleResult:
    result = ModuleResult(module="redirects")
    probe = ValidatedURL("http", host, settings.http_port, "/")
    data: dict[str, Any] = {"probe_url": probe.url, "state": "not_tested", "chain": [], "final_url": None,
                            "redirects_to_https": None, "main_request_chain": []}
    result.data = data

    # HTTPS -> HTTP downgrade in the *main* request chain (independent of the probe)
    downgrade = None
    for hop in main_hops or []:
        data["main_request_chain"].append({"from": hop.from_url, "status": hop.status, "to": hop.to_url})
        if hop.from_url.startswith("https://") and hop.to_url.startswith("http://"):
            downgrade = hop

    fetched = client.fetch(probe, follow_redirects=True, allowed_hosts=host_variants(host))
    data["chain"] = [{"from": h.from_url, "status": h.status, "to": h.to_url} for h in fetched.hops]
    if fetched.final is not None:
        data["final_url"] = fetched.hops[-1].to_url if fetched.hops else probe.url
    err = fetched.error

    http_check = ("redirect.http_to_https", "HTTP redirects to HTTPS")
    if err is not None and err.kind == "refused" and not fetched.hops and fetched.final is None:
        data["state"] = "http_closed"
        result.add(CheckResult(*http_check, CATEGORY, "passed",
                               f"Nothing is listening on HTTP port {settings.http_port} (connection refused), so no unencrypted channel is offered."))
    elif err is not None and err.kind in ("timeout", "connection", "dns", "tls", "tls_verification", "blocked", "refused", "invalid_url") and not fetched.hops and fetched.final is None:
        result.add(CheckResult(*http_check, CATEGORY, "not_tested", f"The HTTP probe could not be completed: {err.message}"))
    elif err is not None and err.kind == "blocked":
        f = Finding("redirect.blocked_destination", "Redirect points to a non-public address", "low", CATEGORY,
                    f"While following redirects from the HTTP probe, a hop pointed to a destination the scanner refuses to contact: {err.message}",
                    "Public sites that redirect to internal addresses may be misconfigured or abusable for server-side request forgery.",
                    "Review the redirect rules and make sure public URLs only redirect to public destinations.", "",
                    {"chain": data["chain"]})
        result.add(CheckResult(*http_check, CATEGORY, "failed", err.message), f)
    else:
        first = fetched.chain[0] if fetched.chain else None
        hops = fetched.hops
        reached_https = any(urlsplit(h.to_url).scheme == "https" for h in hops)
        data["redirects_to_https"] = reached_https
        if first is None:
            result.add(CheckResult(*http_check, CATEGORY, "not_tested", "No response was received from the HTTP probe."))
        elif not hops:
            data["state"] = "no_redirect"
            if 200 <= first.status < 300:
                f = Finding("redirect.no_https_redirect", "HTTP does not redirect to HTTPS", "medium", CATEGORY,
                            f"A plain HTTP request to {probe.url} returned HTTP {first.status} with content instead of redirecting to HTTPS.",
                            "Visitors who type the bare domain or follow an old http:// link stay on an unencrypted connection, exposing traffic and cookies to interception.",
                            "Redirect every HTTP request to the HTTPS version of the same URL with a permanent redirect, then enable HSTS.",
                            "# nginx\nserver {\n  listen 80;\n  server_name example.com;\n  return 301 https://$host$request_uri;\n}",
                            {"status": first.status, "probe_url": probe.url})
                result.add(CheckResult(*http_check, CATEGORY, "failed", f"HTTP returned {first.status} without redirecting."), f)
            else:
                result.add(CheckResult(*http_check, CATEGORY, "info",
                                       f"The HTTP probe returned status {first.status} and no redirect; the result is not conclusive."))
        elif reached_https:
            data["state"] = "redirects_to_https"
            note = f"HTTP redirects to HTTPS ({hops[0].status})."
            if hops[0].status in (302, 303, 307):
                note += " The first redirect is temporary; a permanent (301/308) redirect is preferable."
            result.add(CheckResult(*http_check, CATEGORY, "passed", note))
        else:
            data["state"] = "stays_http"
            f = Finding("redirect.stays_http", "HTTP redirects never reach HTTPS", "medium", CATEGORY,
                        "The HTTP probe was redirected, but none of the observed redirects led to an https:// URL.",
                        "Users remain on an unencrypted connection.",
                        "Make the first redirect from HTTP point to the https:// URL.", "return 301 https://$host$request_uri;",
                        {"chain": data["chain"]})
            result.add(CheckResult(*http_check, CATEGORY, "failed", "Redirects stay on http://."), f)

    # redirect-chain sanity (probe + main chain)
    chain_check = ("redirect.chain", "Redirect chain behaviour")
    if downgrade is not None:
        f = Finding("redirect.https_to_http", "Redirect from HTTPS back to HTTP", "medium", CATEGORY,
                    f"The server redirected {downgrade.from_url} to {downgrade.to_url}, downgrading the connection to plain HTTP.",
                    "A downgrade exposes traffic that started out encrypted.",
                    "Fix the redirect rules so HTTPS pages only redirect to HTTPS URLs.", "", {"hop": downgrade.__dict__})
        result.add(CheckResult(*chain_check, CATEGORY, "failed", "HTTPS to HTTP downgrade detected."), f)
    else:
        all_hops = list(fetched.hops) + list(main_hops or [])
        cross = [h for h in all_hops if urlsplit(h.to_url).hostname not in host_variants(host)]
        long_chain = len(fetched.hops) > 3 or len(main_hops or []) > 3
        if cross:
            f = Finding("redirect.cross_host", "Redirect leaves the scanned host", "info", CATEGORY,
                        f"A redirect points to a different host ({urlsplit(cross[0].to_url).hostname}). The scanner did not follow it because only the host you entered is authorised.",
                        "Informational: redirects to other domains are common (CDNs, login providers) but worth confirming as intentional.",
                        "Confirm the redirect target is expected.", "", {"to": cross[0].to_url})
            result.add(CheckResult(*chain_check, CATEGORY, "info", "A redirect to another host was observed and not followed."), f)
        elif long_chain:
            result.add(CheckResult(*chain_check, CATEGORY, "info", "The redirect chain is longer than 3 hops; consider shortening it."))
        else:
            result.add(CheckResult(*chain_check, CATEGORY, "passed", "No unexpected redirect behaviour observed."))
    return result
