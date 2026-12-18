"""Information disclosure, mixed content and other passive misconfiguration checks."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from app.scanner.headers import parse_csp
from app.scanner.types import CheckResult, Finding, ModuleResult

CATEGORY = "Misconfiguration & disclosure"
_VERSION_RE = re.compile(r"\d+\.\d+|/\d+")
MAX_EXAMPLES = 15

MIXED_CONTENT_LIMITATIONS = [
    "Only the HTML of the first page that was fetched (up to the size cap) is inspected; other pages are not crawled.",
    "JavaScript is not executed, so resources added dynamically are not seen.",
    "Resources referenced only from CSS (url(...)) or inside inline scripts are not analysed.",
    "Protocol-relative (//host) and relative URLs inherit https and are not reported.",
    "A truncated response is only partially analysed.",
]


def _is_http(url: str | None) -> bool:
    return bool(url) and url.strip().lower().startswith("http://")


def _short(url: str) -> str:
    """Scheme + host + path only, so query strings (which may hold tokens) are never stored."""
    p = urlsplit(url.strip())
    return f"{p.scheme}://{p.netloc}{p.path}"[:200]


# --------------------------------------------------------------------------- disclosure & config
def analyze_disclosure(headers: dict[str, str], has_cookies: bool, html: str | None = None) -> ModuleResult:
    result = ModuleResult(module="disclosure")
    disclosed: list[dict[str, str]] = []

    def banner(header: str, check_id: str, label: str):
        value = headers.get(header)
        if not value:
            result.add(CheckResult(check_id, label, CATEGORY, "passed", f"No {label} header returned."))
            return
        disclosed.append({"header": label, "value": value[:200]})
        if _VERSION_RE.search(value):
            f = Finding(f"disclosure.{header}", f"{label} header discloses software and version", "low", CATEGORY,
                        f"The response contains '{label}: {value[:120]}'. A version number was exposed. This does not mean the software is vulnerable.",
                        "Exact versions let attackers look up known issues for that release more quickly. Hiding the banner is defence in depth, not a fix for vulnerabilities.",
                        "Remove or genericise the header and keep the software patched.",
                        "# nginx\nserver_tokens off;\n# Apache\nServerTokens Prod\nServerSignature Off",
                        {"header": label, "value": value[:200]})
            result.add(CheckResult(check_id, label, CATEGORY, "failed", f"Discloses: {value[:80]}"), f)
        else:
            f = Finding(f"disclosure.{header}.name", f"{label} header names the server software", "info", CATEGORY,
                        f"'{label}: {value[:120]}' reveals the technology in use, without a version.",
                        "Informational only; it gives away little and is not considered a vulnerability.",
                        "Optionally remove the header.", "", {"header": label, "value": value[:200]})
            result.add(CheckResult(check_id, label, CATEGORY, "info", f"Names software only: {value[:80]}"), f)

    banner("server", "disclosure.server", "Server")
    banner("x-powered-by", "disclosure.x_powered_by", "X-Powered-By")

    others = [h for h in ("x-aspnet-version", "x-aspnetmvc-version", "x-generator") if headers.get(h)]
    debug = [h for h in ("x-debug-token", "x-debug-token-link") if headers.get(h)]
    for h in others:
        disclosed.append({"header": h, "value": headers[h][:200]})
    if debug:
        for h in debug:
            disclosed.append({"header": h, "value": headers[h][:200]})
        f = Finding("disclosure.debug_headers", "Debug headers are exposed", "medium", CATEGORY,
                    f"The response contains debug header(s): {', '.join(debug)}.",
                    "Debug headers (for example Symfony's profiler token) can lead to detailed internal diagnostics and indicate a development configuration in production.",
                    "Disable debug/profiler mode in production.", "APP_ENV=prod\nAPP_DEBUG=0", {"headers": debug})
        result.add(CheckResult("disclosure.other_headers", "Framework/debug headers", CATEGORY, "failed", "Debug headers present."), f)
    elif others:
        f = Finding("disclosure.framework_headers", "Framework version headers are exposed", "low", CATEGORY,
                    f"The response contains {', '.join(others)}.",
                    "These headers reveal the framework and version in use.",
                    "Remove the headers (for example <httpRuntime enableVersionHeader=\"false\"/> for ASP.NET).", "",
                    {"headers": others})
        result.add(CheckResult("disclosure.other_headers", "Framework/debug headers", CATEGORY, "failed", f"Exposed: {', '.join(others)}"), f)
    else:
        result.add(CheckResult("disclosure.other_headers", "Framework/debug headers", CATEGORY, "passed", "No framework or debug headers returned."))

    # CORS
    acao = (headers.get("access-control-allow-origin") or "").strip()
    acac = (headers.get("access-control-allow-credentials") or "").strip().lower()
    if acao == "*" and acac == "true":
        f = Finding("cors.wildcard_with_credentials", "CORS wildcard combined with credentials", "medium", CATEGORY,
                    "Access-Control-Allow-Origin is '*' while Access-Control-Allow-Credentials is 'true'. Browsers refuse this combination, which indicates a misconfigured CORS policy (and sometimes an attempted origin reflection workaround).",
                    "Misconfigured CORS can expose authenticated API responses to untrusted origins.",
                    "Return an explicit allow-list of trusted origins when credentials are used.",
                    "Access-Control-Allow-Origin: https://app.example.com\nAccess-Control-Allow-Credentials: true\nVary: Origin",
                    {"acao": acao, "acac": acac})
        result.add(CheckResult("cors.policy", "CORS policy", CATEGORY, "failed", "Wildcard origin with credentials."), f)
    elif acao == "*":
        result.add(CheckResult("cors.policy", "CORS policy", CATEGORY, "info",
                               "Access-Control-Allow-Origin is '*' (appropriate only for public, unauthenticated resources)."))
    else:
        result.add(CheckResult("cors.policy", "CORS policy", CATEGORY, "passed", "No permissive CORS header observed on this response."))

    # Cache-Control on responses that set cookies
    if has_cookies:
        cc = (headers.get("cache-control") or "").lower()
        if not any(tok in cc for tok in ("no-store", "private", "no-cache")):
            f = Finding("cache.cookie_response_cacheable", "Response that sets cookies may be cached", "low", CATEGORY,
                        "The response sets a cookie but its Cache-Control header does not contain no-store, private or no-cache.",
                        "Shared caches could store a response containing a Set-Cookie header and serve it to other users.",
                        "Send Cache-Control: no-store (or private) on responses that set session cookies.",
                        "Cache-Control: no-store", {"cache_control": cc[:100] or None})
            result.add(CheckResult("cache.cookie_response", "Caching of cookie-setting responses", CATEGORY, "failed", "Cacheable response sets a cookie."), f)
        else:
            result.add(CheckResult("cache.cookie_response", "Caching of cookie-setting responses", CATEGORY, "passed", "Cache-Control restricts caching."))

    generator = None
    if html:
        try:
            tag = BeautifulSoup(html, "html.parser").find("meta", attrs={"name": re.compile("^generator$", re.I)})
            if tag and tag.get("content"):
                generator = str(tag["content"])[:120]
        except Exception:      # parser problems must never break a scan
            generator = None
    if generator:
        disclosed.append({"header": "meta generator", "value": generator})
        f = Finding("disclosure.meta_generator", "HTML meta generator tag reveals the CMS/framework", "info", CATEGORY,
                    f"The page contains <meta name=\"generator\" content=\"{generator}\">.",
                    "Informational; it makes fingerprinting easier but is not a vulnerability by itself.",
                    "Optionally remove the tag.", "", {"content": generator})
        result.add(CheckResult("disclosure.meta_generator", "Generator meta tag", CATEGORY, "info", f"Found: {generator}"), f)

    result.data = {"disclosed": disclosed,
                   "note": "Disclosure is not the same as vulnerability: none of these findings claims the software is exploitable."}
    return result


# --------------------------------------------------------------------------- mixed content
def analyze_mixed_content(html: str | None, base_url: str, content_type: str, truncated: bool,
                          is_https: bool, csp: str | None = None) -> ModuleResult:
    check = ("mixed.content", "Mixed content (HTTP resources on an HTTPS page)")
    base_data = {"limitations": MIXED_CONTENT_LIMITATIONS}
    if not is_https:
        res = ModuleResult.skipped("mixed_content", "The page was retrieved over HTTP; mixed content only applies to HTTPS pages.", [(*check, CATEGORY)])
        res.data = base_data
        return res
    if html is None or "html" not in (content_type or "").lower():
        res = ModuleResult.skipped("mixed_content", "The response was not an HTML document, so it was not inspected.", [(*check, CATEGORY)])
        res.data = base_data
        return res

    result = ModuleResult(module="mixed_content")
    soup = BeautifulSoup(html, "html.parser")
    base_tag = soup.find("base", href=True)
    base = urljoin(base_url, base_tag["href"]) if base_tag else base_url

    def resolve(u: str | None) -> str | None:
        if not u:
            return None
        return urljoin(base, u.strip())

    active, passive, forms = [], [], []

    def add(bucket, tag, attr, url):
        if _is_http(url) and len(bucket) < 200:
            bucket.append({"tag": tag, "attribute": attr, "url": _short(url)})

    for t in soup.find_all("script", src=True):
        add(active, "script", "src", resolve(t["src"]))
    for t in soup.find_all("iframe", src=True):
        add(active, "iframe", "src", resolve(t["src"]))
    for t in soup.find_all(["embed"], src=True):
        add(active, "embed", "src", resolve(t["src"]))
    for t in soup.find_all("object", data=True):
        add(active, "object", "data", resolve(t["data"]))
    for t in soup.find_all("link", href=True):
        rel = " ".join(t.get("rel", [])).lower()
        if any(r in rel for r in ("stylesheet", "preload", "modulepreload", "manifest")):
            add(active, "link", "href", resolve(t["href"]))
        elif "icon" in rel:
            add(passive, "link", "href", resolve(t["href"]))
    for t in soup.find_all(["img", "audio", "video", "source", "track"], src=True):
        add(passive, t.name, "src", resolve(t["src"]))
    for t in soup.find_all("img", srcset=True):
        for cand in str(t["srcset"]).split(","):
            parts = cand.strip().split()
            if parts:
                add(passive, "img", "srcset", resolve(parts[0]))
    for t in soup.find_all("form", action=True):
        add(forms, "form", "action", resolve(t["action"]))

    limitations = list(MIXED_CONTENT_LIMITATIONS)
    upgrade = bool(csp and "upgrade-insecure-requests" in parse_csp(csp))
    if upgrade:
        limitations.append("The CSP contains upgrade-insecure-requests, so supporting browsers rewrite these URLs to https at load time.")
    result.data = {"active": active[:MAX_EXAMPLES], "passive": passive[:MAX_EXAMPLES], "forms": forms[:MAX_EXAMPLES],
                   "counts": {"active": len(active), "passive": len(passive), "forms": len(forms)},
                   "truncated": truncated, "limitations": limitations, "upgrade_insecure_requests": upgrade}

    if not (active or passive or forms):
        detail = "No http:// resources were found in the inspected HTML."
        if truncated:
            detail += " The response was truncated, so later parts of the page were not inspected."
        result.add(CheckResult(*check, CATEGORY, "passed", detail))
        return result

    parts = []
    if active:
        parts.append(f"{len(active)} active resource(s) (scripts, stylesheets, frames)")
    if passive:
        parts.append(f"{len(passive)} passive resource(s) (images, media)")
    if forms:
        parts.append(f"{len(forms)} form(s) posting to http://")
    sev = "medium" if (active or forms) else "low"
    f = Finding("mixed.content", "Mixed content: HTTP resources referenced by an HTTPS page", sev, CATEGORY,
                "The HTML references " + ", ".join(parts) + ". Examples: " +
                "; ".join(f"<{e['tag']} {e['attribute']}> {e['url']}" for e in (active + forms + passive)[:3]) + ".",
                "Browsers block or warn about insecure subresources. Anything loaded over HTTP can be modified by a network attacker, and insecure form targets send user input unencrypted.",
                "Load every resource over https:// (or use relative URLs) and consider the upgrade-insecure-requests CSP directive as a safety net.",
                "Content-Security-Policy: upgrade-insecure-requests",
                {"counts": result.data["counts"], "examples": (active + forms + passive)[:5],
                 "mitigated_by_upgrade_insecure_requests": upgrade})
    result.add(CheckResult(*check, CATEGORY, "failed", "; ".join(parts)), f)
    return result
