"""Cookie attribute analysis from real ``Set-Cookie`` headers.

Cookie *values* are discarded while parsing and are never stored or returned.
"""
from __future__ import annotations

import re
from typing import Any

from app.scanner.types import CheckResult, Finding, ModuleResult

CATEGORY = "Cookie security"
_SESSION_LIKE = re.compile(r"(sess|sid\b|auth|token|jwt|login|remember|account|user)", re.I)


def parse_set_cookie(header: str) -> dict[str, Any] | None:
    """Parse one Set-Cookie header into name + attributes (value dropped)."""
    parts = [p.strip() for p in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None
    attrs: dict[str, str | bool] = {}
    for part in parts[1:]:
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[part.lower()] = True
    return {"name": name[:80], "attrs": attrs}


def analyze_cookies(set_cookie_headers: list[str], is_https: bool) -> ModuleResult:
    result = ModuleResult(module="cookies")
    cookies: list[dict[str, Any]] = []
    for raw in set_cookie_headers:
        parsed = parse_set_cookie(raw)
        if parsed is None:
            continue
        a = parsed["attrs"]
        name = parsed["name"]
        samesite = a.get("samesite")
        cookies.append({
            "name": name,
            "secure": "secure" in a,
            "httponly": "httponly" in a,
            "samesite": samesite if isinstance(samesite, str) else None,
            "path": a.get("path") if isinstance(a.get("path"), str) else None,
            "domain_set": "domain" in a,
            "persistent": "expires" in a or "max-age" in a,
            "session_like": bool(_SESSION_LIKE.search(name)),
            "issues": [],
        })
    result.data = {"cookies": cookies, "count": len(cookies), "scanned_over": "https" if is_https else "http",
                   "note": "Only cookies set on the responses fetched during this scan are analysed. Cookie values are never stored."}

    if not cookies:
        for cid, name in (("cookie.secure", "Secure flag"), ("cookie.httponly", "HttpOnly flag"), ("cookie.samesite", "SameSite attribute")):
            result.add(CheckResult(cid, name, CATEGORY, "info", "No Set-Cookie headers were returned by the pages fetched in this scan."))
        return result

    missing_secure, missing_httponly, missing_samesite, none_insecure, bad_prefix = [], [], [], [], []
    for c in cookies:
        if is_https and not c["secure"]:
            missing_secure.append(c)
            c["issues"].append("missing Secure")
        if not c["httponly"]:
            missing_httponly.append(c)
            c["issues"].append("missing HttpOnly")
        ss = (c["samesite"] or "").lower()
        if not c["samesite"]:
            missing_samesite.append(c)
            c["issues"].append("missing SameSite")
        elif ss not in ("strict", "lax", "none"):
            missing_samesite.append(c)
            c["issues"].append("invalid SameSite")
        if ss == "none" and not c["secure"]:
            none_insecure.append(c)
            c["issues"].append("SameSite=None without Secure")
        lname = c["name"].lower()
        if lname.startswith("__host-") and not (c["secure"] and c["path"] == "/" and not c["domain_set"]):
            bad_prefix.append(c)
            c["issues"].append("__Host- prefix rules violated")
        elif lname.startswith("__secure-") and not c["secure"]:
            bad_prefix.append(c)
            c["issues"].append("__Secure- prefix rules violated")

    def names(lst):
        return [c["name"] for c in lst][:20]

    def sev_for(lst, base_low="low", elevated="medium"):
        return elevated if any(c["session_like"] for c in lst) else base_low

    # Secure
    if not is_https:
        result.add(CheckResult("cookie.secure", "Secure flag", CATEGORY, "not_tested",
                               "Pages were retrieved over plain HTTP, so the Secure flag could not be evaluated."))
    elif missing_secure:
        f = Finding("cookie.missing_secure", "Cookies set without the Secure flag", sev_for(missing_secure), CATEGORY,
                    f"{len(missing_secure)} cookie(s) were set over HTTPS without the Secure attribute: {', '.join(names(missing_secure))}.",
                    "Cookies without Secure can be sent over plain HTTP, where a network attacker can read or steal them (including session cookies).",
                    "Add the Secure attribute to every cookie, especially session and authentication cookies.",
                    "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax; Path=/",
                    {"cookies": names(missing_secure)})
        result.add(CheckResult("cookie.secure", "Secure flag", CATEGORY, "failed", f"{len(missing_secure)} cookie(s) lack Secure."), f)
    else:
        result.add(CheckResult("cookie.secure", "Secure flag", CATEGORY, "passed", "All observed cookies carry Secure."))

    # HttpOnly
    if missing_httponly:
        f = Finding("cookie.missing_httponly", "Cookies set without the HttpOnly flag", sev_for(missing_httponly), CATEGORY,
                    f"{len(missing_httponly)} cookie(s) lack HttpOnly: {', '.join(names(missing_httponly))}. Cookies that JavaScript must read (for example some CSRF tokens) may legitimately omit it.",
                    "If the site has an XSS flaw, script running in the page can read cookies that are not HttpOnly and steal sessions.",
                    "Add HttpOnly to cookies that client-side JavaScript does not need to read.",
                    "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax",
                    {"cookies": names(missing_httponly)})
        result.add(CheckResult("cookie.httponly", "HttpOnly flag", CATEGORY, "failed", f"{len(missing_httponly)} cookie(s) lack HttpOnly."), f)
    else:
        result.add(CheckResult("cookie.httponly", "HttpOnly flag", CATEGORY, "passed", "All observed cookies carry HttpOnly."))

    # SameSite (+ SameSite=None without Secure, + prefix rules) are one attribute family
    problems = []
    sev = "low"
    if missing_samesite:
        problems.append(f"{len(missing_samesite)} cookie(s) have no valid SameSite attribute ({', '.join(names(missing_samesite))}); browsers then apply their own default (usually Lax)")
    if none_insecure:
        problems.append(f"{len(none_insecure)} cookie(s) use SameSite=None without Secure ({', '.join(names(none_insecure))}); modern browsers reject these cookies")
        sev = "medium"
    if bad_prefix:
        problems.append(f"{len(bad_prefix)} cookie(s) violate __Host-/__Secure- prefix rules ({', '.join(names(bad_prefix))})")
    if problems:
        f = Finding("cookie.samesite_issues", "Cookies with missing or unsafe SameSite configuration", sev, CATEGORY,
                    "; ".join(problems) + ".",
                    "SameSite limits cross-site sending of cookies and is a key defence against cross-site request forgery (CSRF).",
                    "Set SameSite=Lax (or Strict) explicitly. Use SameSite=None only together with Secure and only when cross-site use is required.",
                    "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax",
                    {"missing_or_invalid": names(missing_samesite), "none_without_secure": names(none_insecure), "prefix_violations": names(bad_prefix)})
        result.add(CheckResult("cookie.samesite", "SameSite attribute", CATEGORY, "failed", problems[0]), f)
    else:
        result.add(CheckResult("cookie.samesite", "SameSite attribute", CATEGORY, "passed", "All observed cookies set a valid SameSite attribute."))
    return result
