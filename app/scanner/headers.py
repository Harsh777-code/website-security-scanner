"""HTTP security header analysis.

Operates on the headers of a *real* response. For each header we report the actual
value, a status (present / missing / misconfigured / not_applicable), a severity,
an explanation and a recommended configuration. Valid alternatives are respected
(for example CSP ``frame-ancestors`` satisfies the clickjacking protection that
``X-Frame-Options`` provides).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.scanner.types import SEVERITY_RANK, CheckResult, Finding, ModuleResult

MAX_VALUE_LEN = 600

HEADER_ORDER = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]

# why it matters / how to fix / example, per header
HEADER_GUIDE: dict[str, dict[str, str]] = {
    "Content-Security-Policy": {
        "why": "CSP limits where scripts, frames and other resources may load from, which greatly reduces the impact of cross-site scripting (XSS) and data injection.",
        "fix": "Define a restrictive policy. Prefer nonces or hashes over 'unsafe-inline', avoid wildcard sources, and add object-src 'none', base-uri 'self' and frame-ancestors.",
        "example": "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        "recommended": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    },
    "Strict-Transport-Security": {
        "why": "HSTS tells browsers to use HTTPS only, which prevents protocol-downgrade and cookie-hijacking attacks on first-party traffic.",
        "fix": "Send HSTS on all HTTPS responses with a max-age of at least one year. Add includeSubDomains once every subdomain supports HTTPS.",
        "example": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "recommended": "max-age=31536000; includeSubDomains",
    },
    "X-Content-Type-Options": {
        "why": "Without 'nosniff' some browsers guess content types, which can turn an uploaded or reflected file into executable script.",
        "fix": "Send X-Content-Type-Options: nosniff on all responses.",
        "example": "X-Content-Type-Options: nosniff",
        "recommended": "nosniff",
    },
    "X-Frame-Options": {
        "why": "Pages that can be framed by other sites are exposed to clickjacking, where users are tricked into clicking hidden UI.",
        "fix": "Send X-Frame-Options: DENY or SAMEORIGIN, or (preferred) a CSP frame-ancestors directive.",
        "example": "X-Frame-Options: SAMEORIGIN   (or)   Content-Security-Policy: frame-ancestors 'self'",
        "recommended": "DENY or SAMEORIGIN (or CSP frame-ancestors)",
    },
    "Referrer-Policy": {
        "why": "Controls how much of the page URL is sent to other sites in the Referer header. URLs can contain tokens, ids or private paths.",
        "fix": "Use a privacy-preserving value such as strict-origin-when-cross-origin or no-referrer.",
        "example": "Referrer-Policy: strict-origin-when-cross-origin",
        "recommended": "strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "why": "Lets you disable powerful browser features (camera, microphone, geolocation...) for your pages and embedded frames.",
        "fix": "Disable features your site does not use and avoid granting features to every origin (*).",
        "example": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "recommended": "camera=(), microphone=(), geolocation=()",
    },
    "Cross-Origin-Opener-Policy": {
        "why": "Isolates your browsing context from windows opened by or opening other origins, mitigating cross-origin attacks such as XS-Leaks and Spectre-style side channels.",
        "fix": "Send COOP same-origin unless the site relies on cross-origin popups (then use same-origin-allow-popups).",
        "example": "Cross-Origin-Opener-Policy: same-origin",
        "recommended": "same-origin",
    },
    "Cross-Origin-Resource-Policy": {
        "why": "Stops other origins from embedding your resources (images, scripts, data) without permission, limiting cross-origin leaks.",
        "fix": "Send same-origin or same-site for private resources. cross-origin is correct for deliberately public assets.",
        "example": "Cross-Origin-Resource-Policy: same-origin",
        "recommended": "same-origin or same-site",
    },
    "Cross-Origin-Embedder-Policy": {
        "why": "Together with COOP it enables cross-origin isolation, needed only for features such as SharedArrayBuffer. It is optional hardening and can break third-party embeds.",
        "fix": "Only deploy if you need cross-origin isolation: require-corp or credentialless.",
        "example": "Cross-Origin-Embedder-Policy: require-corp",
        "recommended": "require-corp (only if cross-origin isolation is needed)",
    },
}


@dataclass
class Verdict:
    status: str                      # present | missing | misconfigured | not_applicable
    severity: str = "info"
    explanation: str = ""
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    shown_value: str | None = None   # override for display (e.g. alternative config)


def _worst(severities: list[str]) -> str:
    return min(severities, key=lambda s: SEVERITY_RANK[s]) if severities else "info"


# ----------------------------------------------------------------------------- CSP
def parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives.setdefault(name, tokens[1:])   # first occurrence wins (per spec)
    return directives


def _analyze_csp(value: str | None, report_only: str | None) -> Verdict:
    if not value:
        notes = []
        if report_only:
            notes.append("A Content-Security-Policy-Report-Only header is present, but it only reports violations and does not enforce anything.")
        return Verdict("missing", "medium", "No enforced Content-Security-Policy header was returned.", notes=notes)

    d = parse_csp(value)
    issues: list[tuple[str, str]] = []
    notes: list[str] = []
    script_src = d.get("script-src", d.get("default-src"))
    if script_src is None:
        issues.append(("low", "Neither script-src nor default-src is defined, so scripts are not restricted by this policy."))
    else:
        toks = [t.lower() for t in script_src]
        has_nonce_or_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in toks)
        strict_dynamic = "'strict-dynamic'" in toks
        if "'unsafe-inline'" in toks and not (has_nonce_or_hash or strict_dynamic):
            issues.append(("medium", "script sources allow 'unsafe-inline' without a nonce or hash, which largely defeats XSS protection."))
        if "'unsafe-eval'" in toks:
            issues.append(("low", "script sources allow 'unsafe-eval'."))
        if not strict_dynamic:
            broad = [t for t in toks if t in ("*", "http:", "data:")]
            if broad:
                issues.append(("medium", f"script sources contain overly broad entries ({', '.join(broad)})."))
            elif "https:" in toks:
                issues.append(("low", "script sources allow any https: origin."))
    if "object-src" not in d and "default-src" not in d:
        notes.append("No object-src or default-src: consider object-src 'none'.")
    if "base-uri" not in d:
        notes.append("No base-uri directive: consider base-uri 'self'.")
    if "upgrade-insecure-requests" in d:
        notes.append("upgrade-insecure-requests is set.")
    if not issues:
        return Verdict("present", "info", "An enforced Content-Security-Policy is set and no common weaknesses were found.", notes=notes)
    sev = _worst([s for s, _ in issues])
    return Verdict("misconfigured", sev, "The policy is present but weakened: " + " ".join(m for _, m in issues),
                   issues=[m for _, m in issues], notes=notes)


# ----------------------------------------------------------------------------- HSTS
def _analyze_hsts(value: str | None, is_https: bool) -> Verdict:
    if not is_https:
        return Verdict("not_applicable", "info",
                       "The page was retrieved over plain HTTP; browsers ignore HSTS on HTTP responses, so it could not be evaluated.")
    if not value:
        return Verdict("missing", "medium", "No Strict-Transport-Security header was returned over HTTPS.")
    m = re.search(r"max-age\s*=\s*\"?(\d+)\"?", value, re.I)
    if not m:
        return Verdict("misconfigured", "medium", "HSTS header has no valid max-age directive, so browsers will ignore it.",
                       issues=["missing max-age"])
    age = int(m.group(1))
    notes = []
    if "includesubdomains" not in value.lower():
        notes.append("includeSubDomains is not set (optional; only enable if all subdomains support HTTPS).")
    if age == 0:
        return Verdict("misconfigured", "medium", "max-age=0 instructs browsers to delete the HSTS policy, i.e. HSTS is disabled.",
                       issues=["max-age=0"], notes=notes)
    if age < 15552000:   # 180 days
        return Verdict("misconfigured", "low",
                       f"max-age is {age} seconds ({age // 86400} days), which is shorter than the commonly recommended 6-12 months.",
                       issues=["short max-age"], notes=notes)
    return Verdict("present", "info", f"HSTS is enabled with max-age of {age // 86400} days.", notes=notes)


# ----------------------------------------------------------------------------- others
def _analyze_xcto(value: str | None) -> Verdict:
    if not value:
        return Verdict("missing", "low", "X-Content-Type-Options: nosniff was not returned.")
    tokens = [t.strip().lower() for t in value.split(",")]
    if "nosniff" in tokens:
        return Verdict("present", "info", "nosniff is set.")
    return Verdict("misconfigured", "low", f"Unexpected value '{value[:60]}'; only 'nosniff' is valid.", issues=["invalid value"])


def _analyze_xfo(value: str | None, csp: str | None) -> Verdict:
    fa = parse_csp(csp).get("frame-ancestors") if csp else None
    if not value:
        if fa is not None:
            return Verdict("present", "info",
                           "X-Frame-Options is not set, but clickjacking protection is provided by the CSP frame-ancestors directive (a valid, modern alternative).",
                           notes=[f"frame-ancestors {' '.join(fa)}"], shown_value=None)
        return Verdict("missing", "medium", "Neither X-Frame-Options nor a CSP frame-ancestors directive was returned, so the page may be framed by other sites.")
    tokens = {t.strip().upper() for t in value.split(",") if t.strip()}
    if tokens <= {"DENY", "SAMEORIGIN"} and len(tokens) == 1:
        return Verdict("present", "info", f"X-Frame-Options is {next(iter(tokens))}.")
    if any(t.startswith("ALLOW-FROM") for t in tokens):
        if fa is not None:
            return Verdict("present", "info", "X-Frame-Options uses the obsolete ALLOW-FROM, but CSP frame-ancestors is present and takes precedence in modern browsers.")
        return Verdict("misconfigured", "low", "ALLOW-FROM is obsolete and ignored by modern browsers; use CSP frame-ancestors instead.", issues=["ALLOW-FROM"])
    return Verdict("misconfigured", "low", f"Unexpected or conflicting value '{value[:60]}'. Valid values are DENY and SAMEORIGIN.", issues=["invalid value"])


_REFERRER_VALID = {"no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin",
                   "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"}
_REFERRER_WEAK = {"unsafe-url", "no-referrer-when-downgrade"}


def _analyze_referrer(value: str | None) -> Verdict:
    if not value:
        return Verdict("missing", "low", "No Referrer-Policy was returned. Modern browsers default to strict-origin-when-cross-origin, but older ones may leak full URLs.")
    tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
    valid = [t for t in tokens if t in _REFERRER_VALID]
    if not valid:
        return Verdict("misconfigured", "low", f"'{value[:60]}' is not a recognised Referrer-Policy value, so browsers will ignore it.", issues=["invalid value"])
    effective = valid[-1]    # the last recognised token wins (fallback list semantics)
    if effective in _REFERRER_WEAK:
        return Verdict("misconfigured", "low", f"'{effective}' can send full URLs to other origins.", issues=[effective])
    return Verdict("present", "info", f"Effective policy is {effective}.")


_PERMISSIONS_WILDCARD_RE = re.compile(r"\b(camera|microphone|geolocation|payment|usb)\s*=\s*\*")


def _analyze_permissions(value: str | None) -> Verdict:
    if not value:
        return Verdict("missing", "low", "No Permissions-Policy header was returned.")
    if not value.strip():
        return Verdict("misconfigured", "low", "Permissions-Policy is empty.", issues=["empty"])
    m = _PERMISSIONS_WILDCARD_RE.search(value.lower())
    if m:
        return Verdict("misconfigured", "low", f"Sensitive feature '{m.group(1)}' is granted to every origin (*).", issues=[m.group(0)])
    return Verdict("present", "info", "A Permissions-Policy is set.")


def _analyze_coop(value: str | None) -> Verdict:
    if not value:
        return Verdict("missing", "low", "No Cross-Origin-Opener-Policy header was returned.")
    v = value.strip().lower().split(";")[0].strip()
    if v in ("same-origin", "same-origin-allow-popups", "noopener-allow-popups"):
        return Verdict("present", "info", f"COOP is {v}.")
    if v == "unsafe-none":
        return Verdict("misconfigured", "low", "COOP is explicitly set to unsafe-none, which disables isolation (the browser default).", issues=["unsafe-none"])
    return Verdict("misconfigured", "low", f"Unrecognised COOP value '{value[:60]}'.", issues=["invalid value"])


def _analyze_corp(value: str | None) -> Verdict:
    if not value:
        return Verdict("missing", "low", "No Cross-Origin-Resource-Policy header was returned.")
    v = value.strip().lower()
    if v in ("same-origin", "same-site"):
        return Verdict("present", "info", f"CORP is {v}.")
    if v == "cross-origin":
        return Verdict("present", "info", "CORP is cross-origin, which is a deliberate and valid choice for public assets.")
    return Verdict("misconfigured", "low", f"Unrecognised CORP value '{value[:60]}'.", issues=["invalid value"])


def _analyze_coep(value: str | None) -> Verdict:
    if not value:
        return Verdict("missing", "info", "No Cross-Origin-Embedder-Policy header was returned. This header is only needed for cross-origin isolation and is not a baseline requirement.")
    v = value.strip().lower().split(";")[0].strip()
    if v in ("require-corp", "credentialless", "unsafe-none"):
        return Verdict("present", "info", f"COEP is {v}.")
    return Verdict("misconfigured", "low", f"Unrecognised COEP value '{value[:60]}'.", issues=["invalid value"])


def _truncate(value: str | None) -> str | None:
    if value is None:
        return None
    return value if len(value) <= MAX_VALUE_LEN else value[:MAX_VALUE_LEN] + "…"


def analyze_headers(headers: dict[str, str], is_https: bool) -> ModuleResult:
    """``headers`` is a lower-case name -> combined value mapping from a real response."""
    csp = headers.get("content-security-policy")
    verdicts: dict[str, Verdict] = {
        "Content-Security-Policy": _analyze_csp(csp, headers.get("content-security-policy-report-only")),
        "Strict-Transport-Security": _analyze_hsts(headers.get("strict-transport-security"), is_https),
        "X-Content-Type-Options": _analyze_xcto(headers.get("x-content-type-options")),
        "X-Frame-Options": _analyze_xfo(headers.get("x-frame-options"), csp),
        "Referrer-Policy": _analyze_referrer(headers.get("referrer-policy")),
        "Permissions-Policy": _analyze_permissions(headers.get("permissions-policy")),
        "Cross-Origin-Opener-Policy": _analyze_coop(headers.get("cross-origin-opener-policy")),
        "Cross-Origin-Resource-Policy": _analyze_corp(headers.get("cross-origin-resource-policy")),
        "Cross-Origin-Embedder-Policy": _analyze_coep(headers.get("cross-origin-embedder-policy")),
    }

    result = ModuleResult(module="headers")
    entries = []
    for name in HEADER_ORDER:
        v = verdicts[name]
        guide = HEADER_GUIDE[name]
        actual = headers.get(name.lower())
        entries.append({
            "name": name,
            "value": _truncate(actual),
            "status": v.status,
            "severity": v.severity,
            "explanation": v.explanation,
            "recommended": guide["recommended"],
            "notes": v.notes,
        })
        check_id = f"header.{name.lower()}"
        category = "HTTP security headers"
        if v.status == "not_applicable":
            result.add(CheckResult(check_id, name, category, "not_tested", v.explanation))
        elif v.status == "present":
            result.add(CheckResult(check_id, name, category, "passed", v.explanation))
        elif v.severity == "info":
            result.add(CheckResult(check_id, name, category, "info", v.explanation))
        else:
            kind = "misconfigured" if v.status == "misconfigured" else "missing"
            title = f"{name} header {'is misconfigured' if kind == 'misconfigured' else 'is missing'}"
            finding = Finding(
                key=f"header.{name.lower()}.{kind}",
                title=title,
                severity=v.severity,
                category=category,
                description=v.explanation,
                why_it_matters=guide["why"],
                remediation=guide["fix"],
                example=guide["example"],
                evidence={"header": name, "observed_value": _truncate(actual), "issues": v.issues},
            )
            result.add(CheckResult(check_id, name, category, "failed", v.explanation), finding)
    result.data = {"headers": entries, "scanned_over": "https" if is_https else "http"}
    return result
