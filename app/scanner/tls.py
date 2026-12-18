"""Genuine TLS inspection using Python's ``ssl`` module.

* The primary handshake uses full certificate + hostname verification. We never
  disable verification to "make a scan succeed".
* If verification fails we classify *why* (expired, hostname mismatch, untrusted,
  not yet valid) from OpenSSL's verify code. To still show the user *which*
  certificate was presented, a second, clearly separated diagnostic handshake
  reads (never trusts) the certificate. Its data is labelled
  ``details_source = "unverified_inspection"`` and nothing is ever sent over it.
* Only the protocol version *negotiated* with this client is reported. Supported
  versions are NOT enumerated.
"""
from __future__ import annotations

import math
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from app.scanner.types import CheckResult, Finding, ModuleResult
from app.security.ssrf_protection import (
    BlockedTargetError,
    DNSResolutionError,
    connect_pinned,
    resolve_host,
)

CATEGORY = "TLS / SSL"

# OpenSSL X509_V_ERR_* codes
_EXPIRED = {10}
_NOT_YET_VALID = {9}
_HOSTNAME = {62, 64, 65}          # hostname / IP / email mismatch
_UNTRUSTED = {2, 18, 19, 20, 21, 27, 7, 24}  # self-signed, unknown issuer, bad chain, bad signature, ...

STATE_LABELS = {
    "valid": "Valid certificate",
    "expired": "Expired certificate",
    "not_yet_valid": "Certificate not yet valid",
    "hostname_mismatch": "Hostname mismatch",
    "untrusted": "Untrusted certificate",
    "tls_failure": "TLS connection failure",
    "https_unavailable": "HTTPS not available",
    "not_tested": "Not tested",
}


def _flatten_name(rdns) -> tuple[str, str | None]:
    parts, cn = [], None
    for rdn in rdns or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
            if key == "commonName":
                cn = value
    return ", ".join(parts), cn


def _utc(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _days_remaining(not_after: datetime) -> int:
    return math.floor((not_after - datetime.now(timezone.utc)).total_seconds() / 86400)


def _details_from_peercert(cert: dict[str, Any]) -> dict[str, Any]:
    subject, subject_cn = _flatten_name(cert.get("subject"))
    issuer, issuer_cn = _flatten_name(cert.get("issuer"))
    not_before = _utc(ssl.cert_time_to_seconds(cert["notBefore"]))
    not_after = _utc(ssl.cert_time_to_seconds(cert["notAfter"]))
    san = [f"{k}:{v}" for k, v in cert.get("subjectAltName", ())]
    return {
        "subject": subject, "subject_cn": subject_cn, "issuer": issuer, "issuer_cn": issuer_cn,
        "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
        "days_remaining": _days_remaining(not_after), "san": san[:30],
    }


def _details_from_der(der: bytes) -> dict[str, Any] | None:
    """Parse a certificate for display only (used when verification failed)."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:      # optional dependency: details are simply omitted
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return None

    def cn(name):
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else None

    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    san: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san += [f"DNS:{v}" for v in ext.get_values_for_type(x509.DNSName)]
        san += [f"IP Address:{v}" for v in ext.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    return {
        "subject": cert.subject.rfc4514_string(), "subject_cn": cn(cert.subject),
        "issuer": cert.issuer.rfc4514_string(), "issuer_cn": cn(cert.issuer),
        "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
        "days_remaining": _days_remaining(not_after), "san": san[:30],
    }


def _classify_verification_error(exc: ssl.SSLCertVerificationError) -> str:
    code = getattr(exc, "verify_code", 0)
    if code in _EXPIRED:
        return "expired"
    if code in _NOT_YET_VALID:
        return "not_yet_valid"
    if code in _HOSTNAME:
        return "hostname_mismatch"
    if code in _UNTRUSTED:
        return "untrusted"
    msg = (exc.verify_message or "").lower()
    if "expired" in msg:
        return "expired"
    if "hostname" in msg or "ip address mismatch" in msg:
        return "hostname_mismatch"
    return "untrusted"


def _context(settings, verify: bool) -> ssl.SSLContext:
    if verify:
        ctx = ssl.create_default_context(cafile=settings.ca_file)
    else:   # diagnostic read of the presented certificate only
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _inspect_unverified(host, port, ips, settings) -> dict[str, Any] | None:
    """Read the certificate the server presents without trusting it. No data is sent."""
    sock = None
    try:
        sock, _ = connect_pinned(host, port, ips, settings.connect_timeout, settings)
        with _context(settings, verify=False).wrap_socket(sock, server_hostname=host) as ssock:
            sock = None
            details = _details_from_der(ssock.getpeercert(binary_form=True) or b"") or {}
            details["protocol"] = ssock.version()
            cipher = ssock.cipher()
            details["cipher"] = f"{cipher[0]} ({cipher[2]}-bit)" if cipher else None
            return details
    except (OSError, ssl.SSLError, BlockedTargetError):
        return None
    finally:
        if sock is not None:
            sock.close()


def _add(result: ModuleResult, check: CheckResult, finding: Finding | None) -> None:
    """Add a check; reuse an existing finding if the same underlying issue was already recorded."""
    if finding is not None:
        existing = {f.key for f in result.findings}
        if finding.key in existing:
            check.finding_key = finding.key
            result.checks.append(check)
            return
    result.add(check, finding)


def analyze_tls(host: str, port: int, settings) -> ModuleResult:
    result = ModuleResult(module="tls")
    data: dict[str, Any] = {"host": host, "port": port, "state": "not_tested", "state_label": STATE_LABELS["not_tested"],
                            "verified": False, "https_available": None, "protocol": None, "cipher": None,
                            "subject": None, "subject_cn": None, "issuer": None, "issuer_cn": None,
                            "not_before": None, "not_after": None, "days_remaining": None, "san": [],
                            "verification_error": None, "details_source": None,
                            "note": "Only the protocol version negotiated with this scanner is reported; supported TLS versions were not enumerated."}
    result.data = data
    check_defs = [
        ("tls.https_available", "HTTPS available"),
        ("tls.certificate_trust", "Certificate trusted and matches hostname"),
        ("tls.expiry", "Certificate expiry"),
        ("tls.protocol", "Negotiated TLS protocol"),
    ]

    def skip(reason: str) -> ModuleResult:
        data["note"] = reason
        res = ModuleResult.skipped("tls", reason, [(c, n, CATEGORY) for c, n in check_defs])
        res.data = data
        return res

    try:
        ips = resolve_host(host, port, settings)
    except (BlockedTargetError, DNSResolutionError) as exc:
        return skip(str(exc))

    ctx = _context(settings, verify=True)
    state = "not_tested"
    sock = None
    try:
        sock, _ = connect_pinned(host, port, ips, settings.connect_timeout, settings)
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        sock = None
        with ssock:
            cert = ssock.getpeercert() or {}
            data["protocol"] = ssock.version()
            cipher = ssock.cipher()
            data["cipher"] = f"{cipher[0]} ({cipher[2]}-bit)" if cipher else None
            data.update(_details_from_peercert(cert))
            data["verified"] = True
            data["details_source"] = "verified_handshake"
            state = "valid"
        data["https_available"] = True
    except ssl.SSLCertVerificationError as exc:
        state = _classify_verification_error(exc)
        data["https_available"] = True
        data["verification_error"] = exc.verify_message or str(exc)
        details = _inspect_unverified(host, port, ips, settings)
        if details:
            data.update(details)
            data["details_source"] = "unverified_inspection"
    except ConnectionRefusedError:
        state = "https_unavailable"
        data["https_available"] = False
        data["verification_error"] = "Connection refused: nothing is listening for HTTPS on this port."
    except (socket.timeout, TimeoutError):
        return skip(f"Connection to port {port} timed out; TLS was not tested.")
    except ssl.SSLError as exc:
        if "timed out" in str(exc).lower():
            return skip(f"TLS handshake with port {port} timed out; TLS was not tested.")
        state = "tls_failure"
        data["https_available"] = True
        data["verification_error"] = str(exc)
    except BlockedTargetError as exc:
        return skip(str(exc))
    except OSError as exc:
        return skip(f"Could not connect to port {port} ({exc}); TLS was not tested.")
    finally:
        if sock is not None:
            sock.close()

    data["state"] = state
    data["state_label"] = STATE_LABELS[state]
    _build_checks(result, data, state)
    return result


def _build_checks(result: ModuleResult, data: dict[str, Any], state: str) -> None:
    host, port = data["host"], data["port"]
    evidence_base = {"host": host, "port": port, "state": state}

    # 1. HTTPS available
    if state == "https_unavailable":
        f = Finding(
            key="tls.https_unavailable", title="HTTPS is not available", severity="high", category=CATEGORY,
            description=f"The scanner could not open an HTTPS connection to {host}:{port} (connection refused).",
            why_it_matters="Without HTTPS all traffic, including credentials and cookies, travels unencrypted and can be read or modified in transit.",
            remediation="Install a TLS certificate and serve the site over HTTPS, then redirect all HTTP traffic to HTTPS.",
            example="# nginx\nlisten 443 ssl;\nssl_certificate     /etc/ssl/certs/site.pem;\nssl_certificate_key /etc/ssl/private/site.key;",
            evidence=evidence_base,
        )
        _add(result, CheckResult("tls.https_available", "HTTPS available", CATEGORY, "failed", "Connection refused on the HTTPS port."), f)
        for cid, name in (("tls.certificate_trust", "Certificate trusted and matches hostname"),
                          ("tls.expiry", "Certificate expiry"), ("tls.protocol", "Negotiated TLS protocol")):
            _add(result, CheckResult(cid, name, CATEGORY, "not_tested", "HTTPS is not available."), None)
        return

    _add(result, CheckResult("tls.https_available", "HTTPS available", CATEGORY, "passed", "A TLS connection could be established."), None)

    # 2. trust / hostname
    trust_findings = {
        "expired": ("tls.certificate.expired", "TLS certificate has expired", "The certificate presented by the server is past its expiry date.",
                    "Browsers show a full-page warning for expired certificates and users cannot safely reach the site; attackers can also exploit users who click through.",
                    "Renew the certificate now and enable automatic renewal (for example Let's Encrypt with certbot or acme.sh).",
                    "sudo certbot renew --dry-run"),
        "not_yet_valid": ("tls.certificate.not_yet_valid", "TLS certificate is not yet valid", "The certificate's validity period has not started (check the server clock and certificate dates).",
                          "Clients reject the certificate, making the site unreachable over HTTPS.",
                          "Check the server clock and reissue the certificate if necessary.", ""),
        "hostname_mismatch": ("tls.certificate.hostname_mismatch", "TLS certificate does not match the hostname",
                              f"The certificate is not valid for '{host}' (hostname verification failed).",
                              "Clients cannot confirm they are talking to the intended server, so browsers block the connection and users may be exposed to impersonation.",
                              "Issue a certificate that lists this hostname in its Subject Alternative Names.",
                              "certbot certonly -d example.com -d www.example.com"),
        "untrusted": ("tls.certificate.untrusted", "TLS certificate is not trusted",
                      "The certificate chain could not be verified against the system trust store (self-signed certificate, unknown issuer or incomplete chain).",
                      "Visitors see security warnings and cannot verify the server's identity.",
                      "Use a certificate from a public CA and make sure the server sends the full chain (leaf + intermediates).",
                      "ssl_certificate /etc/ssl/fullchain.pem;  # leaf + intermediates"),
        "tls_failure": ("tls.handshake_failure", "TLS handshake failed", "The server accepted the connection but the TLS handshake failed.",
                        "Clients may be unable to connect securely. Common causes are obsolete protocol versions or cipher configuration.",
                        "Enable TLS 1.2 and TLS 1.3 with modern ciphers and disable SSLv3, TLS 1.0 and TLS 1.1.",
                        "ssl_protocols TLSv1.2 TLSv1.3;"),
    }
    if state == "valid":
        _add(result, CheckResult("tls.certificate_trust", "Certificate trusted and matches hostname", CATEGORY, "passed",
                                 "Certificate chain and hostname verified."), None)
    else:
        key, title, desc, why, fix, example = trust_findings[state]
        ev = dict(evidence_base, verification_error=data.get("verification_error"), issuer=data.get("issuer"),
                  subject=data.get("subject"), not_after=data.get("not_after"))
        f = Finding(key=key, title=title, severity="high" if state != "tls_failure" else "medium", category=CATEGORY,
                    description=desc + (f" Verification message: {data['verification_error']}" if data.get("verification_error") else ""),
                    why_it_matters=why, remediation=fix, example=example, evidence=ev)
        _add(result, CheckResult("tls.certificate_trust", "Certificate trusted and matches hostname", CATEGORY, "failed",
                                 data.get("verification_error") or STATE_LABELS[state]), f)

    # 3. expiry
    days = data.get("days_remaining")
    if days is None:
        _add(result, CheckResult("tls.expiry", "Certificate expiry", CATEGORY, "not_tested",
                                 "The certificate dates could not be read."), None)
    elif days < 0:
        f = Finding(key="tls.certificate.expired", title="TLS certificate has expired", severity="high", category=CATEGORY,
                    description=trust_findings["expired"][2], why_it_matters=trust_findings["expired"][3],
                    remediation=trust_findings["expired"][4], example=trust_findings["expired"][5],
                    evidence=dict(evidence_base, not_after=data["not_after"], days_remaining=days))
        _add(result, CheckResult("tls.expiry", "Certificate expiry", CATEGORY, "failed", f"Expired {abs(days)} day(s) ago."), f)
    elif days <= 30:
        sev = "medium" if days <= 14 else "low"
        f = Finding(key="tls.certificate.expiring_soon", title=f"TLS certificate expires in {days} day(s)", severity=sev, category=CATEGORY,
                    description=f"The certificate expires on {data['not_after']} ({days} days from now).",
                    why_it_matters="If the certificate is not renewed in time the site will become unreachable over HTTPS.",
                    remediation="Renew the certificate and automate renewal with monitoring/alerting.",
                    example="0 3 * * * certbot renew --quiet", evidence=dict(evidence_base, not_after=data["not_after"], days_remaining=days))
        _add(result, CheckResult("tls.expiry", "Certificate expiry", CATEGORY, "failed", f"Expires in {days} day(s)."), f)
    else:
        _add(result, CheckResult("tls.expiry", "Certificate expiry", CATEGORY, "passed", f"{days} days remaining."), None)

    # 4. protocol
    proto = data.get("protocol")
    if not proto:
        _add(result, CheckResult("tls.protocol", "Negotiated TLS protocol", CATEGORY, "not_tested",
                                 "No protocol was negotiated, so none could be evaluated."), None)
    elif proto in ("TLSv1.2", "TLSv1.3"):
        _add(result, CheckResult("tls.protocol", "Negotiated TLS protocol", CATEGORY, "passed", f"Negotiated {proto}."), None)
    else:
        f = Finding(key="tls.protocol.legacy", title=f"Legacy TLS protocol negotiated ({proto})", severity="high", category=CATEGORY,
                    description=f"The server negotiated {proto}, which is deprecated.",
                    why_it_matters="Legacy protocols contain known weaknesses and are rejected by modern clients and compliance standards.",
                    remediation="Disable TLS 1.0/1.1 and SSLv3; enable TLS 1.2 and TLS 1.3.", example="ssl_protocols TLSv1.2 TLSv1.3;",
                    evidence=dict(evidence_base, protocol=proto))
        _add(result, CheckResult("tls.protocol", "Negotiated TLS protocol", CATEGORY, "failed", f"Negotiated {proto}."), f)
