"""Syntactic URL validation (no network access).

DNS/IP validation lives in ``ssrf_protection``. This module only decides
whether a string is an acceptable http(s) URL for a scan.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x20\x7f\\]")
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".lan", ".home.arpa", ".intranet")
_LOCAL_NAMES = {"localhost", "metadata.google.internal", "metadata"}


class URLValidationError(ValueError):
    """The supplied URL is not acceptable."""


@dataclass(frozen=True)
class ValidatedURL:
    scheme: str
    host: str          # lowercase, IDNA/punycode, no brackets
    port: int
    path: str = "/"    # path + query, always starts with "/"

    @property
    def default_port(self) -> int:
        return 443 if self.scheme == "https" else 80

    @property
    def host_header(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        return h if self.port == self.default_port else f"{h}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host_header}"

    @property
    def url(self) -> str:
        return self.origin + self.path

    def with_path(self, path: str) -> "ValidatedURL":
        return replace(self, path=path if path.startswith("/") else "/" + path)

    def with_scheme(self, scheme: str, port: int | None = None) -> "ValidatedURL":
        return replace(self, scheme=scheme, port=port if port is not None else (443 if scheme == "https" else 80))


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_and_validate_url(raw: str, settings=None, assume_https: bool = True) -> ValidatedURL:
    """Validate ``raw`` and return a normalised ``ValidatedURL``.

    Rules: http/https only, no credentials, sane hostname, allowed port, bounded length,
    no control characters/backslashes, no purely numeric hostnames such as ``2130706433``.
    A missing scheme defaults to https when ``assume_https`` is true.
    """
    if not isinstance(raw, str):
        raise URLValidationError("URL must be a string.")
    raw = raw.strip()
    if not raw:
        raise URLValidationError("Please enter a URL.")
    if len(raw) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL is too long (maximum {MAX_URL_LENGTH} characters).")
    if _FORBIDDEN_CHARS_RE.search(raw):
        raise URLValidationError("URL contains whitespace, control characters or backslashes.")

    if "://" not in raw:
        if not assume_https:
            raise URLValidationError("URL must start with http:// or https://.")
        raw = "https://" + raw

    try:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise URLValidationError("Only http:// and https:// URLs are supported.")
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            raise URLValidationError("URLs containing credentials (user:password@) are not allowed.")
        hostname = parts.hostname
        port = parts.port  # may raise ValueError
    except URLValidationError:
        raise
    except ValueError as exc:
        raise URLValidationError(f"URL could not be parsed: {exc}") from exc

    if not hostname:
        raise URLValidationError("URL has no hostname.")
    hostname = hostname.rstrip(".").lower()

    if not _is_ip_literal(hostname):
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise URLValidationError("Hostname is not valid.") from exc
        if len(hostname) > 253:
            raise URLValidationError("Hostname is too long.")
        labels = hostname.split(".")
        if not all(_LABEL_RE.match(label) for label in labels):
            raise URLValidationError("Hostname contains invalid characters.")
        if labels[-1].isdigit():
            raise URLValidationError("Numeric hostnames in non-standard IP notation are not allowed.")
        allow_private = bool(settings and settings.allow_private_targets)
        if not allow_private and (hostname in _LOCAL_NAMES or hostname.endswith(_LOCAL_SUFFIXES)):
            raise URLValidationError("Local or internal hostnames are not allowed.")

    if port is None:
        port = 443 if scheme == "https" else 80
    if not (1 <= port <= 65535):
        raise URLValidationError("Port is out of range.")
    allowed = getattr(settings, "allowed_ports", None) if settings is not None else None
    if allowed is not None and port not in allowed:
        raise URLValidationError(
            "Port %d is not allowed. Allowed ports: %s." % (port, ", ".join(str(p) for p in allowed))
        )

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return ValidatedURL(scheme=scheme, host=hostname, port=port, path=path)
