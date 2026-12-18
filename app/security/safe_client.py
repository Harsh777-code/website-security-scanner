"""A small HTTP(S) client that is safe to point at user-supplied targets.

Why not ``requests``/``httpx`` directly?  We need to *pin* each connection to an IP
address we validated ourselves (so DNS cannot change between check and use), keep
TLS certificate verification on, and control redirects, body size and time budgets
precisely. The standard library gives us all of that with very little code:

1. ``resolve_host`` -> validated IPs (every hop, every request)
2. ``connect_pinned`` -> TCP connection to the validated IP only
3. ``ssl`` wraps the socket with ``server_hostname=<original host>`` (SNI + verification)
4. ``http.client`` speaks HTTP over that already-connected socket
"""
from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

from app.security.rate_limiter import RequestPacer
from app.security.ssrf_protection import (
    BlockedTargetError,
    DNSResolutionError,
    connect_pinned,
    resolve_host,
)
from app.security.url_validator import URLValidationError, ValidatedURL, parse_and_validate_url

REDIRECT_STATUSES = (301, 302, 303, 307, 308)


class RequestFailed(Exception):
    """A request could not be completed. ``kind`` is machine readable."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind
        self.message = message


@dataclass
class HTTPResponse:
    url: str
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes = b""
    body_read: bool = False
    body_truncated: bool = False
    peer_ip: str = ""
    tls_version: str | None = None
    elapsed_ms: int = 0

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    def headers_combined(self) -> dict[str, str]:
        """Lower-case header map; repeated headers joined with ', ' (not for Set-Cookie)."""
        out: dict[str, str] = {}
        for k, v in self.headers:
            k = k.lower()
            out[k] = f"{out[k]}, {v}" if k in out else v
        return out


@dataclass
class RedirectHop:
    from_url: str
    status: int
    location: str
    to_url: str


@dataclass
class FetchResult:
    chain: list[HTTPResponse] = field(default_factory=list)
    hops: list[RedirectHop] = field(default_factory=list)
    error: RequestFailed | None = None
    stopped_reason: str | None = None   # e.g. "cross_host_redirect"

    @property
    def final(self) -> HTTPResponse | None:
        return self.chain[-1] if self.chain else None

    @property
    def ok(self) -> bool:
        return self.error is None and self.final is not None


def _read_capped(resp: http.client.HTTPResponse, max_bytes: int, deadline: float) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        if time.monotonic() > deadline:
            return b"".join(chunks), True
        chunk = resp.read(min(8192, max_bytes - total))
        if not chunk:
            return b"".join(chunks), False
        chunks.append(chunk)
        total += len(chunk)
    # cap reached: is there more?
    more = resp.read(1)
    return b"".join(chunks), bool(more)


class SafeHTTPClient:
    def __init__(self, settings, pacer: RequestPacer | None = None):
        self.settings = settings
        self.pacer = pacer or RequestPacer(settings.request_min_interval)
        self._ctx = ssl.create_default_context(cafile=settings.ca_file)   # verification ON
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    # ------------------------------------------------------------------ single hop
    def request(
        self,
        target: ValidatedURL,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        max_body: int = 0,
    ) -> HTTPResponse:
        s = self.settings
        started = time.monotonic()
        deadline = started + s.total_request_deadline
        sock = None
        try:
            ips = resolve_host(target.host, target.port, s)      # re-validated every time
            self.pacer.wait()
            sock, peer_ip = connect_pinned(target.host, target.port, ips, s.connect_timeout, s)
            tls_version = None
            if target.scheme == "https":
                sock = self._ctx.wrap_socket(sock, server_hostname=target.host)
                tls_version = sock.version()
            sock.settimeout(s.read_timeout)

            req_headers = {
                "Host": target.host_header,
                "User-Agent": s.user_agent,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "close",
            }
            if headers:
                req_headers.update(headers)

            conn = http.client.HTTPConnection(target.host, target.port)
            conn.sock = sock     # use our pinned, verified socket
            conn.request(method, target.path, headers=req_headers)
            resp = conn.getresponse()

            body, truncated, body_read = b"", False, False
            if max_body > 0 and method != "HEAD":
                body, truncated = _read_capped(resp, max_body, deadline)
                body_read = True
            result = HTTPResponse(
                url=target.url,
                status=resp.status,
                reason=resp.reason or "",
                headers=[(k, v) for k, v in resp.getheaders()],
                body=body,
                body_read=body_read,
                body_truncated=truncated,
                peer_ip=peer_ip,
                tls_version=tls_version,
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
            return result
        except BlockedTargetError:
            raise
        except DNSResolutionError as exc:
            raise RequestFailed("dns", str(exc)) from exc
        except ssl.SSLCertVerificationError as exc:
            raise RequestFailed("tls_verification", exc.verify_message or str(exc)) from exc
        except ssl.SSLError as exc:
            kind = "timeout" if "timed out" in str(exc).lower() else "tls"
            raise RequestFailed(kind, f"TLS error: {exc}") from exc
        except (socket.timeout, TimeoutError) as exc:
            raise RequestFailed("timeout", "The request timed out.") from exc
        except ConnectionRefusedError as exc:
            raise RequestFailed("refused", "Connection refused.") from exc
        except (http.client.HTTPException, ConnectionError, OSError) as exc:
            raise RequestFailed("connection", f"Connection error: {exc}") from exc
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    # ------------------------------------------------------------------ redirects
    def fetch(
        self,
        url: str | ValidatedURL,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        max_body: int = 0,
        follow_redirects: bool = True,
        allowed_hosts: set[str] | None = None,
    ) -> FetchResult:
        """Fetch ``url`` following redirects manually.

        Every hop is parsed, re-resolved, re-validated and re-pinned. If
        ``allowed_hosts`` is given, a redirect to any other host is *not* followed
        (the scan only has authorization for the host the user entered).
        """
        result = FetchResult()
        try:
            current = url if isinstance(url, ValidatedURL) else parse_and_validate_url(url, self.settings)
        except URLValidationError as exc:
            result.error = RequestFailed("invalid_url", str(exc))
            return result

        seen: set[str] = set()
        for _ in range(self.settings.max_redirects + 1):
            seen.add(current.url)
            try:
                resp = self.request(current, method, headers, max_body)
            except BlockedTargetError as exc:
                result.error = RequestFailed("blocked", str(exc))
                return result
            except RequestFailed as exc:
                result.error = exc
                return result
            result.chain.append(resp)

            location = resp.header("location")
            if not (follow_redirects and resp.status in REDIRECT_STATUSES and location):
                return result

            next_url = urljoin(current.url, location)
            try:
                nxt = parse_and_validate_url(next_url, self.settings, assume_https=False)
            except URLValidationError as exc:
                result.hops.append(RedirectHop(current.url, resp.status, location[:300], next_url[:300]))
                result.error = RequestFailed("invalid_redirect", f"Redirect target rejected: {exc}")
                return result
            result.hops.append(RedirectHop(current.url, resp.status, location[:300], nxt.url))

            if allowed_hosts is not None and nxt.host not in allowed_hosts:
                result.stopped_reason = "cross_host_redirect"
                return result
            if nxt.url in seen:
                result.error = RequestFailed("redirect_loop", "Redirect loop detected.")
                return result
            current = nxt

        result.error = RequestFailed("too_many_redirects", f"More than {self.settings.max_redirects} redirects.")
        return result
