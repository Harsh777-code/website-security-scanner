"""SSRF protection: DNS validation, IP policy and pinned connections.

Design notes
------------
* Every IP address a hostname resolves to must be publicly routable. If *any*
  answer is private/loopback/link-local/metadata/etc. the target is rejected.
* After validating, the caller connects to the *validated IP address* (see
  ``connect_pinned``) instead of letting the OS resolve the name again. This
  closes the DNS-rebinding window between "check" and "use".
* The address of the connected peer is checked once more after ``connect()``.
* Callers must run ``resolve_host`` again for every new connection and every
  redirect hop, so nothing is ever trusted from an earlier lookup.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class BlockedTargetError(Exception):
    """The destination is not allowed (private, loopback, metadata, ...)."""


class DNSResolutionError(Exception):
    """The hostname could not be resolved."""


# Well known cloud metadata endpoints (several are also covered by the ranges below,
# they are listed explicitly so the reason shown to the user is precise).
METADATA_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"),   # AWS / GCP / Azure / OpenStack
    ipaddress.ip_address("fd00:ec2::254"),     # AWS IPv6 metadata
    ipaddress.ip_address("100.100.100.200"),   # Alibaba Cloud
    ipaddress.ip_address("192.0.0.192"),       # Oracle Cloud
}

_EXTRA_BLOCKED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",        # "this" network
        "100.64.0.0/10",    # carrier-grade NAT
        "192.0.0.0/24",     # IETF protocol assignments
        "192.0.2.0/24",     # TEST-NET-1
        "198.18.0.0/15",    # benchmarking
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",   # TEST-NET-3
        "224.0.0.0/4",      # multicast
        "240.0.0.0/4",      # reserved / broadcast
        "::/128",
        "::1/128",
        "64:ff9b::/96",     # NAT64 (embeds IPv4)
        "64:ff9b:1::/48",
        "2001::/32",        # Teredo (embeds IPv4)
        "2001:db8::/32",    # documentation
        "2002::/16",        # 6to4 (embeds IPv4)
        "fc00::/7",         # unique local
        "fe80::/10",        # link-local
        "ff00::/8",         # multicast
    )
]


def blocked_reason(ip: IPAddress) -> str | None:
    """Return a human readable reason if ``ip`` must not be contacted, else None."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:      # ::ffff:127.0.0.1 and friends
            return blocked_reason(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            return "a 6to4 address that embeds an IPv4 address"
        if ip.teredo is not None:
            return "a Teredo address"
    if ip in METADATA_ADDRESSES:
        return "a cloud metadata endpoint"
    if ip.is_loopback:
        return "a loopback address"
    if ip.is_link_local:
        return "a link-local address"
    if ip.is_unspecified:
        return "an unspecified address"
    if ip.is_multicast:
        return "a multicast address"
    if ip.is_private:
        return "a private-range address"
    if ip.is_reserved:
        return "a reserved address"
    for net in _EXTRA_BLOCKED_NETWORKS:
        if ip in net:
            return f"inside the non-public range {net}"
    if not ip.is_global:
        return "not a globally routable address"
    return None


def _strip_scope(addr: str) -> str:
    return addr.split("%", 1)[0]


def resolve_host(host: str, port: int, settings) -> list[str]:
    """Resolve ``host`` and validate *every* address. Returns IPs, IPv4 first.

    Raises ``DNSResolutionError`` or ``BlockedTargetError``.
    """
    host = host.strip("[]")
    literal: IPAddress | None
    try:
        literal = ipaddress.ip_address(_strip_scope(host))
    except ValueError:
        literal = None

    addrs: list[IPAddress] = []
    if literal is not None:
        addrs = [literal]
    else:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise DNSResolutionError(f"Could not resolve hostname '{host}': {exc}") from exc
        seen: set[str] = set()
        for info in infos:
            ip_text = _strip_scope(info[4][0])
            if ip_text in seen:
                continue
            seen.add(ip_text)
            try:
                addrs.append(ipaddress.ip_address(ip_text))
            except ValueError:
                continue
    if not addrs:
        raise DNSResolutionError(f"Hostname '{host}' did not resolve to any IP address.")

    if not settings.allow_private_targets:
        for ip in addrs:
            reason = blocked_reason(ip)
            if reason:
                raise BlockedTargetError(
                    f"Target '{host}' resolves to {ip}, which is {reason}. "
                    "Scans of internal or non-public destinations are not permitted."
                )

    addrs.sort(key=lambda a: a.version)     # IPv4 first, IPv6 second
    return [str(a) for a in addrs]


def _new_socket(family: int) -> socket.socket:
    """Socket factory (separate function so tests can substitute a fake)."""
    return socket.socket(family, socket.SOCK_STREAM)


def connect_pinned(host: str, port: int, ips: list[str], timeout: float, settings) -> tuple[socket.socket, str]:
    """Open a TCP connection to one of the *already validated* IPs.

    The hostname is never resolved here. The connected peer address is validated
    again so the destination actually reached is what was approved.
    """
    last_exc: Exception | None = None
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = _new_socket(family)
        try:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            peer = _strip_scope(str(sock.getpeername()[0]))
            if not settings.allow_private_targets:
                reason = blocked_reason(ipaddress.ip_address(peer))
                if reason:
                    raise BlockedTargetError(
                        f"Connection to '{host}' reached {peer}, which is {reason}."
                    )
            return sock, ip
        except BlockedTargetError:
            sock.close()
            raise
        except OSError as exc:
            sock.close()
            last_exc = exc
            continue
    if last_exc is not None:
        raise last_exc
    raise ConnectionError(f"No address available for {host}")
