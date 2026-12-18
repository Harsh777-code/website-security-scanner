"""URL validation, SSRF protection, private-IP blocking and DNS-rebinding defence."""
import ipaddress
import unittest
from unittest import mock

from app.config import Settings
from app.security import ssrf_protection as ssrf
from app.security.url_validator import URLValidationError, parse_and_validate_url

S = Settings()                                  # production-like policy
S_TEST = Settings(allow_private_targets=True, allowed_ports=None)


class URLValidatorTests(unittest.TestCase):
    def test_accepts_plain_https_and_defaults(self):
        v = parse_and_validate_url("https://Example.COM/path?q=1#frag", S)
        self.assertEqual((v.scheme, v.host, v.port, v.path), ("https", "example.com", 443, "/path?q=1"))

    def test_schemeless_defaults_to_https(self):
        self.assertEqual(parse_and_validate_url("example.com", S).scheme, "https")

    def test_http_allowed_with_default_port(self):
        self.assertEqual(parse_and_validate_url("http://example.com", S).port, 80)

    def test_rejects_other_schemes(self):
        for url in ("ftp://example.com", "file:///etc/passwd", "gopher://example.com", "javascript:alert(1)", "data:text/html,hi"):
            with self.subTest(url=url), self.assertRaises(URLValidationError):
                parse_and_validate_url(url, S)

    def test_rejects_credentials(self):
        with self.assertRaises(URLValidationError):
            parse_and_validate_url("https://user:pass@example.com/", S)
        with self.assertRaises(URLValidationError):
            parse_and_validate_url("https://example.com@evil.com/", S)

    def test_rejects_whitespace_backslash_and_control_chars(self):
        for url in ("https://exa mple.com", "https://example.com\\@evil.com", "https://example.com/\r\nHost: evil", "https://example.com/\x00"):
            with self.subTest(url=url), self.assertRaises(URLValidationError):
                parse_and_validate_url(url, S)

    def test_rejects_empty_and_too_long(self):
        for url in ("", "   ", "https://example.com/" + "a" * 2100):
            with self.subTest(url=url[:30]), self.assertRaises(URLValidationError):
                parse_and_validate_url(url, S)

    def test_rejects_bad_hostnames(self):
        for url in ("https://-bad.example.com", "https://exa_mple.com", "https://example..com", "https://", "https://.com"):
            with self.subTest(url=url), self.assertRaises(URLValidationError):
                parse_and_validate_url(url, S)

    def test_rejects_alternative_ip_notations(self):
        for url in ("http://2130706433/", "http://0x7f.0.0.1/", "http://127.1/", "http://0177.0.0.1/"):
            with self.subTest(url=url), self.assertRaises(URLValidationError):
                parse_and_validate_url(url, S)

    def test_rejects_local_hostnames(self):
        for url in ("http://localhost/", "http://foo.localhost/", "http://printer.local/", "http://db.internal/", "http://metadata.google.internal/"):
            with self.subTest(url=url), self.assertRaises(URLValidationError):
                parse_and_validate_url(url, S)

    def test_port_policy(self):
        self.assertEqual(parse_and_validate_url("https://example.com:8443/", S).port, 8443)
        for url in ("https://example.com:22/", "http://example.com:3306/", "https://example.com:0/", "https://example.com:99999/"):
            with self.subTest(url=url), self.assertRaises(URLValidationError):
                parse_and_validate_url(url, S)

    def test_ip_literals_pass_syntax_but_are_checked_by_ssrf_layer(self):
        self.assertEqual(parse_and_validate_url("http://127.0.0.1/", S).host, "127.0.0.1")
        self.assertEqual(parse_and_validate_url("http://[::1]/", S).host, "::1")

    def test_idn_hostname_is_punycoded(self):
        self.assertEqual(parse_and_validate_url("https://bücher.example/", S).host, "xn--bcher-kva.example")

    def test_host_header_and_origin(self):
        v = parse_and_validate_url("https://example.com:8443/a", S)
        self.assertEqual(v.host_header, "example.com:8443")
        self.assertEqual(v.origin, "https://example.com:8443")
        self.assertEqual(parse_and_validate_url("https://example.com/", S).host_header, "example.com")


class IPPolicyTests(unittest.TestCase):
    def blocked(self, text):
        return ssrf.blocked_reason(ipaddress.ip_address(text))

    def test_blocks_private_loopback_linklocal_metadata(self):
        for ip in ("127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "169.254.1.1",
                   "100.64.0.1", "100.100.100.200", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.0.192", "198.18.0.1",
                   "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1", "2001:db8::1"):
            with self.subTest(ip=ip):
                self.assertIsNotNone(self.blocked(ip), ip)

    def test_blocks_ipv4_mapped_and_embedded_ipv6(self):
        for ip in ("::ffff:127.0.0.1", "::ffff:10.0.0.5", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2002:7f00:1::1"):
            with self.subTest(ip=ip):
                self.assertIsNotNone(self.blocked(ip), ip)

    def test_allows_public_addresses(self):
        for ip in ("93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
            with self.subTest(ip=ip):
                self.assertIsNone(self.blocked(ip), ip)


class ResolveTests(unittest.TestCase):
    @staticmethod
    def gai(*addrs):
        def fake(host, port, type=0, **kw):
            return [(10 if ":" in a else 2, 1, 6, "", (a, port)) for a in addrs]
        return fake

    def test_literal_private_ip_blocked(self):
        for host in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "[::1]"):
            with self.subTest(host=host), self.assertRaises(ssrf.BlockedTargetError):
                ssrf.resolve_host(host, 80, S)

    def test_hostname_resolving_to_private_blocked(self):
        with mock.patch("app.security.ssrf_protection.socket.getaddrinfo", self.gai("10.0.0.7")):
            with self.assertRaises(ssrf.BlockedTargetError):
                ssrf.resolve_host("intranet.example.com", 443, S)

    def test_any_private_answer_blocks_even_if_others_are_public(self):
        with mock.patch("app.security.ssrf_protection.socket.getaddrinfo", self.gai("93.184.216.34", "127.0.0.1")):
            with self.assertRaises(ssrf.BlockedTargetError):
                ssrf.resolve_host("mixed.example.com", 443, S)

    def test_public_resolution_returns_ipv4_first(self):
        with mock.patch("app.security.ssrf_protection.socket.getaddrinfo", self.gai("2606:4700:4700::1111", "93.184.216.34")):
            self.assertEqual(ssrf.resolve_host("example.com", 443, S), ["93.184.216.34", "2606:4700:4700::1111"])

    def test_dns_failure(self):
        import socket
        with mock.patch("app.security.ssrf_protection.socket.getaddrinfo", side_effect=socket.gaierror("nope")):
            with self.assertRaises(ssrf.DNSResolutionError):
                ssrf.resolve_host("does-not-exist.example", 443, S)

    def test_test_policy_allows_loopback(self):
        self.assertEqual(ssrf.resolve_host("127.0.0.1", 80, S_TEST), ["127.0.0.1"])


class FakeSocket:
    def __init__(self, peer="93.184.216.34"):
        self.peer, self.connected_to, self.closed = peer, None, False

    def settimeout(self, t): pass
    def connect(self, addr): self.connected_to = addr
    def getpeername(self): return (self.peer, 443)
    def close(self): self.closed = True


class PinningTests(unittest.TestCase):
    def test_connection_goes_to_validated_ip_without_re_resolving(self):
        fake = FakeSocket()
        with mock.patch("app.security.ssrf_protection._new_socket", return_value=fake), \
             mock.patch("app.security.ssrf_protection.socket.getaddrinfo", side_effect=AssertionError("must not resolve again")):
            sock, ip = ssrf.connect_pinned("example.com", 443, ["93.184.216.34"], 3, S)
        self.assertEqual(fake.connected_to, ("93.184.216.34", 443))
        self.assertEqual(ip, "93.184.216.34")

    def test_peer_address_is_revalidated_after_connect(self):
        fake = FakeSocket(peer="127.0.0.1")        # something redirected the connection
        with mock.patch("app.security.ssrf_protection._new_socket", return_value=fake):
            with self.assertRaises(ssrf.BlockedTargetError):
                ssrf.connect_pinned("example.com", 443, ["93.184.216.34"], 3, S)
        self.assertTrue(fake.closed)

    def test_dns_rebinding_second_lookup_is_blocked(self):
        """First lookup is public, the next one (e.g. for a redirect hop) is private: must be rejected."""
        answers = iter([["93.184.216.34"], ["127.0.0.1"]])

        def fake(host, port, type=0, **kw):
            return [(2, 1, 6, "", (next(answers)[0], port))]
        with mock.patch("app.security.ssrf_protection.socket.getaddrinfo", fake):
            self.assertEqual(ssrf.resolve_host("rebind.example", 80, S), ["93.184.216.34"])
            with self.assertRaises(ssrf.BlockedTargetError):
                ssrf.resolve_host("rebind.example", 80, S)


if __name__ == "__main__":
    unittest.main()
