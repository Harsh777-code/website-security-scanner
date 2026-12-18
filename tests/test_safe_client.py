"""The pinned, redirect-aware HTTP client."""
import unittest
from unittest import mock

from app.security.safe_client import SafeHTTPClient
from tests.helpers import LocalServer, free_closed_port, make_settings


class SafeClientTests(unittest.TestCase):
    def test_get_returns_real_headers_and_body(self):
        routes = {"/": (200, [("Content-Type", "text/html"), ("X-Test", "1"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")], b"hello")}
        with LocalServer(routes) as srv:
            res = SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{srv.port}/", max_body=100)
        self.assertTrue(res.ok)
        self.assertEqual(res.final.status, 200)
        self.assertEqual(res.final.body, b"hello")
        self.assertEqual(res.final.header("x-test"), "1")
        self.assertEqual(res.final.header_all("set-cookie"), ["a=1", "b=2"])

    def test_body_is_not_read_when_max_body_is_zero(self):
        with LocalServer({"/": (200, [], b"secret")}) as srv:
            res = SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{srv.port}/", max_body=0)
        self.assertEqual(res.final.body, b"")
        self.assertFalse(res.final.body_read)

    def test_body_cap_is_enforced(self):
        with LocalServer({"/": (200, [], b"x" * 5000)}) as srv:
            res = SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{srv.port}/", max_body=1000)
        self.assertEqual(len(res.final.body), 1000)
        self.assertTrue(res.final.body_truncated)

    def test_follows_redirects_manually_and_records_hops(self):
        with LocalServer({"/": (301, [("Location", "/b")], b""), "/b": (302, [("Location", "/c")], b""), "/c": (200, [], b"end")}) as srv:
            res = SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{srv.port}/", max_body=10)
        self.assertEqual([h.status for h in res.hops], [301, 302])
        self.assertEqual(res.final.body, b"end")

    def test_redirect_limit(self):
        with LocalServer({}, default=(302, [("Location", "/loop2")], b"")) as srv:
            res = SafeHTTPClient(make_settings(max_redirects=3)).fetch(f"http://127.0.0.1:{srv.port}/start", max_body=0)
        self.assertIn(res.error.kind, ("too_many_redirects", "redirect_loop"))

    def test_redirect_to_private_address_is_blocked_before_connecting(self):
        """Public-looking origin redirects to the metadata IP: the second hop must be rejected."""
        settings = make_settings(allow_private_targets=False)
        client = SafeHTTPClient(settings)
        first = mock.Mock(status=302, reason="Found", headers=[("Location", "http://169.254.169.254/latest/meta-data/")],
                          body=b"", body_read=False, body_truncated=False, url="http://93.184.216.34/")
        first.header = lambda name: "http://169.254.169.254/latest/meta-data/" if name.lower() == "location" else None
        calls = []

        def fake_request(target, method="GET", headers=None, max_body=0):
            calls.append(target.host)
            if target.host == "93.184.216.34":
                return first
            return SafeHTTPClient.request(client, target, method, headers, max_body)   # real validation path
        with mock.patch.object(client, "request", side_effect=fake_request):
            res = client.fetch("http://93.184.216.34/")
        self.assertEqual(res.error.kind, "blocked")
        self.assertIn("169.254.169.254", res.error.message)

    def test_redirect_to_non_http_scheme_rejected(self):
        with LocalServer({"/": (302, [("Location", "file:///etc/passwd")], b"")}) as srv:
            res = SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{srv.port}/")
        self.assertEqual(res.error.kind, "invalid_redirect")

    def test_cross_host_redirect_is_not_followed_when_restricted(self):
        with LocalServer({"/": (302, [("Location", "http://other.example/x")], b"")}) as srv:
            res = SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{srv.port}/", allowed_hosts={"127.0.0.1"})
        self.assertEqual(res.stopped_reason, "cross_host_redirect")
        self.assertEqual(len(res.chain), 1)

    def test_connection_refused_is_classified(self):
        res = SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{free_closed_port()}/")
        self.assertEqual(res.error.kind, "refused")

    def test_blocked_target_by_default_policy(self):
        res = SafeHTTPClient(make_settings(allow_private_targets=False)).fetch("http://127.0.0.1:80/")
        self.assertEqual(res.error.kind, "blocked")

    def test_host_header_is_sent(self):
        with LocalServer({"/": (200, [], b"")}) as srv:
            SafeHTTPClient(make_settings()).fetch(f"http://127.0.0.1:{srv.port}/")
            sent = srv.requests[0][2]
        self.assertEqual(sent.get("Host"), f"127.0.0.1:{srv.port}")
        self.assertIn("WebsiteSecurityScanner", sent.get("User-Agent", ""))


if __name__ == "__main__":
    unittest.main()
