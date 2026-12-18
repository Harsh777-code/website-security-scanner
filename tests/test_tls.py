"""TLS inspection against local test servers with controlled certificates (fixtures, not real scans)."""
import unittest

from app.scanner.tls import analyze_tls
from tests.helpers import LocalServer, TestPKI, free_closed_port, make_settings

OK_ROUTES = {"/": (200, [("Content-Type", "text/plain")], b"ok")}


class TLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = TestPKI()

    def scan(self, port, **kw):
        return analyze_tls("127.0.0.1", port, make_settings(ca_file=kw.pop("ca_file", self.pki.ca_file), **kw))

    def status(self, result, check_id):
        return next(c.status for c in result.checks if c.check_id == check_id)

    def test_valid_certificate(self):
        cert, key = self.pki.issue("valid", ips=("127.0.0.1",))
        with LocalServer(OK_ROUTES, cert_file=cert, key_file=key) as srv:
            r = self.scan(srv.port)
        d = r.data
        self.assertEqual(d["state"], "valid")
        self.assertTrue(d["verified"])
        self.assertIn(d["protocol"], ("TLSv1.2", "TLSv1.3"))
        self.assertGreaterEqual(d["days_remaining"], 58)
        self.assertEqual(d["subject_cn"], "test-server")
        self.assertEqual(d["issuer_cn"], "WSS Test CA")
        self.assertEqual(d["details_source"], "verified_handshake")
        self.assertEqual(r.findings, [])
        self.assertEqual(self.status(r, "tls.certificate_trust"), "passed")

    def test_expired_certificate(self):
        cert, key = self.pki.issue("expired", ips=("127.0.0.1",), days_valid=-5, not_before_days_ago=30)
        with LocalServer(OK_ROUTES, cert_file=cert, key_file=key) as srv:
            r = self.scan(srv.port)
        self.assertEqual(r.data["state"], "expired")
        self.assertFalse(r.data["verified"])
        self.assertEqual(r.data["details_source"], "unverified_inspection")
        self.assertLess(r.data["days_remaining"], 0)
        keys = [f.key for f in r.findings]
        self.assertEqual(keys.count("tls.certificate.expired"), 1)       # one underlying issue, one finding
        self.assertEqual(self.status(r, "tls.https_available"), "passed")

    def test_hostname_mismatch(self):
        cert, key = self.pki.issue("mismatch", dns=("other.example",), ips=())
        with LocalServer(OK_ROUTES, cert_file=cert, key_file=key) as srv:
            r = self.scan(srv.port)
        self.assertEqual(r.data["state"], "hostname_mismatch")
        self.assertIn("tls.certificate.hostname_mismatch", [f.key for f in r.findings])

    def test_untrusted_self_signed(self):
        cert, key = self.pki.issue("selfsigned", ips=("127.0.0.1",), self_signed=True)
        with LocalServer(OK_ROUTES, cert_file=cert, key_file=key) as srv:
            r = self.scan(srv.port)
        self.assertEqual(r.data["state"], "untrusted")
        self.assertIn("tls.certificate.untrusted", [f.key for f in r.findings])

    def test_unknown_ca_is_untrusted_without_extra_trust_anchor(self):
        cert, key = self.pki.issue("noca", ips=("127.0.0.1",))
        with LocalServer(OK_ROUTES, cert_file=cert, key_file=key) as srv:
            r = analyze_tls("127.0.0.1", srv.port, make_settings(ca_file=None))   # system store only
        self.assertEqual(r.data["state"], "untrusted")

    def test_expiring_soon(self):
        cert, key = self.pki.issue("soon", ips=("127.0.0.1",), days_valid=10)
        with LocalServer(OK_ROUTES, cert_file=cert, key_file=key) as srv:
            r = self.scan(srv.port)
        self.assertEqual(r.data["state"], "valid")
        f = next(f for f in r.findings if f.key == "tls.certificate.expiring_soon")
        self.assertEqual(f.severity, "medium")

    def test_https_unavailable_when_port_closed(self):
        r = self.scan(free_closed_port())
        self.assertEqual(r.data["state"], "https_unavailable")
        self.assertIn("tls.https_unavailable", [f.key for f in r.findings])
        self.assertEqual(self.status(r, "tls.certificate_trust"), "not_tested")

    def test_plain_http_server_is_a_tls_failure_not_a_valid_cert(self):
        with LocalServer(OK_ROUTES) as srv:          # speaks HTTP, not TLS
            r = self.scan(srv.port)
        self.assertEqual(r.data["state"], "tls_failure")
        self.assertIn("tls.handshake_failure", [f.key for f in r.findings])

    def test_blocked_target_is_not_tested_never_scored(self):
        r = analyze_tls("127.0.0.1", 443, make_settings(allow_private_targets=False))
        self.assertEqual(r.status, "not_tested")
        self.assertEqual({c.status for c in r.checks}, {"not_tested"})
        self.assertEqual(r.findings, [])

    def test_does_not_claim_to_enumerate_versions(self):
        cert, key = self.pki.issue("note", ips=("127.0.0.1",))
        with LocalServer(OK_ROUTES, cert_file=cert, key_file=key) as srv:
            r = self.scan(srv.port)
        self.assertIn("not enumerated", r.data["note"])


if __name__ == "__main__":
    unittest.main()
