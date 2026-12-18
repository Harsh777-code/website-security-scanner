"""End-to-end scan of local fixture servers, then database, JSON/PDF reports and the scan service.

The servers here are test fixtures with controlled responses. The point is to prove that findings,
scores and reports are derived from what the servers actually sent.
"""
import json
import time
import unittest
from dataclasses import replace

from app.database.db import Database
from app.reports.json_report import build_json_report
from app.reports.pdf_report import render_pdf_report
from app.scan_service import AuthorizationRequired, InvalidTarget, RateLimitExceeded, ScanService, ServerBusy
from app.scanner.engine import ScanEngine, ScanError
from tests.helpers import LocalServer, TestPKI, free_closed_port, make_settings

HTML = (b'<html><head><meta name="generator" content="WordPress 6.2"></head><body>'
        b'<img src="http://cdn.example/x.png"><script src="http://evil.example/a.js?k=SECRETKEY"></script></body></html>')
GOOD_HEADERS = [("Content-Type", "text/html"), ("Strict-Transport-Security", "max-age=31536000"), ("X-Content-Type-Options", "nosniff"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"), ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Resource-Policy", "same-origin")]
CLEAN_HTML = b"<html><body><p>hello</p></body></html>"


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = TestPKI()
        cls.cert, cls.key = cls.pki.issue("engine", ips=("127.0.0.1",))

    def scan(self, https_routes, http_routes=None, https_default=None, **kw):
        with LocalServer(https_routes, default=https_default, cert_file=self.cert, key_file=self.key) as https:
            http_routes = http_routes if http_routes is not None else {"/": (301, [("Location", f"https://127.0.0.1:{https.port}/")], b"")}
            with LocalServer(http_routes) as http:
                s = make_settings(ca_file=self.pki.ca_file, http_port=http.port, **kw)
                progress = []
                res = ScanEngine(s).run(f"https://127.0.0.1:{https.port}/", progress=lambda p, m: progress.append((p, m)))
                return res, progress, https

    def test_insecure_site_produces_findings_from_real_responses(self):
        routes = {"/": (200, [("Content-Type", "text/html"), ("Server", "nginx/1.18.0"), ("Set-Cookie", "sessionid=abc123; Path=/")], HTML),
                  "/.env": (200, [("Content-Type", "application/octet-stream")], b"SECRET=1"),
                  "/robots.txt": (200, [("Content-Type", "text/plain")], b"User-agent: *")}
        res, progress, https = self.scan(routes)
        keys = {f["key"]: f for f in res["findings"]}
        for k in ("header.content-security-policy.missing", "header.strict-transport-security.missing", "cookie.missing_secure",
                  "cookie.missing_httponly", "disclosure.server", "mixed.content", "path.env"):
            self.assertIn(k, keys, k)
        self.assertEqual(res["modules"]["tls"]["data"]["state"], "valid")
        self.assertEqual(res["modules"]["redirects"]["data"]["state"], "redirects_to_https")
        self.assertEqual(res["target"]["host"], "127.0.0.1")
        # score recomputes from findings
        expected = 100 - sum({"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}[f["severity"]] for f in res["findings"])
        self.assertEqual(res["score"]["score"], max(0, expected))
        self.assertLess(res["score"]["score"], 100)
        # the sensitive file's content never appears in the result
        self.assertNotIn("SECRET=1", json.dumps(res))
        self.assertNotIn("SECRETKEY", json.dumps(res))
        self.assertNotIn("abc123", json.dumps(res))
        # progress is monotonic and ends at 100
        pcts = [p for p, _ in progress]
        self.assertEqual(pcts, sorted(pcts))
        self.assertEqual(pcts[-1], 100)

    def test_hardened_site_scores_high_and_is_not_penalised_for_untested_checks(self):
        routes = {"/": (200, GOOD_HEADERS, CLEAN_HTML), "/.well-known/security.txt": (200, [("Content-Type", "text/plain")], b"Contact: x")}
        res, _, _ = self.scan(routes, https_default=(404, [("Content-Type", "text/plain")], b"nf"))
        self.assertGreaterEqual(res["score"]["score"], 90, [f["key"] for f in res["findings"]])
        self.assertEqual(res["score"]["rating"], "Excellent")

    def test_target_without_http_service_reports_closed_port_not_failure(self):
        with LocalServer({"/": (200, GOOD_HEADERS, CLEAN_HTML)}, cert_file=self.cert, key_file=self.key) as https:
            s = make_settings(ca_file=self.pki.ca_file, http_port=free_closed_port())
            res = ScanEngine(s).run(f"https://127.0.0.1:{https.port}/")
        self.assertEqual(res["modules"]["redirects"]["data"]["state"], "http_closed")

    def test_untrusted_certificate_blocks_content_checks_but_is_reported(self):
        c, k = self.pki.issue("selfsigned-engine", ips=("127.0.0.1",), self_signed=True)
        with LocalServer({"/": (200, GOOD_HEADERS, CLEAN_HTML)}, cert_file=c, key_file=k) as https:
            s = make_settings(ca_file=self.pki.ca_file, http_port=free_closed_port())
            res = ScanEngine(s).run(f"https://127.0.0.1:{https.port}/")
        self.assertEqual(res["modules"]["tls"]["data"]["state"], "untrusted")
        self.assertEqual(res["modules"]["headers"]["status"], "not_tested")
        self.assertIn("certificate verification is never disabled", res["modules"]["headers"]["reason"])
        self.assertGreater(res["score"]["not_tested_checks"], 0)
        self.assertIn("tls.certificate.untrusted", {f["key"] for f in res["findings"]})
        self.assertNotIn("header.content-security-policy.missing", {f["key"] for f in res["findings"]})   # untested => no deduction

    def test_https_to_http_downgrade_redirect_detected(self):
        with LocalServer({"/": (200, [], b"")}) as plain:
            routes = {"/": (301, [("Location", f"http://127.0.0.1:{plain.port}/")], b"")}
            res, _, _ = self.scan(routes)
        self.assertIn("redirect.https_to_http", {f["key"] for f in res["findings"]})

    def test_blocked_target_fails_the_scan(self):
        with self.assertRaises(ScanError) as ctx:
            ScanEngine(make_settings(allow_private_targets=False)).run("http://127.0.0.1:80/")
        self.assertIn("loopback", str(ctx.exception))

    def test_unreachable_target_fails_the_scan(self):
        with self.assertRaises(ScanError):
            ScanEngine(make_settings(http_port=free_closed_port())).run(f"https://127.0.0.1:{free_closed_port()}/")

    def test_invalid_url_fails_the_scan(self):
        with self.assertRaises(ScanError):
            ScanEngine(make_settings()).run("ftp://example.com")

    def test_module_crash_becomes_not_tested_not_fake_data(self):
        from unittest import mock
        routes = {"/": (200, GOOD_HEADERS, CLEAN_HTML)}
        with mock.patch("app.scanner.engine.analyze_cookies", side_effect=RuntimeError("boom")):
            res, _, _ = self.scan(routes)
        self.assertEqual(res["modules"]["cookies"]["status"], "error")
        self.assertTrue(all(c["status"] == "not_tested" for c in res["checks"] if c["check_id"].startswith("cookie.")))


class StorageAndReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = TestPKI()
        cert, key = cls.pki.issue("reports", ips=("127.0.0.1",))
        routes = {"/": (200, [("Content-Type", "text/html"), ("Server", "nginx/1.18.0"), ("Set-Cookie", "sid=zzz; Path=/")], HTML),
                  "/.env": (200, [("Content-Type", "text/plain")], b"TOPSECRET=1")}
        with LocalServer(routes, cert_file=cert, key_file=key) as https, LocalServer({"/": (301, [("Location", f"https://127.0.0.1:{https.port}/")], b"")}) as http:
            s = make_settings(ca_file=cls.pki.ca_file, http_port=http.port)
            cls.result = ScanEngine(s).run(f"https://127.0.0.1:{https.port}/")

    def setUp(self):
        self.db = Database(":memory:")
        self.sid = "a" * 32
        self.db.create_scan(self.sid, "https://127.0.0.1/", "127.0.0.1")

    def test_lifecycle_and_history(self):
        self.assertEqual(self.db.get_scan(self.sid).status, "running")
        self.db.update_progress(self.sid, 55, "Working")
        self.assertEqual(self.db.get_scan(self.sid).progress, 55)
        self.db.complete_scan(self.sid, self.result)
        rec = self.db.get_scan(self.sid)
        self.assertEqual((rec.status, rec.score), ("completed", self.result["score"]["score"]))
        self.assertEqual(rec.result["findings"], self.result["findings"])
        hist = self.db.list_history()
        self.assertEqual(hist[0]["scan_id"], self.sid)
        self.assertEqual(hist[0]["total_findings"], self.result["score"]["total_findings"])
        self.assertNotIn("result", hist[0])

    def test_failed_scan_and_interrupted_cleanup(self):
        self.db.fail_scan(self.sid, "nope")
        self.assertEqual((self.db.get_scan(self.sid).status, self.db.get_scan(self.sid).error), ("failed", "nope"))
        other = "b" * 32
        self.db.create_scan(other, "https://x/", "x")
        self.assertEqual(self.db.fail_interrupted_scans(), 1)
        self.assertEqual(self.db.get_scan(other).status, "failed")

    def test_invalid_ids_and_sql_injection_attempts_are_inert(self):
        for bad in ("' OR 1=1 --", "../../etc/passwd", "", "A" * 32, "a" * 31):
            self.assertIsNone(self.db.get_scan(bad))
        self.assertEqual(len(self.db.list_history()), 1)

    def test_no_cookie_values_or_file_contents_are_stored(self):
        self.db.complete_scan(self.sid, self.result)
        stored = json.dumps(self.db.get_scan(self.sid).result)
        for secret in ("zzz", "TOPSECRET", "SECRETKEY"):
            self.assertNotIn(secret, stored)

    def test_compare(self):
        self.db.complete_scan(self.sid, self.result)
        better = json.loads(json.dumps(self.result))
        better["findings"] = [f for f in better["findings"] if f["key"] != "path.env"]
        better["score"]["score"] = 99
        sid2 = "c" * 32
        self.db.create_scan(sid2, "https://127.0.0.1/", "127.0.0.1")
        self.db.complete_scan(sid2, better)
        cmp_ = self.db.compare(self.sid, sid2)
        self.assertEqual([f["key"] for f in cmp_["resolved"]], ["path.env"])
        self.assertEqual(cmp_["new"], [])
        self.assertEqual(cmp_["score_delta"], 99 - self.result["score"]["score"])
        self.assertIsNone(self.db.compare(self.sid, "d" * 32))

    def test_json_report_is_the_stored_result(self):
        self.db.complete_scan(self.sid, self.result)
        rep = build_json_report(self.db.get_scan(self.sid))
        self.assertEqual(rep["scan"], self.result)
        self.assertIn("nothing in this file is sample data", rep["report"]["source"])
        json.dumps(rep)

    def test_reports_require_completed_scan(self):
        with self.assertRaises(ValueError):
            build_json_report(self.db.get_scan(self.sid))
        with self.assertRaises(ValueError):
            render_pdf_report(self.db.get_scan(self.sid))

    def test_pdf_report_renders_and_contains_real_data(self):
        self.db.complete_scan(self.sid, self.result)
        pdf = render_pdf_report(self.db.get_scan(self.sid))
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 5000)
        import shutil
        import subprocess
        import tempfile
        if shutil.which("pdftotext"):
            with tempfile.NamedTemporaryFile(suffix=".pdf") as fh:
                fh.write(pdf)
                fh.flush()
                text = subprocess.run(["pdftotext", "-layout", fh.name, "-"], capture_output=True, text=True).stdout
            self.assertIn("Security assessment report", text)
            self.assertIn("127.0.0.1", text)
            self.assertIn("Ethical disclaimer", text)
            self.assertIn(str(self.result["score"]["score"]) + " / 100", text)
            self.assertIn("Potentially exposed sensitive file", text)
            self.assertNotIn("TOPSECRET", text)

    def test_pdf_survives_hostile_text(self):
        evil = json.loads(json.dumps(self.result))
        evil["findings"][0]["title"] = "<b>unclosed <script>alert(1)</script> & ünïcödé 漢字"
        evil["findings"][0]["description"] = "x" * 5000
        self.db.complete_scan(self.sid, evil)
        self.assertTrue(render_pdf_report(self.db.get_scan(self.sid)).startswith(b"%PDF"))


class ServiceTests(unittest.TestCase):
    def make(self, **kw):
        s = make_settings(**kw)
        return ScanService(s, Database(":memory:"), run_in_thread=False), s

    def test_authorization_is_required(self):
        svc, _ = self.make()
        for flag in (False, None, "true", 1):
            with self.assertRaises(AuthorizationRequired):
                svc.start_scan("https://example.com", flag, "c")

    def test_invalid_and_blocked_targets_rejected_before_any_scan_is_stored(self):
        svc, _ = self.make(allow_private_targets=False, rate_limit_scans=100)
        for url in ("ftp://example.com", "http://127.0.0.1/", "http://169.254.169.254/", "http://localhost/", "http://10.0.0.1/", ""):
            with self.subTest(url=url), self.assertRaises(InvalidTarget):
                svc.start_scan(url, True, "c")
        self.assertEqual(svc.db.list_history(), [])

    def test_rate_limit(self):
        svc, _ = self.make(allow_private_targets=False, rate_limit_scans=2)
        for _ in range(2):
            with self.assertRaises(InvalidTarget):
                svc.start_scan("http://127.0.0.1/", True, "same-client")
        with self.assertRaises(RateLimitExceeded) as ctx:
            svc.start_scan("http://127.0.0.1/", True, "same-client")
        self.assertGreaterEqual(ctx.exception.retry_after, 1)
        with self.assertRaises(InvalidTarget):         # another client is unaffected
            svc.start_scan("http://127.0.0.1/", True, "other-client")

    def test_concurrency_limit(self):
        svc, _ = self.make(max_concurrent_scans=1)
        self.assertTrue(svc.concurrency.try_acquire())
        with self.assertRaises(ServerBusy):
            svc.start_scan("https://127.0.0.1:1/", True, "c")

    def test_full_scan_through_service_persists_result(self):
        pki = TestPKI()
        cert, key = pki.issue("svc", ips=("127.0.0.1",))
        with LocalServer({"/": (200, GOOD_HEADERS, CLEAN_HTML)}, cert_file=cert, key_file=key) as https:
            svc, _ = self.make(ca_file=pki.ca_file, http_port=free_closed_port())
            sid = svc.start_scan(f"https://127.0.0.1:{https.port}/", True, "c")
        rec = svc.db.get_scan(sid)
        self.assertEqual(rec.status, "completed")
        self.assertEqual(rec.result["scan_id"], sid)
        self.assertTrue(svc.concurrency.try_acquire())            # slot was released

    def test_failed_scan_is_recorded_as_failed(self):
        svc, _ = self.make(http_port=free_closed_port())
        sid = svc.start_scan(f"https://127.0.0.1:{free_closed_port()}/", True, "c")
        rec = svc.db.get_scan(sid)
        self.assertEqual(rec.status, "failed")
        self.assertIn("could not be reached", rec.error)


if __name__ == "__main__":
    unittest.main()
