"""HTTP API tests using FastAPI's TestClient against the real application factory.

They need `fastapi` and `httpx` (see requirements.txt) and are skipped automatically if those are missing.
Scans in these tests target local fixture servers; the rest of the stack (validation, DB, reports) is real.
"""
import os
import tempfile
import unittest

try:
    from fastapi.testclient import TestClient
    HAVE_FASTAPI = True
except Exception:       # ImportError for fastapi or httpx
    HAVE_FASTAPI = False

from app.database.db import Database
from tests.helpers import LocalServer, TestPKI, free_closed_port, make_settings

GOOD = [("Content-Type", "text/html"), ("X-Content-Type-Options", "nosniff")]
HTML = b"<html><body>hi</body></html>"


@unittest.skipUnless(HAVE_FASTAPI, "fastapi/httpx not installed")
class APITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.main import create_app
        cls.create_app = staticmethod(create_app)
        cls.pki = TestPKI()
        cert, key = cls.pki.issue("api", ips=("127.0.0.1",))
        cls.https = LocalServer({"/": (200, GOOD, HTML)}, cert_file=cert, key_file=key)
        cls.https.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.https.__exit__(None, None, None)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.settings = make_settings(ca_file=self.pki.ca_file, http_port=free_closed_port(), db_path=os.path.join(self.tmp, "t.db"), rate_limit_scans=50)
        self.app = self.create_app(self.settings, Database(self.settings.db_path), run_scans_in_thread=False)
        self.client = TestClient(self.app)
        self.url = f"https://127.0.0.1:{self.https.port}/"

    def start(self, **over):
        body = {"url": self.url, "authorized": True}
        body.update(over)
        return self.client.post("/api/scan", json=body)

    def test_health(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")

    def test_dashboard_is_served_with_security_headers(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Website Security Scanner", r.text)
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertIn("default-src 'self'", r.headers["content-security-policy"])
        self.assertEqual(self.client.get("/static/js/dashboard.js").status_code, 200)

    def test_authorization_required(self):
        self.assertEqual(self.start(authorized=False).status_code, 400)
        self.assertEqual(self.client.post("/api/scan", json={"url": self.url}).status_code, 400)

    def test_validation_errors(self):
        self.assertEqual(self.client.post("/api/scan", json={"url": "", "authorized": True}).status_code, 422)
        self.assertEqual(self.client.post("/api/scan", json={"authorized": True}).status_code, 422)
        self.assertEqual(self.start(url="ftp://example.com").status_code, 422)

    def test_blocked_targets_rejected_with_default_policy(self):
        strict = self.create_app(make_settings(db_path=os.path.join(self.tmp, "s.db"), allow_private_targets=False, allowed_ports=(80, 443)),
                                 Database(os.path.join(self.tmp, "s.db")), run_scans_in_thread=False)
        c = TestClient(strict)
        for url in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://localhost/", "http://[::1]/", "http://10.0.0.5/"):
            r = c.post("/api/scan", json={"url": url, "authorized": True})
            self.assertEqual(r.status_code, 422, url)

    def test_scan_roundtrip_and_reports(self):
        r = self.start()
        self.assertEqual(r.status_code, 202)
        sid = r.json()["scan_id"]
        s = self.client.get(f"/api/scan/{sid}")
        self.assertEqual(s.status_code, 200)
        body = s.json()
        self.assertEqual(body["status"], "completed")
        self.assertEqual(body["result"]["scan_id"], sid)
        self.assertEqual(body["result"]["modules"]["tls"]["data"]["state"], "valid")

        hist = self.client.get("/api/history").json()["scans"]
        self.assertEqual(hist[0]["scan_id"], sid)

        j = self.client.get(f"/api/report/{sid}?format=json")
        self.assertEqual(j.status_code, 200)
        self.assertEqual(j.headers["content-type"], "application/json")
        self.assertIn("attachment", j.headers["content-disposition"])
        self.assertEqual(j.json()["scan"]["score"]["score"], body["result"]["score"]["score"])

        p = self.client.get(f"/api/report/{sid}?format=pdf")
        self.assertEqual(p.status_code, 200)
        self.assertEqual(p.headers["content-type"], "application/pdf")
        self.assertTrue(p.content.startswith(b"%PDF"))

        sid2 = self.start().json()["scan_id"]
        cmp_ = self.client.get(f"/api/compare?a={sid}&b={sid2}")
        self.assertEqual(cmp_.status_code, 200)
        self.assertIn("score_delta", cmp_.json())

    def test_failed_scan_is_reported_as_failed(self):
        r = self.start(url=f"https://127.0.0.1:{free_closed_port()}/")
        self.assertEqual(r.status_code, 202)
        body = self.client.get(f"/api/scan/{r.json()['scan_id']}").json()
        self.assertEqual(body["status"], "failed")
        self.assertNotIn("result", body)
        self.assertTrue(body["error"])

    def test_unknown_and_malformed_ids(self):
        for sid in ("0" * 32, "not-an-id", "%27%20OR%201%3D1"):
            self.assertEqual(self.client.get(f"/api/scan/{sid}").status_code, 404)
            self.assertEqual(self.client.get(f"/api/report/{sid}?format=json").status_code, 404)

    def test_report_for_unfinished_scan_and_bad_format(self):
        db = self.app.state.db
        db.create_scan("e" * 32, "https://x/", "x")
        self.assertEqual(self.client.get("/api/report/" + "e" * 32 + "?format=pdf").status_code, 409)
        sid = self.start().json()["scan_id"]
        self.assertEqual(self.client.get(f"/api/report/{sid}?format=exe").status_code, 400)

    def test_history_limit_validation(self):
        self.assertEqual(self.client.get("/api/history?limit=0").status_code, 422)
        self.assertEqual(self.client.get("/api/history?limit=500").status_code, 422)

    def test_rate_limit_returns_429_with_retry_after(self):
        settings = make_settings(db_path=os.path.join(self.tmp, "r.db"), rate_limit_scans=2)
        c = TestClient(self.create_app(settings, Database(settings.db_path), run_scans_in_thread=False))
        codes = [c.post("/api/scan", json={"url": "ftp://x", "authorized": True}).status_code for _ in range(3)]
        self.assertEqual(codes, [422, 422, 429])
        r = c.post("/api/scan", json={"url": "ftp://x", "authorized": True})
        self.assertIn("retry-after", {k.lower() for k in r.headers})


if __name__ == "__main__":
    unittest.main()
