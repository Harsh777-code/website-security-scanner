"""Cookie, exposed-path, redirect and misconfiguration modules (local fixture servers)."""
import unittest

from app.scanner.cookies import analyze_cookies, parse_set_cookie
from app.scanner.directories import check_paths
from app.scanner.misconfigurations import analyze_disclosure, analyze_mixed_content
from app.scanner.redirects import analyze_redirects
from app.security.safe_client import SafeHTTPClient
from app.security.url_validator import ValidatedURL
from tests.helpers import LocalServer, free_closed_port, make_settings


class CookieTests(unittest.TestCase):
    def test_parse_drops_value(self):
        p = parse_set_cookie("sessionid=SUPERSECRET; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.assertEqual(p["name"], "sessionid")
        self.assertNotIn("SUPERSECRET", str(p))

    def test_insecure_session_cookie(self):
        r = analyze_cookies(["sessionid=abc; Path=/"], True)
        keys = {f.key: f for f in r.findings}
        self.assertEqual(keys["cookie.missing_secure"].severity, "medium")
        self.assertEqual(keys["cookie.missing_httponly"].severity, "medium")
        self.assertIn("cookie.samesite_issues", keys)

    def test_non_session_cookie_is_low(self):
        r = analyze_cookies(["theme=dark; Path=/"], True)
        self.assertEqual({f.severity for f in r.findings}, {"low"})

    def test_secure_cookie_passes(self):
        r = analyze_cookies(["sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict"], True)
        self.assertEqual(r.findings, [])
        self.assertEqual({c.status for c in r.checks}, {"passed"})

    def test_samesite_none_without_secure_is_medium(self):
        r = analyze_cookies(["x=1; SameSite=None"], True)
        f = next(f for f in r.findings if f.key == "cookie.samesite_issues")
        self.assertEqual(f.severity, "medium")

    def test_secure_flag_not_tested_over_http(self):
        r = analyze_cookies(["a=1; HttpOnly; SameSite=Lax"], False)
        self.assertEqual(next(c.status for c in r.checks if c.check_id == "cookie.secure"), "not_tested")
        self.assertNotIn("cookie.missing_secure", {f.key for f in r.findings})

    def test_many_cookies_aggregate_into_one_finding(self):
        r = analyze_cookies([f"c{i}=1; Path=/" for i in range(8)], True)
        self.assertEqual([f.key for f in r.findings].count("cookie.missing_secure"), 1)

    def test_host_prefix_violation(self):
        r = analyze_cookies(["__Host-a=1; Secure; Path=/x; HttpOnly; SameSite=Lax"], True)
        self.assertIn("cookie.samesite_issues", {f.key for f in r.findings})

    def test_no_cookies_is_informational(self):
        r = analyze_cookies([], True)
        self.assertEqual({c.status for c in r.checks}, {"info"})


class PathTests(unittest.TestCase):
    def run_paths(self, routes, default=None, **kw):
        with LocalServer(routes, default=default) as srv:
            s = make_settings(**kw)
            root = ValidatedURL("http", "127.0.0.1", srv.port, "/")
            res = check_paths(SafeHTTPClient(s), root, s)
            return res, srv

    def entry(self, res, path):
        return next(e for e in res.data["entries"] if e["path"] == path)

    def test_status_interpretation(self):
        routes = {"/robots.txt": (200, [("Content-Type", "text/plain")], b"User-agent: *"),
                  "/admin/": (403, [("Content-Type", "text/html")], b"no"),
                  "/sitemap.xml": (301, [("Location", "/new-sitemap.xml")], b""),
                  "/uploads/": (429, [], b"")}
        res, _ = self.run_paths(routes)
        self.assertEqual(self.entry(res, "/robots.txt")["outcome"], "accessible")
        self.assertEqual(self.entry(res, "/admin/")["outcome"], "restricted")
        self.assertEqual(self.entry(res, "/sitemap.xml")["outcome"], "redirect")
        self.assertEqual(self.entry(res, "/sitemap.xml")["redirect_to"], "/new-sitemap.xml")
        self.assertEqual(self.entry(res, "/.env")["outcome"], "not_found")
        self.assertEqual(self.entry(res, "/uploads/")["outcome"], "rate_limited")
        chk = {c.name: c.status for c in res.checks}
        self.assertEqual(chk["/uploads/"], "not_tested")

    def test_sensitive_200_non_html_is_potential_exposure_without_reading_body(self):
        marker = b"DB_PASSWORD=hunter2-MARKER"
        res, srv = self.run_paths({"/.env": (200, [("Content-Type", "application/octet-stream")], marker)})
        f = next(f for f in res.findings if f.key == "path.env")
        self.assertEqual(f.severity, "high")
        self.assertIn("manual", f.description.lower() + f.remediation.lower())
        blob = str(res.to_dict())
        self.assertNotIn("hunter2", blob)
        self.assertEqual(self.entry(res, "/.env")["content_length"], len(marker))
        env_requests = [r for r in srv.requests if r[1] == "/.env"]
        self.assertEqual(env_requests[0][2].get("Range"), "bytes=0-0")

    def test_sensitive_200_html_is_only_low_severity(self):
        res, _ = self.run_paths({"/.env": (200, [("Content-Type", "text/html")], b"<html>oops</html>")})
        self.assertEqual(next(f for f in res.findings if f.key == "path.env").severity, "low")

    def test_catch_all_site_does_not_report_exposures(self):
        spa = (200, [("Content-Type", "text/html; charset=utf-8")], b"<html>app</html>")
        res, _ = self.run_paths({}, default=spa)
        self.assertTrue(all(f.severity == "info" for f in res.findings), [f.key for f in res.findings])
        self.assertEqual(self.entry(res, "/.git/HEAD")["outcome"], "catch_all")

    def test_directory_listing_detected_via_peek(self):
        res, _ = self.run_paths({"/uploads/": (200, [("Content-Type", "text/html")], b"<html><title>Index of /uploads</title></html>")})
        f = next(f for f in res.findings if f.key == "path.uploads")
        self.assertEqual(f.severity, "medium")

    def test_server_status_signature(self):
        res, _ = self.run_paths({"/server-status": (200, [("Content-Type", "text/html")], b"<h1>Apache Server Status for host</h1>")})
        self.assertEqual(next(f for f in res.findings if f.key == "path.server_status").severity, "high")

    def test_path_limit_is_enforced(self):
        res, srv = self.run_paths({}, max_paths=3)
        self.assertEqual(len(res.data["entries"]), 3)
        probed = {r[1] for r in srv.requests}
        self.assertNotIn("/.git/HEAD", probed)

    def test_unreachable_site_is_not_tested(self):
        s = make_settings()
        res = check_paths(SafeHTTPClient(s), ValidatedURL("http", "127.0.0.1", free_closed_port(), "/"), s)
        self.assertEqual(res.status, "not_tested")
        self.assertEqual({c.status for c in res.checks}, {"not_tested"})
        self.assertEqual(res.findings, [])

    def test_security_txt_missing_is_informational_only(self):
        res, _ = self.run_paths({})
        f = next(f for f in res.findings if f.key == "path.security_txt.missing")
        self.assertEqual(f.severity, "info")


class RedirectTests(unittest.TestCase):
    def analyze(self, http_routes=None, http_default=None, port=None, **kw):
        if port is not None:
            s = make_settings(http_port=port)
            return analyze_redirects(SafeHTTPClient(s), "127.0.0.1", s)
        with LocalServer(http_routes or {}, default=http_default) as srv:
            s = make_settings(http_port=srv.port, **kw)
            return analyze_redirects(SafeHTTPClient(s), "127.0.0.1", s)

    def test_http_redirects_to_https(self):
        r = self.analyze({"/": (301, [("Location", "https://127.0.0.1/")], b"")})
        self.assertEqual(r.data["state"], "redirects_to_https")
        self.assertEqual(r.findings, [])

    def test_http_without_redirect_is_flagged(self):
        r = self.analyze({"/": (200, [("Content-Type", "text/html")], b"<html></html>")})
        self.assertIn("redirect.no_https_redirect", {f.key for f in r.findings})

    def test_http_redirect_staying_on_http(self):
        r = self.analyze({"/": (301, [("Location", "/home")], b""), "/home": (200, [], b"hi")})
        self.assertIn("redirect.stays_http", {f.key for f in r.findings})

    def test_port_closed_is_not_a_finding(self):
        r = self.analyze(port=free_closed_port())
        self.assertEqual(r.data["state"], "http_closed")
        self.assertEqual(r.findings, [])

    def test_redirect_to_other_host_not_followed_and_informational(self):
        r = self.analyze({"/": (301, [("Location", "https://other.example/")], b"")})
        self.assertTrue(r.data["redirects_to_https"])
        self.assertEqual(next(f for f in r.findings if f.key == "redirect.cross_host").severity, "info")

    def test_redirect_to_private_address_reported(self):
        r = self.analyze({"/": (302, [("Location", "http://169.254.169.254/")], b"")}, allow_private_targets=False)
        # with the production policy the probe itself targets loopback, so it is not tested
        self.assertEqual(next(c.status for c in r.checks if c.check_id == "redirect.http_to_https"), "not_tested")


class MisconfigTests(unittest.TestCase):
    def test_server_version_disclosure_low_vs_name_only_info(self):
        r = analyze_disclosure({"server": "nginx/1.18.0", "x-powered-by": "Express"}, False)
        sev = {f.key: f.severity for f in r.findings}
        self.assertEqual(sev["disclosure.server"], "low")
        self.assertEqual(sev["disclosure.x-powered-by.name"], "info")

    def test_no_disclosure(self):
        r = analyze_disclosure({}, False)
        self.assertEqual(r.findings, [])

    def test_debug_headers_medium(self):
        r = analyze_disclosure({"x-debug-token": "abc"}, False)
        self.assertEqual(r.findings[0].severity, "medium")

    def test_cors_wildcard_with_credentials(self):
        r = analyze_disclosure({"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}, False)
        self.assertIn("cors.wildcard_with_credentials", {f.key for f in r.findings})

    def test_cookie_response_cache_control(self):
        self.assertIn("cache.cookie_response_cacheable", {f.key for f in analyze_disclosure({}, True).findings})
        self.assertEqual(analyze_disclosure({"cache-control": "no-store"}, True).findings, [])

    def test_mixed_content_detection(self):
        html = ('<html><body><script src="http://a.example/x.js?token=SECRET"></script><img src="http://b.example/i.png">'
                '<img src="//c.example/ok.png"><img src="/rel.png"><a href="http://link.example/">not mixed</a>'
                '<form action="http://f.example/post"></form></body></html>')
        r = analyze_mixed_content(html, "https://site.example/", "text/html", False, True)
        c = r.data["counts"]
        self.assertEqual((c["active"], c["passive"], c["forms"]), (1, 1, 1))
        self.assertNotIn("SECRET", str(r.data))             # query strings are stripped
        self.assertEqual(r.findings[0].severity, "medium")
        self.assertTrue(r.data["limitations"])

    def test_passive_only_mixed_content_is_low(self):
        r = analyze_mixed_content('<img src="http://b.example/i.png">', "https://s.example/", "text/html", False, True)
        self.assertEqual(r.findings[0].severity, "low")

    def test_clean_page_passes(self):
        r = analyze_mixed_content('<img src="https://x.example/a.png">', "https://s.example/", "text/html", False, True)
        self.assertEqual((r.findings, r.checks[0].status), ([], "passed"))

    def test_mixed_content_not_tested_on_http_or_non_html(self):
        self.assertEqual(analyze_mixed_content("<img src=http://a/>", "http://s/", "text/html", False, False).checks[0].status, "not_tested")
        self.assertEqual(analyze_mixed_content(None, "https://s/", "application/json", False, True).checks[0].status, "not_tested")

    def test_base_href_is_respected(self):
        r = analyze_mixed_content('<base href="http://cdn.example/"><img src="a.png">', "https://s.example/", "text/html", False, True)
        self.assertEqual(r.data["counts"]["passive"], 1)


if __name__ == "__main__":
    unittest.main()
