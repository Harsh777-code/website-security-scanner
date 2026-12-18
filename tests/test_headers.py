"""Header analysis operates on header dictionaries, so these tests need no network."""
import unittest

from app.scanner.headers import analyze_headers

GOOD = {
    "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=()",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
}


def entry(result, name):
    return next(e for e in result.data["headers"] if e["name"] == name)


class HeaderTests(unittest.TestCase):
    def test_all_good_headers_pass_without_findings(self):
        r = analyze_headers(dict(GOOD), True)
        self.assertEqual(r.findings, [])
        self.assertEqual({e["status"] for e in r.data["headers"]}, {"present"})
        self.assertEqual(len(r.checks), 9)

    def test_missing_headers_detected_with_values_none(self):
        r = analyze_headers({}, True)
        for e in r.data["headers"]:
            self.assertEqual(e["status"], "missing")
            self.assertIsNone(e["value"])
        keys = {f.key for f in r.findings}
        self.assertIn("header.content-security-policy.missing", keys)
        self.assertIn("header.strict-transport-security.missing", keys)
        self.assertIn("header.x-content-type-options.missing", keys)

    def test_coep_missing_is_informational_not_a_finding(self):
        r = analyze_headers({}, True)
        self.assertNotIn("header.cross-origin-embedder-policy.missing", {f.key for f in r.findings})
        self.assertEqual(entry(r, "Cross-Origin-Embedder-Policy")["severity"], "info")

    def test_actual_value_is_returned(self):
        h = dict(GOOD, **{"x-frame-options": "SAMEORIGIN"})
        self.assertEqual(entry(analyze_headers(h, True), "X-Frame-Options")["value"], "SAMEORIGIN")

    def test_csp_frame_ancestors_is_valid_alternative_to_xfo(self):
        h = {"content-security-policy": "default-src 'self'; frame-ancestors 'none'"}
        r = analyze_headers(h, True)
        self.assertEqual(entry(r, "X-Frame-Options")["status"], "present")
        self.assertNotIn("header.x-frame-options.missing", {f.key for f in r.findings})

    def test_csp_unsafe_inline_is_misconfigured(self):
        r = analyze_headers({"content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}, True)
        e = entry(r, "Content-Security-Policy")
        self.assertEqual((e["status"], e["severity"]), ("misconfigured", "medium"))

    def test_csp_unsafe_inline_with_nonce_is_not_flagged(self):
        r = analyze_headers({"content-security-policy": "script-src 'nonce-abc123' 'unsafe-inline' 'strict-dynamic'"}, True)
        self.assertEqual(entry(r, "Content-Security-Policy")["status"], "present")

    def test_csp_wildcard_script_source_flagged(self):
        r = analyze_headers({"content-security-policy": "default-src *"}, True)
        self.assertEqual(entry(r, "Content-Security-Policy")["status"], "misconfigured")

    def test_csp_report_only_does_not_count_as_enforced(self):
        r = analyze_headers({"content-security-policy-report-only": "default-src 'self'"}, True)
        e = entry(r, "Content-Security-Policy")
        self.assertEqual(e["status"], "missing")
        self.assertTrue(any("Report-Only" in n for n in e["notes"]))

    def test_hsts_variants(self):
        self.assertEqual(entry(analyze_headers({"strict-transport-security": "max-age=0"}, True), "Strict-Transport-Security")["status"], "misconfigured")
        self.assertEqual(entry(analyze_headers({"strict-transport-security": "includeSubDomains"}, True), "Strict-Transport-Security")["status"], "misconfigured")
        short = entry(analyze_headers({"strict-transport-security": "max-age=3600"}, True), "Strict-Transport-Security")
        self.assertEqual((short["status"], short["severity"]), ("misconfigured", "low"))
        self.assertEqual(entry(analyze_headers({"strict-transport-security": "max-age=31536000"}, True), "Strict-Transport-Security")["status"], "present")

    def test_hsts_not_applicable_over_http_and_not_scored(self):
        r = analyze_headers({}, False)
        e = entry(r, "Strict-Transport-Security")
        self.assertEqual(e["status"], "not_applicable")
        chk = next(c for c in r.checks if c.check_id == "header.strict-transport-security")
        self.assertEqual(chk.status, "not_tested")
        self.assertNotIn("header.strict-transport-security.missing", {f.key for f in r.findings})

    def test_xcto_wrong_value(self):
        self.assertEqual(entry(analyze_headers({"x-content-type-options": "sniff"}, True), "X-Content-Type-Options")["status"], "misconfigured")

    def test_xfo_invalid_and_allow_from(self):
        self.assertEqual(entry(analyze_headers({"x-frame-options": "ALLOWALL"}, True), "X-Frame-Options")["status"], "misconfigured")
        self.assertEqual(entry(analyze_headers({"x-frame-options": "ALLOW-FROM https://a.example"}, True), "X-Frame-Options")["status"], "misconfigured")

    def test_referrer_policy_fallback_list_uses_last_valid_value(self):
        self.assertEqual(entry(analyze_headers({"referrer-policy": "no-referrer, strict-origin-when-cross-origin"}, True), "Referrer-Policy")["status"], "present")
        self.assertEqual(entry(analyze_headers({"referrer-policy": "unsafe-url"}, True), "Referrer-Policy")["status"], "misconfigured")
        self.assertEqual(entry(analyze_headers({"referrer-policy": "bogus"}, True), "Referrer-Policy")["status"], "misconfigured")

    def test_permissions_policy_wildcard_flagged(self):
        self.assertEqual(entry(analyze_headers({"permissions-policy": "camera=*"}, True), "Permissions-Policy")["status"], "misconfigured")

    def test_corp_cross_origin_is_valid(self):
        self.assertEqual(entry(analyze_headers({"cross-origin-resource-policy": "cross-origin"}, True), "Cross-Origin-Resource-Policy")["status"], "present")

    def test_long_values_are_truncated(self):
        r = analyze_headers({"content-security-policy": "default-src 'self'; img-src " + "a.example " * 200}, True)
        self.assertLessEqual(len(entry(r, "Content-Security-Policy")["value"]), 601)


if __name__ == "__main__":
    unittest.main()
