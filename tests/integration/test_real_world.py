"""OPT-IN real-world integration test.

Runs the full scanner against a real website that YOU own or are explicitly authorised to test.
It is skipped unless both variables are set:

    export WSS_INTEGRATION_URL="https://your-authorised-site.example"
    export WSS_INTEGRATION_AUTHORIZED=yes
    pytest tests/integration -v -s

It makes real network requests (and uses the production SSRF policy), so it is kept separate from the
fast, deterministic local test-suite in tests/.
"""
import os
import unittest

from app.config import load_settings
from app.scanner.engine import ScanEngine
from app.scanner.scoring import calculate_score
from app.scanner.types import CheckResult, Finding

URL = os.environ.get("WSS_INTEGRATION_URL", "")
AUTHORIZED = os.environ.get("WSS_INTEGRATION_AUTHORIZED", "").lower() == "yes"


@unittest.skipUnless(URL and AUTHORIZED, "set WSS_INTEGRATION_URL and WSS_INTEGRATION_AUTHORIZED=yes to run against an authorised site")
class RealWorldScan(unittest.TestCase):
    def test_scan_authorised_site(self):
        result = ScanEngine(load_settings()).run(URL)
        sc = result["score"]
        print(f"\n{URL}: score {sc['score']} ({sc['rating']}), findings {sc['total_findings']}, not tested {sc['not_tested_checks']}")
        for f in result["findings"]:
            print(f"  [{f['severity']:8}] {f['key']}")
        self.assertTrue(0 <= sc["score"] <= 100)
        self.assertEqual(result["status"], "completed")
        self.assertIn("dns", result["modules"])
        self.assertIn("tls", result["modules"])
        keys = [f["key"] for f in result["findings"]]
        self.assertEqual(len(keys), len(set(keys)))
        # recomputing from the returned data gives the same score (score is derived, not invented)
        findings = [Finding(**f) for f in result["findings"]]
        checks = [CheckResult(**c) for c in result["checks"]]
        self.assertEqual(calculate_score(findings, checks)["score"], sc["score"])
        self.assertTrue(all(c["status"] in ("passed", "failed", "not_tested", "info") for c in result["checks"]))


if __name__ == "__main__":
    unittest.main()
