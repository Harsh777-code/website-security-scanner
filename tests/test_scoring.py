import unittest

from app.scanner.scoring import calculate_score, rating_for
from app.scanner.types import CheckResult, Finding


def F(key, sev):
    return Finding(key, key, sev, "test", "d", "w", "r")


def C(cid, status, key=None):
    return CheckResult(cid, cid, "test", status, finding_key=key)


class ScoringTests(unittest.TestCase):
    def test_no_findings_scores_100(self):
        s = calculate_score([], [C("a", "passed")])
        self.assertEqual((s["score"], s["rating"], s["risk_level"]), (100, "Excellent", "Minimal"))

    def test_deductions_per_severity(self):
        for sev, pts in (("critical", 25), ("high", 15), ("medium", 8), ("low", 3), ("info", 0)):
            with self.subTest(sev=sev):
                self.assertEqual(calculate_score([F("k", sev)], [C("k", "failed", "k")])["score"], 100 - pts)

    def test_combined_and_floor_at_zero(self):
        s = calculate_score([F("a", "critical"), F("b", "high"), F("c", "medium"), F("d", "low")], [])
        self.assertEqual(s["score"], 100 - 25 - 15 - 8 - 3)
        many = [F(f"k{i}", "critical") for i in range(10)]
        self.assertEqual(calculate_score(many, [])["score"], 0)

    def test_duplicate_findings_are_deducted_once(self):
        s = calculate_score([F("same", "medium"), F("same", "medium"), F("same", "low")], [])
        self.assertEqual(s["score"], 92)
        self.assertEqual(s["total_findings"], 1)

    def test_duplicate_keeps_highest_severity(self):
        self.assertEqual(calculate_score([F("same", "low"), F("same", "high")], [])["score"], 85)

    def test_untested_checks_never_reduce_score(self):
        checks = [C("tls", "not_tested", "tls.bad")]
        s = calculate_score([F("tls.bad", "high")], checks)      # defensive: finding tied to a not-tested check is ignored
        self.assertEqual(s["score"], 100)
        self.assertEqual(s["not_tested_checks"], 1)

    def test_info_findings_cost_nothing_and_do_not_raise_risk(self):
        s = calculate_score([F("i", "info")], [])
        self.assertEqual((s["score"], s["risk_level"], s["total_findings"]), (100, "Minimal", 1))

    def test_rating_boundaries(self):
        self.assertEqual([rating_for(x) for x in (100, 90, 89, 75, 74, 50, 49, 0)],
                         ["Excellent", "Excellent", "Good", "Good", "Needs Improvement", "Needs Improvement", "Poor", "Poor"])

    def test_risk_level_is_worst_severity(self):
        self.assertEqual(calculate_score([F("a", "low"), F("b", "high")], [])["risk_level"], "High")

    def test_check_counts_and_metadata(self):
        checks = [C("1", "passed"), C("2", "passed"), C("3", "failed", "x"), C("4", "not_tested"), C("5", "info")]
        s = calculate_score([F("x", "low")], checks)
        self.assertEqual((s["passed_checks"], s["failed_checks"], s["not_tested_checks"], s["informational_checks"], s["total_checks"]), (2, 1, 1, 1, 5))
        self.assertIn("educational heuristic", s["disclaimer"])
        self.assertTrue(s["methodology"])

    def test_score_is_deterministic(self):
        f = [F("a", "medium"), F("b", "low")]
        self.assertEqual(calculate_score(f, [])["score"], calculate_score(list(reversed(f)), [])["score"])


if __name__ == "__main__":
    unittest.main()
