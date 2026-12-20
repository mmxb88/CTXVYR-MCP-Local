import unittest
from check_review import review_checks


def check(name, result):
    return {"name": name, "result": result, "url": "https://example.com/check"}


class CheckReviewTests(unittest.TestCase):
    def test_changed_checks(self):
        prior = {"revision": "abc", "checks": [check("build", "SUCCESS"), check("lint", "SUCCESS")]}
        current = [check("build", "FAILURE"), check("test", "IN_PROGRESS")]
        report = review_checks(current, prior)
        self.assertEqual(report["regressed"], current[:1])
        self.assertEqual(report["needs_attention"], current[1:])
        self.assertEqual(report["no_longer_observed"], prior["checks"][1:])

    def test_unavailable_baseline(self):
        current = [check("build", "ERROR")]
        for prior in [None, {"revision": "def", "checks": [check("build", "SUCCESS")]}]:
            report = review_checks(current, prior, "abc")
            self.assertFalse(report["baseline_available"])
            self.assertEqual(report["regressed"], [])
            self.assertEqual(report["needs_attention"], current)

    def test_duplicate_names_and_empty_current(self):
        rows = [check("unit", "SUCCESS")] * 2
        report = review_checks([], {"revision": "abc", "checks": rows})
        self.assertTrue(report["no_current_checks"])
        self.assertEqual(report["ambiguous_names"], ["unit"])
        self.assertEqual(report["no_longer_observed"], [])

    def test_pending_is_not_a_failure(self):
        prior = {"revision": "abc", "checks": [check("build", "SUCCESS")]}
        report = review_checks([check("build", "PENDING")], prior, "ABC")
        self.assertTrue(report["baseline_available"])
        self.assertEqual(report["regressed"], [])
        self.assertEqual(len(report["needs_attention"]), 1)
