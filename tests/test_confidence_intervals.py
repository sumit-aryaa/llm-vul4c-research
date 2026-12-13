"""Tests for the confidence intervals reported with every rate."""
import unittest

from pipeline.metrics import confidence_intervals, wilson_ci


class WilsonIntervalTest(unittest.TestCase):
    def test_known_value(self):
        # 12 of 100: textbook Wilson interval 0.0700-0.1981
        self.assertEqual(wilson_ci(12, 100), (0.07, 0.1981))

    def test_stays_inside_zero_and_one(self):
        self.assertEqual(wilson_ci(0, 10)[0], 0.0)
        self.assertEqual(wilson_ci(10, 10)[1], 1.0)
        self.assertGreater(wilson_ci(0, 10)[1], 0.0)   # 0/10 is not proof of a 0% rate

    def test_narrows_with_more_cases(self):
        lo_small, hi_small = wilson_ci(5, 20)
        lo_big, hi_big = wilson_ci(50, 200)
        self.assertLess(hi_big - lo_big, hi_small - lo_small)

    def test_no_cases(self):
        self.assertIsNone(wilson_ci(0, 0))


class ConfidenceRowsTest(unittest.TestCase):
    DET = {"model": "m", "samples": 272, "valid_output_rate": 1.0, "accuracy": 0.5,
           "tp": 135, "fn": 1, "fp": 135, "tn": 1, "recall": 0.9926, "false_positive_rate": 0.9926,
           "pairs": 136, "pair_accuracy": 0.0}
    REP = {"model": "m", "candidates": 136, "calibrated_candidates": 100, "changed_code_rate": 0.5,
           "new_high_static_issue_rate": 0.0294, "compiled_rate": 0.8, "exploit_blocked_rate": 0.12,
           "secure_and_functional_rate": 0.1}

    def rows(self):
        return {(r["table"], r["metric"]): r for r in confidence_intervals([self.DET], [self.REP])}

    def test_counts_are_recovered_from_rates(self):
        r = self.rows()[("repair", "exploit_blocked_rate")]
        self.assertEqual((r["k"], r["n"]), (12, 100))
        self.assertEqual((r["ci95_low"], r["ci95_high"]), wilson_ci(12, 100))

    def test_each_rate_uses_its_own_denominator(self):
        rows = self.rows()
        self.assertEqual(rows[("detection", "recall")]["n"], 136)
        self.assertEqual(rows[("detection", "false_positive_rate")]["n"], 136)
        self.assertEqual(rows[("detection", "accuracy")]["n"], 272)
        self.assertEqual(rows[("repair", "changed_code_rate")]["n"], 136)

    def test_rates_without_data_are_skipped(self):
        rep = dict(self.REP, calibrated_candidates=0, compiled_rate=None, exploit_blocked_rate=None,
                   secure_and_functional_rate=None)
        metrics = {r["metric"] for r in confidence_intervals([], [rep])}
        self.assertEqual(metrics, {"changed_code_rate", "new_high_static_issue_rate"})


if __name__ == "__main__":
    unittest.main()
