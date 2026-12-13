"""Tests for the confidence intervals reported with every rate."""
import unittest

from pipeline.metrics import wilson_ci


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


if __name__ == "__main__":
    unittest.main()
