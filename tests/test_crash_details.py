import unittest

from pipeline.vul4c_runner import crash_details


class CrashDetailsTest(unittest.TestCase):
    def test_keeps_what_and_where(self):
        out = ("noise\n/src/a.c:12:3: runtime error: division by zero\n"
               "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
               "    #0 0x1 in f /src/a.c:14\n    #9 0x2 in main /src/m.c:1\n"
               "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/a.c:14 in f\n") + "shadow bytes\n" * 500
        got = crash_details(out)
        self.assertEqual(len(got.splitlines()), 4)
        self.assertIn("a.c:14 in f", got)
        self.assertNotIn("#9", got)

    def test_is_bounded(self):
        self.assertEqual(len(crash_details("a.c:1:1: runtime error: x\n" * 100).splitlines()), 40)


if __name__ == "__main__":
    unittest.main()
