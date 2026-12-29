"""Tests for scripts/review_patches.py (human review of patches that block an exploit)."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import review_patches as rp

PATCH = "--- a/src/foo.c\n+++ b/src/foo.c\n@@ -2,1 +2,2 @@\n+  if (n > 8) return;\n   copy(n);\n"


def ev(model, case, sha, outcome="no_crash", **extra):
    return dict({"key": f"{model}|{case}", "model": model, "case_key": case, "true_cwe": "CWE-787",
                 "case_calibrated": True, "compiled": True, "exploit_outcome": outcome, "patch_sha256": sha,
                 "test_summary": None, "tests_preserved": None, "secure_and_functional": True}, **extra)


class TestReviewPatches(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.dir.name)
        case = self.tmp / "bench" / "demo" / "CVE-1"
        case.mkdir(parents=True)
        (case / "CVE-1_foo.c_OLD.c").write_text("void f(int n) {\n  copy(n);\n}\n")
        (case / "CVE-1_foo.c.diff").write_text("+ human fix line\n")
        runs = {"run_a": [ev("model-a", "demo/CVE-1", "s1"), ev("oracle", "demo/CVE-1", "s0"),
                          ev("model-a", "demo/CVE-2", "s9", "crash"),
                          ev("model-a", "demo/CVE-3", "s8", case_calibrated=False)],
                "run_b": [ev("model-b", "demo/CVE-1", "s1"), ev("model-c", "demo/CVE-1", "s2")]}
        for name, evs in runs.items():
            d = self.tmp / name
            d.mkdir()
            (d / "evaluations.jsonl").write_text("".join(json.dumps(e) + "\n" for e in evs))
            (d / "generations.jsonl").write_text("".join(json.dumps({"key": e["key"], "patch": PATCH}) + "\n" for e in evs))
        self.out = self.tmp / "review"
        self.items = rp.export([self.tmp / "run_a", self.tmp / "run_b"], self.tmp / "bench", self.out)

    def tearDown(self):
        self.dir.cleanup()

    def fill(self, who, verdicts):
        rows = rp.read_sheet(self.out / f"{who}.csv")
        for r, v in zip(rows, verdicts):
            r["verdict"] = v
        rp.write_sheet(self.out / f"{who}.csv", rows)

    def test_export_merges_same_patch_and_hides_models(self):
        self.assertEqual(len(self.items), 2)
        self.assertEqual(sorted(len(i["sources"]) for i in self.items), [1, 2])
        packet = (self.out / "review_packet.md").read_text()
        for hidden in ("model-a", "model-b", "model-c", "run_a"):
            self.assertNotIn(hidden, packet)
        self.assertIn("human fix line", packet)
        self.assertIn("    2    copy(n);", packet)

    def test_import_agreement_then_settle(self):
        self.fill("reviewer_1", ["real_fix", "Breaks function"])
        self.fill("reviewer_2", ["real_fix", "real_fix"])
        res = rp.import_sheets(self.out)
        self.assertEqual((res["reviewed_by_both"], res["agreement"], len(res["to_settle"])), (2, 0.5, 1))
        rows = rp.read_sheet(self.out / "final.csv")
        rows[0]["verdict"] = "breaks_function"
        rp.write_sheet(self.out / "final.csv", rows)
        res = rp.import_sheets(self.out)
        self.assertEqual(res["to_settle"], [])
        self.assertEqual(sorted(res["verdicts"].values()), ["breaks_function", "real_fix"])
        self.assertEqual(sum(sum(m.values()) for m in res["by_model"].values()), 3)

    def test_blank_lines_in_a_sheet_are_ignored(self):
        path = self.out / "reviewer_1.csv"
        rows = rp.read_sheet(path)
        path.write_text("\n" + path.read_text() + ",,,,\n\n")
        self.assertEqual(rp.read_sheet(path), rows)

    def test_note_compares_failing_tests_with_the_human_fix(self):
        t = {"pass": 79, "total": 86, "fail": 7}
        self.assertIn("no worse", rp.test_note({"tests": t, "tests_preserved": True}))
        self.assertIn("(worse", rp.test_note({"tests": t, "tests_preserved": False}))

    def test_new_export_keeps_verdicts_and_bad_label_is_reported(self):
        self.fill("reviewer_1", ["real_fix", "maybe"])
        rp.export([self.tmp / "run_a", self.tmp / "run_b"], self.tmp / "bench", self.out)
        self.assertEqual(rp.read_sheet(self.out / "reviewer_1.csv")[0]["verdict"], "real_fix")
        with self.assertRaises(ValueError):
            rp.import_sheets(self.out)


if __name__ == "__main__":
    unittest.main()
