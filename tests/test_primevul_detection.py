"""Tests for scripts/eval_primevul_detection.py (detection on PrimeVul's test split)."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "eval_primevul_detection.py"
spec = importlib.util.spec_from_file_location("eval_primevul_detection", SCRIPT)
epd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(epd)

CONFIG = Path(__file__).resolve().parent.parent / "config" / "experiment.json"


def record(idx, target, code, commit, cve="CVE-2021-0001"):
    return {"idx": idx, "project": "demo", "commit_id": commit, "target": target, "func": code,
            "file_name": "a.c", "cwe": ["CWE-787"], "cve": cve, "cve_desc": "overflow"}


def write_input(path, n_pairs, long_pair=False, identical_pair=False):
    recs = []
    for i in range(n_pairs):
        recs.append(record(2 * i, 1, f"int f{i}(int x) {{\n  return x;\n}}\n", f"{i:040x}"))
        recs.append(record(2 * i + 1, 0, f"int f{i}(int x) {{\n  return x + 1;\n}}\n", f"{i:040x}"))
    if long_pair:
        body = "".join(f"  x += {k};\n" for k in range(400))
        recs.append(record(900, 1, "int g(int x) {\n" + body + "}\n", "f" * 40))
        recs.append(record(901, 0, "int g(int x) {\n" + body + "  return x;\n}\n", "f" * 40))
    if identical_pair:
        recs.append(record(950, 1, "int h(void) {\n  return 1;\n}\n", "e" * 40))
        recs.append(record(951, 0, "int h(void) {\n  return 1;\n}\n", "e" * 40))
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))


class PrimeVulDetectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.inp = self.tmp / "primevul_test_paired.jsonl"

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_script(self, *extra):
        return epd.main(["--config", str(CONFIG), "--input", str(self.inp), "--models", "oracle", "identity",
                         "--out", str(self.tmp / "out"), *extra])

    def test_sanity_models_and_outputs(self):
        write_input(self.inp, 5)
        self.assertEqual(self.run_script(), 0)
        rows = {r["model"]: r for r in epd.write_report(self.tmp / "out", {})}
        self.assertEqual(rows["oracle"]["pair_accuracy"], 1.0)
        self.assertEqual(rows["identity"]["false_positive_rate"], 1.0)
        self.assertEqual(rows["identity"]["accuracy"], 0.5)
        for name in ("generations.jsonl", "detection_summary.csv", "confidence_intervals.csv",
                     "report.md", "manifest.json"):
            self.assertTrue((self.tmp / "out" / name).exists(), name)

    def test_unusable_pairs_are_removed_and_counted(self):
        write_input(self.inp, 3, long_pair=True, identical_pair=True)
        self.run_script()
        manifest = json.loads((self.tmp / "out" / "manifest.json").read_text())
        self.assertEqual(manifest["pairs_used"], 3)
        self.assertEqual(manifest["removed_too_long"], 1)
        self.assertEqual(manifest["removed_no_code_change"], 1)

    def test_resumes_and_subset_is_stable(self):
        write_input(self.inp, 6)
        self.run_script("--max-pairs", "4")
        gens = self.tmp / "out" / "generations.jsonl"
        first = gens.read_text()
        self.assertEqual(len(first.splitlines()), 2 * 2 * 4)   # 2 models x 2 versions x 4 pairs
        self.run_script("--max-pairs", "4")
        self.assertEqual(gens.read_text(), first)               # nothing asked again

    def test_unknown_model_is_rejected(self):
        write_input(self.inp, 1)
        with self.assertRaises(SystemExit):
            epd.main(["--config", str(CONFIG), "--input", str(self.inp), "--models", "no-such-model",
                      "--out", str(self.tmp / "out")])


if __name__ == "__main__":
    unittest.main()
