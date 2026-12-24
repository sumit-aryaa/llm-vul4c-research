"""Tests for using an upstream fix commit (a multi-file diff) as the human fix."""

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.vul4c_runner import CaseSandbox, CommandResult, RepoDiff, SandboxConfig

UPSTREAM_DIFF = (
    "--- a/src/foo.h\n+++ b/src/foo.h\n@@ -1 +1,2 @@\n #define A 1\n+#define LIMIT 8\n"
    "--- a/src/foo.c\n+++ b/src/foo.c\n@@ -10,2 +10,4 @@\n     char tmp[8];\n+    if (n > LIMIT)\n+        return -1;\n"
    "     memcpy(tmp, buf, n);\n"
)


class PatchingDocker:
    """Fake container: `patch` succeeds unless the diff contains BAD; records every shell command."""

    def __init__(self):
        import base64
        self.b64 = base64
        self.uploads, self.commands = {}, []

    def __call__(self, argv, timeout, input_text=None):
        cmd = argv[-1] if argv[1] == "exec" else " ".join(argv[1:])
        self.commands.append(cmd)
        if cmd.startswith("base64 -d > "):
            self.uploads[cmd[len("base64 -d > "):].strip("'")] = self.b64.b64decode(input_text)
            return CommandResult(0, "", 0.01)
        if "patch --dry-run" in cmd:
            diff = next(v for k, v in self.uploads.items() if k.endswith("repo0.diff"))
            if b"BAD" in diff:
                return CommandResult(1, "Hunk #1 FAILED at 10.", 0.01)
            return CommandResult(0, "checking file src/foo.c\nVUL4C_EVAL: applied upstream diff x", 0.01)
        if cmd.startswith("vul4c reproduce"):
            return CommandResult(0, "program exited normally", 0.01)
        return CommandResult(0, "", 0.01)


def sandbox(fake):
    cfg = SandboxConfig.from_dict({"run_tests": False, "disable_network_after_checkout": False})
    return CaseSandbox(cfg, "CVE-2099-0001", executor=fake)


class TestRepoDiffInSandbox(unittest.TestCase):

    def test_upstream_diff_is_applied_at_source_root(self):
        fake = PatchingDocker()
        with sandbox(fake) as sb:
            res = sb.evaluate("reference", [RepoDiff(UPSTREAM_DIFF, "upstream_commit:abc123")])
        self.assertTrue(res.applied)
        self.assertEqual(res.apply_mode, "upstream_commit")
        self.assertEqual(res.exploit_outcome, "no_crash")
        patch_cmd = next(c for c in fake.commands if "patch --dry-run" in c)
        self.assertIn("/source && patch --dry-run -p1", patch_cmd)
        uploaded = next(v for k, v in fake.uploads.items() if k.endswith("repo0.diff"))
        self.assertEqual(uploaded.decode(), UPSTREAM_DIFF)

    def test_failed_dry_run_is_an_apply_failure(self):
        fake = PatchingDocker()
        with sandbox(fake) as sb:
            res = sb.evaluate("reference", [RepoDiff(UPSTREAM_DIFF + "BAD\n", "upstream_commit:abc123")])
        self.assertFalse(res.applied)
        self.assertEqual(res.status, "apply_failed")
        self.assertIn("FAILED", res.logs["apply"])
        self.assertFalse(any(c.startswith("vul4c compile") for c in fake.commands))


if __name__ == "__main__":
    unittest.main()


import json  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402

from pipeline import run_experiment as rx  # noqa: E402
from tests.test_experiment_pipeline import NEW, OLD, FakeDocker  # noqa: E402

# The benchmark's NEW file also carries unrelated later changes that do not build on their own
# (the real failure: e.g. a constant defined in a header the benchmark does not include).
NEW_WITH_DRIFT = NEW.replace("int main_entry(void)", "/* BROKEN: needs a header change */\nint main_entry(void)")
FIX_ONLY_DIFF = (
    "--- a/src/foo.c\n+++ b/src/foo.c\n@@ -10,2 +10,4 @@\n     char tmp[8];\n"
    "+    if (n > 8)\n+        return -1;\n     memcpy(tmp, buf, n);\n"
)


class UpstreamFakeDocker(FakeDocker):
    """FakeDocker that also understands the GNU patch command used for upstream diffs."""

    def __call__(self, argv, timeout, input_text=None):
        cmd = argv[-1] if argv[1] == "exec" else ""
        if "patch --dry-run" in cmd:
            diff = next(v for k, v in self.uploads.items() if k.endswith("repo0.diff"))
            self.fixed = self.fixed or b"if (n > 8)" in diff
            self.broken = self.broken or b"BROKEN" in diff
            self.calls.append(argv)
            return CommandResult(0, "patching file src/foo.c", 0.01)
        return super().__call__(argv, timeout, input_text)


class TestUpstreamReferenceInPipeline(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        case = self.tmp / "bench" / "demo" / "CVE-2099-0001"
        case.mkdir(parents=True)
        (case / "CVE-2099-0001_CWE-787_foo.c_OLD.c").write_text(OLD)
        (case / "CVE-2099-0001_CWE-787_foo.c_NEW.c").write_text(NEW_WITH_DRIFT)
        import difflib
        (case / "CVE-2099-0001_CWE-787_foo.c.diff").write_text("".join(difflib.unified_diff(
            OLD.splitlines(True), NEW_WITH_DRIFT.splitlines(True), "a/src/foo.c", "b/src/foo.c")))
        (case / "README.txt").write_text("Affected version: 1.0\n==1==ERROR: AddressSanitizer: overflow\n")
        fixes = self.tmp / "fixes"
        fixes.mkdir()
        (fixes / "CVE-2099-0001.diff").write_text(FIX_ONLY_DIFF)
        (fixes / "manifest.json").write_text(json.dumps({"cases": {"demo/CVE-2099-0001": {
            "commit": "abc123", "repo": "https://example.org/demo.git", "method": "file-match",
            "diff": "CVE-2099-0001.diff"}}}))
        self.manifest = str(fixes / "manifest.json")
        self.cfg = rx._merge(rx.DEFAULTS, {
            "experiment_name": "t", "output_dir": str(self.tmp / "out"),
            "benchmark_root": str(self.tmp / "bench"), "cases": ["demo/CVE-2099-0001"],
            "static_analysis": {"enabled": False}, "reference_fixes": None,
            "models": [{"name": "oracle", "provider": "oracle"}, {"name": "identity", "provider": "identity"}],
        })
        self.out = Path(self.cfg["output_dir"]) / "t"
        self.out.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _evaluate(self, cfg, cases, fake):
        rx.run_evaluation(cfg, cases, self.out, sandbox_factory=lambda c, cve: CaseSandbox(c, cve, executor=fake))
        cal = rx.latest_by(rx.read_jsonl(self.out / "calibration.jsonl"), "case_key")[0]
        evs = {e["model"]: e for e in rx.latest_by(rx.read_jsonl(self.out / "evaluations.jsonl"))}
        return cal, evs

    def test_upstream_fix_recovers_a_case_and_the_oracle(self):
        cases, skipped = rx.prepare_cases(self.cfg)
        self.assertEqual(len(cases), 1, skipped)
        rx.run_generation(self.cfg, cases, self.out)
        fake = UpstreamFakeDocker()

        # Benchmark NEW file only: the human fix does not build, so the case is not calibrated.
        cal, evs = self._evaluate(self.cfg, cases, fake)
        self.assertFalse(cal["calibrated"])
        self.assertEqual(cal["reference_source"], "benchmark_file")
        self.assertEqual(evs["oracle"]["status"], "case_not_calibrated")

        # With the upstream fix commit the case is recalibrated and the oracle re-evaluated.
        cfg = dict(self.cfg, reference_fixes=self.manifest)
        cal, evs = self._evaluate(cfg, cases, fake)
        self.assertTrue(cal["calibrated"], cal["reasons"])
        self.assertEqual(cal["reference_source"], "upstream_commit:abc123")
        self.assertEqual(cal["reference_apply_mode"], "upstream_commit")
        self.assertTrue(evs["oracle"]["secure_and_functional"])
        self.assertEqual(evs["oracle"]["apply_mode"], "upstream_commit")
        self.assertEqual(evs["identity"]["exploit_outcome"], "crash")

        # A further run with the same manifest does no new sandbox work.
        n = len(fake.calls)
        self._evaluate(cfg, cases, fake)
        self.assertEqual(len(fake.calls), n)

    def test_cases_without_an_entry_keep_the_benchmark_file(self):
        cases, _ = rx.prepare_cases(self.cfg)
        fixes = rx.load_reference_fixes(dict(self.cfg, reference_fixes=self.manifest))
        self.assertEqual(rx.reference_source(cases[0], fixes), "upstream_commit:abc123")
        self.assertEqual(rx.reference_source(cases[0], {}), "benchmark_file")
        self.assertEqual(type(rx.reference_payload(cases[0], {})[0]).__name__, "PatchedFile")


    def test_report_lists_upstream_reference_cases(self):
        cases, _ = rx.prepare_cases(self.cfg)
        rx.run_generation(self.cfg, cases, self.out)
        cfg = dict(self.cfg, reference_fixes=self.manifest)
        self._evaluate(cfg, cases, UpstreamFakeDocker())
        summary = rx.run_report(cfg, self.out)
        self.assertEqual(summary["upstream_reference_cases"], 1)
        self.assertIn("use the upstream fix commit as the human fix", (self.out / "report.md").read_text())
