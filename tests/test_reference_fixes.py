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
