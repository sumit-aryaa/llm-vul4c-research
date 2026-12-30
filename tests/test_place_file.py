"""Finding the file to patch in a real git checkout, without Docker."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from pipeline.vul4c_runner import CaseSandbox, CommandResult, PatchedFile, SandboxConfig

OLD, NEW = b"int a = 1;\n", b"int a = 2;\n"


class PlaceFileTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.src = Path(self.dir.name) / "source"
        self.box = CaseSandbox.__new__(CaseSandbox)
        self.box.cfg = SandboxConfig()
        self.box.case_dir = self.box.upload_dir = self.dir.name
        self.box._sh = self.sh

    def tearDown(self):
        self.dir.cleanup()

    @staticmethod
    def sh(command, timeout, input_text=None):
        r = subprocess.run(["bash", "-c", command], input=(input_text or "").encode(), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT)
        return CommandResult(r.returncode, r.stdout.decode(), 0.0)

    def place(self, files):
        for name, data in files.items():
            path = self.src / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null")
        subprocess.run(["git", "init", "-q"], cwd=self.src, env=env, check=True)
        subprocess.run(["git", "add", "-A"], cwd=self.src, env=env, check=True)
        digest = hashlib.sha256(OLD).hexdigest()
        return self.box._place_file(0, PatchedFile(file_name="j2k.c", repo_path=None, content=NEW, diff="",
                                                   old_sha256=digest))

    def test_same_name_is_settled_by_content(self):
        r = self.place({"lib/mj2/j2k.c": b"other\n", "lib/jp2/j2k.c": OLD})
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertEqual((self.src / "lib/jp2/j2k.c").read_bytes(), NEW)
        self.assertEqual((self.src / "lib/mj2/j2k.c").read_bytes(), b"other\n")

    def test_still_refuses_to_guess(self):
        for files in ({"a/j2k.c": b"x\n", "b/j2k.c": b"y\n"}, {"a/j2k.c": OLD, "b/j2k.c": OLD}):
            r = self.place(files)
            self.assertEqual(r.exit_code, 3)
            self.assertIn("(2 matches)", r.output)

    def test_single_match(self):
        self.assertEqual(self.place({"src/j2k.c": OLD}).exit_code, 0)
        self.assertEqual((self.src / "src/j2k.c").read_bytes(), NEW)


if __name__ == "__main__":
    unittest.main()
