"""Tests for scripts/patch_pilot_metadata.py (runs inside the Docker sandbox)."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "patch_pilot_metadata.py"
spec = importlib.util.spec_from_file_location("patch_pilot_metadata", SCRIPT)
ppm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ppm)

BIN_CONF = ("ASAN_OPTIONS=detect_leaks=0 CC=gcc CXX=g++ CFLAGS=\"-fsanitize=address -fsanitize=undefined -g\" "
            "./configure --disable-shared")
NM = "./binutils/nm-new -A -D ../VUL4C/exploit"


def sample():
    return {
        "CVE-2017-15023": {"project": "binutils", "compile_command": ["make clean", BIN_CONF,
                           'ASAN_OPTIONS=detect_leaks=0 make CFLAGS="-fsanitize=address -g" -j10'],
                           "compile_command_no_flags": ["make clean", BIN_CONF, "make -j10"], "test_command": [NM]},
        "CVE-2017-14940": {"project": "binutils", "compile_command": ["make clean", BIN_CONF, "make -j10"],
                           "compile_command_no_flags": ["make clean", BIN_CONF, "make -j10"], "test_command": [NM]},
        "CVE-2017-7607": {"project": "elfutils", "compile_command": ["make clean", "./configure", "make -j10"],
                          "compile_command_no_flags": ["make clean", "./configure", "make -j10"],
                          "test_command": ["./src/readelf -a ../VUL4C/exploit"]},
        "CVE-2016-9557": {"project": "jasper", "compile_command": ["make clean", "make -j10"],
                          "compile_command_no_flags": ['./configure CFLAGS="-g -fsanitize=address"', "make -j10"],
                          "test_command": ["./src/appl/imginfo -f ../VUL4C/exploit"]},
    }


class PatchPilotMetadataTest(unittest.TestCase):
    def run_script(self, data):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "Vul4C.json"
            path.write_text(json.dumps(data))
            ppm.patch_metadata(str(path))
            return json.loads(path.read_text())

    def test_leak_only_case_keeps_leak_detection(self):
        out = self.run_script(sample())
        self.assertEqual(out["CVE-2017-15023"]["test_command"], [f"ASAN_OPTIONS=detect_leaks=1 {NM}"])
        self.assertEqual(out["CVE-2017-14940"]["test_command"], [f"ASAN_OPTIONS=detect_leaks=0 {NM}"])

    def test_second_run_changes_nothing(self):
        once = self.run_script(sample())
        self.assertEqual(self.run_script(once), once)
        cmds = once["CVE-2017-15023"]["compile_command"]
        self.assertEqual(cmds.count("make configure-host"), 1)

    def test_binutils_make_keeps_sanitizers(self):
        out = self.run_script(sample())
        make = [c for c in out["CVE-2017-14940"]["compile_command"] if c.startswith("ASAN_OPTIONS=detect_leaks=0 make ")]
        self.assertEqual(len(make), 1)
        self.assertIn("-fsanitize=address", make[0])
        self.assertIn("-j2", make[0])

    def test_no_flags_build_has_no_sanitizers(self):
        out = self.run_script(sample())
        for cve in ("CVE-2017-14940", "CVE-2017-7607", "CVE-2016-9557"):
            self.assertNotIn("-fsanitize", " ".join(out[cve]["compile_command_no_flags"]), cve)


if __name__ == "__main__":
    unittest.main()
