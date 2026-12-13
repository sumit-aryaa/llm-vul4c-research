#!/usr/bin/env python3
"""
Patch Vul4C benchmark metadata inside the isolated Docker evaluation container.
This modifies only the in-container /SoK-main/Vul4C_Src/Vul4C.json before checkout.
The host repository and host benchmark files remain completely untouched.
"""

import json
import os
import re
import sys

DEFAULT_TARGET = "/SoK-main/Vul4C_Src/Vul4C.json"

# Cases whose proof-of-concept shows up ONLY as a LeakSanitizer report (see the case's README).
# Leak detection stays on for their exploit run; otherwise they could never reproduce.
LEAK_SIGNAL_CASES = {"CVE-2017-15023"}
_SANITIZER_RE = re.compile(r"\s*-fsanitize=[^\s\"']+")


def _strip_sanitizers(cmd: str) -> str:
    return re.sub(r"\s{2,}", " ", _SANITIZER_RE.sub("", cmd)).strip()


def _extract_sanitizers(cmd: str) -> str:
    found = []
    for tok in re.findall(r"-fsanitize=[^\s\"']+", cmd):
        if tok not in found:
            found.append(tok)
    return " ".join(found)


def _cap_jobs(cmd: str, jobs: int = 2) -> str:
    return re.sub(r"-j\d+", f"-j{jobs}", cmd)


def patch_metadata(target_path: str = DEFAULT_TARGET) -> None:
    if not os.path.exists(target_path):
        raise FileNotFoundError(f"Target metadata file not found: {target_path}")

    with open(target_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 1. elfutils (all cases): remove ASAN from ./configure (avoids conftest hang in WSL Docker)
    #    and keep ASAN only on make -j2; strip ASAN from compile_command_no_flags.
    for cve, entry in data.items():
        if entry.get("project") != "elfutils":
            continue
        entry["compile_command"] = [
            "make clean",
            './configure --enable-shared=no CFLAGS="-Wno-error -g" CXXFLAGS="-Wno-error -g"',
            'make CFLAGS="-Wno-error -fsanitize=address -fno-omit-frame-pointer -g" '
            'CXXFLAGS="-Wno-error -fsanitize=address -fno-omit-frame-pointer -g" '
            'LDFLAGS="-fsanitize=address -fno-omit-frame-pointer" -j2',
        ]
        entry["compile_command_no_flags"] = [
            "make clean",
            './configure --enable-shared=no CFLAGS="-Wno-error -g" CXXFLAGS="-Wno-error -g"',
            "make -j2",
        ]

    # 2. binutils (all cases):
    #    - Clean ./configure (no ASAN/UBSAN) + upfront `make configure-host` so nested
    #      sub-configures (intl, libiberty, bfd, etc.) never hang on ASAN conftests.
    #    - Pass original sanitizer flags only during `make -j2`.
    #    - Strip sanitizer flags from compile_command_no_flags and ensure detect_leaks=0 on tests.
    bin_cflags = "-DFORTIFY_SOURCE=2 -fstack-protector-all -fno-omit-frame-pointer -g -Wno-error"
    bin_configure_clean = (
        f"ASAN_OPTIONS=detect_leaks=0 CC=gcc CXX=g++ "
        f'CFLAGS="{bin_cflags}" '
        f'CXXFLAGS="{bin_cflags}" '
        f"./configure --disable-shared --disable-gdb --disable-libdecnumber --disable-readline --disable-sim "
        f"LIBS='-ldl -lutil'"
    )
    for cve, entry in data.items():
        if entry.get("project") != "binutils":
            continue
        orig_compile = entry.get("compile_command", [])
        sans = _extract_sanitizers(" ".join(orig_compile)) or "-fsanitize=address -fsanitize=undefined"
        tail_cmds = [c for c in orig_compile if c.startswith("cp ")]
        # "make configure-host" is added below; leave it out here so a second run changes nothing.
        make_cmds = [c for c in orig_compile
                     if "make " in c and c not in ("make clean", "make configure-host")]
        has_explicit_make_cflags = any("CFLAGS=" in c for c in make_cmds)
        if has_explicit_make_cflags:
            patched_make = [_cap_jobs(c, 2) for c in make_cmds]
        else:
            patched_make = [
                f'ASAN_OPTIONS=detect_leaks=0 make CFLAGS="-ldl -lutil {sans} -g" '
                f'CXXFLAGS="{sans} -ldl -lutil -g" LDFLAGS=" -ldl -lutil {sans}" -j2'
            ]
        entry["compile_command"] = ["make clean", bin_configure_clean, "make configure-host"] + patched_make + tail_cmds
        entry["compile_command_no_flags"] = ["make clean", bin_configure_clean, "make configure-host", "make -j2"] + tail_cmds
        tcmds = entry.get("test_command") or []
        leaks = "1" if cve in LEAK_SIGNAL_CASES else "0"
        entry["test_command"] = [
            c if "ASAN_OPTIONS=" in c else f"ASAN_OPTIONS=detect_leaks={leaks} {c}"
            for c in tcmds
        ]

    # 3. Leak-only cases outside binutils keep leak detection on as well (the container's
    #    default environment turns it off).
    for cve in LEAK_SIGNAL_CASES:
        entry = data.get(cve)
        if entry and entry.get("project") != "binutils":
            entry["test_command"] = [c if "ASAN_OPTIONS=" in c else f"ASAN_OPTIONS=detect_leaks=1 {c}"
                                     for c in entry.get("test_command") or []]

    # 4. jasper / imagemagick / libdwarf: strip -fsanitize from compile_command_no_flags and cap -j2
    for cve, entry in data.items():
        if entry.get("project") in ("jasper", "imagemagick", "libdwarf"):
            nof = entry.get("compile_command_no_flags") or []
            entry["compile_command_no_flags"] = [_cap_jobs(_strip_sanitizers(c), 2) for c in nof]
            entry["compile_command"] = [_cap_jobs(c, 2) for c in entry.get("compile_command", [])]

    with open(target_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

    print(f"[OK] Patched {target_path} successfully.")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_TARGET
    patch_metadata(target)
