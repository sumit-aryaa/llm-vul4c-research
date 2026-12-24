#!/usr/bin/env python3
"""Find the upstream fix commit for cases whose human fix failed calibration.

Vul4C stores one vulnerable file (OLD) and one fixed file (NEW) per case. For many cases NEW is
the file as it was at the fix commit, which can be dozens of commits after the vulnerable
checkout, so it carries unrelated changes and may depend on other files the fix commit also
changed (headers, new constants, struct fields). Writing NEW over the checkout then fails to
build, or builds without blocking the exploit.

For each such case this script clones the project (GitHub by default, any git host with --any-host; blobless) and looks for the fix
commit after the vulnerable commit:

  file-match  the first later commit where the file equals NEW (whitespace ignored)
  pickaxe     the first later commit that adds one of NEW's distinctive added lines (git log -S)
  sibling     another case with the same vulnerable commit has a fix commit touching this file

It keeps the commit's own diff for source files only (ChangeLog, tests and data are left out)
and checks that it applies to the vulnerable commit. The result is written to
data/reference_fixes/: one <CVE>.diff per case and manifest.json. The sandbox then uses that
diff as the human fix, and calibration in Docker decides whether it really blocks the exploit.

Example:
  python3 scripts/find_reference_fixes.py \\
      --calibration results/fullrun/qwen_7b_benchmark/calibration.jsonl \\
      --benchmark-root /path/to/SoK/Vul4C-Benchmark --cache-dir /tmp/fixscan
"""

import argparse
import glob
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
MIRRORS = {"git://sourceware.org/git/binutils-gdb.git": "https://github.com/bminor/binutils-gdb.git"}
CODE_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".C", ".H")
MAX_LATER_COMMITS = 200


def sh(cmd: str, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True)


def squash(b: bytes) -> bytes:
    return re.sub(rb"\s+", b"", b)


def failing_cases(calibration: str) -> List[Dict[str, Any]]:
    """Cases whose vulnerable build reproduces but whose human fix did not work (latest record each)."""
    latest: Dict[str, Dict[str, Any]] = {}
    with open(calibration, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rec = json.loads(line)
                latest[rec["case_key"]] = rec
    out = []
    for key, rec in sorted(latest.items()):
        v, ref = rec.get("vulnerable") or {}, rec.get("reference") or {}
        reproduces = v.get("compiled") is True and v.get("exploit_outcome") == "crash"
        fixed = ref.get("compiled") is True and ref.get("exploit_outcome") == "no_crash"
        if reproduces and not fixed:
            out.append({"case_key": key, "reference": ref})
    return out


def clone_url(entry: Dict[str, Any], any_host: bool = False) -> Optional[str]:
    m = re.search(r"git clone (\S+)", " ".join(entry.get("get_command", [])))
    if not m:
        return None
    if any_host:
        return m.group(1)
    url = MIRRORS.get(m.group(1), m.group(1))
    return url if url.startswith("https://github.com/") else None


def find_commit(repo: str, vuln: str, path: str, case_dir: str) -> (Optional[str], Optional[str]):
    q = shlex.quote
    new = glob.glob(f"{case_dir}/*_NEW.*")
    target = squash(Path(new[0]).read_bytes()) if new else None
    later = sh(f"git rev-list --reverse --ancestry-path {vuln}..HEAD -- {q(path)}", repo).stdout.decode().split()
    if target is not None:
        for rev in later[:MAX_LATER_COMMITS]:
            if squash(sh(f"git show {rev}:{q(path)}", repo).stdout) == target:
                return rev, "file-match"
    diffs = glob.glob(f"{case_dir}/*.diff")
    if diffs:
        added = [ln[1:].strip() for ln in open(diffs[0], errors="replace")
                 if ln.startswith("+") and not ln.startswith("+++")]
        added = sorted({a for a in added if len(a) >= 12 and not a.startswith(("/*", "*", "//"))},
                       key=len, reverse=True)[:5]
        for line in added:
            hits = sh(f"git log --reverse --ancestry-path --format=%H -F -S {q(line)} {vuln}..HEAD -- {q(path)}",
                      repo).stdout.decode().split()
            if hits:
                return hits[0], "pickaxe"
    return None, None


def code_diff(repo: str, commit: str) -> (str, List[str]):
    files = sh(f"git show --format= --name-only {commit}", repo).stdout.decode().split()
    code = [f for f in files if f.endswith(CODE_EXT)]
    diff = sh(f"git diff {commit}^ {commit} -- " + " ".join(shlex.quote(f) for f in code), repo).stdout
    return diff.decode("utf-8", "surrogateescape"), code


def applies(repo: str, vuln: str, diff_path: str) -> bool:
    sh("rm -rf .fixscan_wt; git worktree prune", repo)
    sh(f"git worktree add -q --detach .fixscan_wt {vuln}", repo)
    ok = sh(f"git apply --check -C1 {shlex.quote(diff_path)}", os.path.join(repo, ".fixscan_wt")).returncode == 0
    sh("git worktree remove --force .fixscan_wt", repo)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--calibration", required=True, help="calibration.jsonl of a full run")
    ap.add_argument("--benchmark-root", required=True, help="path to Vul4C-Benchmark")
    ap.add_argument("--vul4c-json", help="Vul4C.json (default: <benchmark-root>/../Vul4C_Src/Vul4C.json)")
    ap.add_argument("--cache-dir", default="/tmp/fixscan", help="where project clones are kept")
    ap.add_argument("--out", default=str(REPO_ROOT / "data" / "reference_fixes"))
    ap.add_argument("--any-host", action="store_true",
                    help="clone from the URL in Vul4C.json (e.g. sourceware.org for binutils), not only GitHub")
    args = ap.parse_args()

    bench = Path(args.benchmark_root)
    dataset = json.loads(Path(args.vul4c_json or bench.parent / "Vul4C_Src" / "Vul4C.json").read_text())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    os.makedirs(args.cache_dir, exist_ok=True)

    found: Dict[str, Dict[str, Any]] = {}
    rejected: Dict[str, str] = {}
    pending_sibling = []
    for case in failing_cases(args.calibration):
        key = case["case_key"]
        project, cve = key.split("/")
        entry = dataset.get(cve)
        url = clone_url(entry or {}, args.any_host)
        if not entry or not url:
            rejected[key] = "project is not a git clone on an allowed host (tarball, Mercurial or unknown); not searched"
            continue
        repo = os.path.join(args.cache_dir, project)
        if not os.path.isdir(repo) and sh(f"git clone -q --filter=blob:none --no-checkout {url} {repo}").returncode:
            rejected[key] = f"clone failed: {url}"
            continue
        commit, method = find_commit(repo, entry["hash"], entry["file_name"], str(bench / project / cve))
        if not commit:
            pending_sibling.append((key, repo, entry))
            continue
        found[key] = {"repo": url, "vulnerable_commit": entry["hash"], "commit": commit, "method": method,
                      "_repo_dir": repo}

    for key, repo, entry in pending_sibling:
        sib = next((f for k, f in found.items() if f["vulnerable_commit"] == entry["hash"]
                    and entry["file_name"] in sh(f"git show --format= --name-only {f['commit']}", repo)
                    .stdout.decode().split()), None)
        if sib:
            found[key] = dict(sib, method="sibling")
        else:
            rejected[key] = "no later commit matches the benchmark fix"

    manifest: Dict[str, Any] = {"cases": {}, "not_used": {}}
    for key, f in sorted(found.items()):
        repo = f.pop("_repo_dir")
        cve = key.split("/")[1]
        diff, files = code_diff(repo, f["commit"])
        diff_path = out / f"{cve}.diff"
        diff_path.write_text(diff, encoding="utf-8", errors="surrogateescape")
        if not diff.strip() or not applies(repo, f["vulnerable_commit"], str(diff_path)):
            diff_path.unlink()
            rejected[key] = f"fix commit {f['commit'][:12]} ({f['method']}) does not apply to the vulnerable commit"
            continue
        subject = sh(f"git log -1 --format=%s {f['commit']}", repo).stdout.decode().strip()
        between = len(sh(f"git rev-list {f['vulnerable_commit']}..{f['commit']}^", repo).stdout.split())
        manifest["cases"][key] = dict(f, diff=diff_path.name, files=files, subject=subject,
                                      commits_between=between)
    manifest["not_used"] = dict(sorted(rejected.items()))
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    print(f"{len(manifest['cases'])} fix commits written to {out}; {len(rejected)} cases not used")
    for key, why in manifest["not_used"].items():
        print(f"  not used: {key}: {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
