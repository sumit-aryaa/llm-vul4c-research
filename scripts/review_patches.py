#!/usr/bin/env python3
"""Human review of the patches that block an exploit: real fix, or functionality removed?

A patch can stop the exploit, and even pass the tests, by rejecting valid input or deleting
code. This script collects every such patch from the given result folders, once per distinct
patch, and writes a review packet that hides which model wrote it.

  export   writes review_packet.md (read on GitHub) and one sheet per reviewer
  import   compares the sheets: agreement, Cohen's kappa, and final.csv for the disagreements

Verdicts: real_fix, breaks_function, unsure.

Usage:
  python3 scripts/review_patches.py export --benchmark-root /path/to/Vul4C-Benchmark \\
      --results results/fullrun/* results/hf_base/* results/finetune_1.5b_base_vs_lora results/finetune/finetune_*
  python3 scripts/review_patches.py import
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.metrics import cohen_kappa  # noqa: E402
from pipeline.run_experiment import latest_by, load_reference_fixes, read_jsonl  # noqa: E402

LABELS = ("real_fix", "breaks_function", "unsure")
SANITY = ("oracle", "identity")
REVIEWERS = ("reviewer_1", "reviewer_2")
CONTEXT = 25


def find_generation(folder: Path) -> Path:
    """generations.jsonl of a run; results/fullrun/<x> keeps its answers in results/<x>."""
    for p in (folder / "generations.jsonl", folder.parent.parent / folder.name / "generations.jsonl"):
        if p.exists():
            return p
    raise FileNotFoundError(f"no generations.jsonl for {folder}")


def collect(folders: List[Path]) -> List[Dict[str, Any]]:
    """Distinct patches (case + patch text) that block the exploit on a calibrated case."""
    items: Dict[str, Dict[str, Any]] = {}
    for folder in folders:
        evals = [e for e in latest_by(read_jsonl(folder / "evaluations.jsonl"))
                 if e["model"] not in SANITY and e.get("case_calibrated") and e.get("compiled")
                 and e.get("exploit_outcome") == "no_crash"]
        if not evals:
            continue
        gens = {g["key"]: g for g in latest_by(read_jsonl(find_generation(folder)))}
        for e in evals:
            pid = hashlib.sha256(f"{e['case_key']}\0{e['patch_sha256']}".encode()).hexdigest()[:10]
            it = items.setdefault(pid, {
                "patch_id": pid, "case_key": e["case_key"], "cwe": e.get("true_cwe") or "",
                "patch": gens[e["key"]]["patch"], "tests": e.get("test_summary"),
                "tests_preserved": e.get("tests_preserved"), "sources": []})
            it["sources"].append({"results": str(folder), "model": e["model"], "sample": e.get("sample", 0),
                                  "secure_and_functional": bool(e.get("secure_and_functional"))})
    return [items[k] for k in sorted(items)]    # the id is a hash, so the order hides the model


def test_note(it: Dict[str, Any]) -> str:
    t = it["tests"]
    if not t:
        return "no test results for this case"
    note = f"{t.get('pass', 0)} of {t.get('total', 0)} pass, {t.get('fail', 0)} fail"
    if t.get("fail") and it.get("tests_preserved") is not None:
        note += " (no worse than with the developers' fix)" if it["tests_preserved"] else " (worse than with the developers' fix)"
    return note


def original_code(case_dir: Path, patch: str) -> str:
    """Lines around the first change, from the vulnerable file, with line numbers."""
    name = re.search(r"^--- a/(.+)$", patch, re.M)
    hunk = re.search(r"^@@ -(\d+)", patch, re.M)
    old = [p for p in sorted(case_dir.glob("*_OLD.*")) if name and Path(name.group(1)).name in p.name]
    if not (old and hunk):
        return ""
    lines = old[0].read_text(encoding="utf-8", errors="replace").splitlines()
    at = int(hunk.group(1)) - 1
    lo, hi = max(0, at - CONTEXT), min(len(lines), at + CONTEXT + 10)
    return "\n".join(f"{n + 1:5d}  {lines[n]}" for n in range(lo, hi))


def human_fix(case_key: str, case_dir: Path, fixes: Dict[str, Any]) -> str:
    if case_key in fixes:
        return fixes[case_key]["diff_text"]
    return "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sorted(case_dir.glob("*.diff")))


def fence(text: str, lang: str = "", limit: int = 150) -> str:
    lines = text.replace("```", "'''").rstrip().splitlines()
    more = [f"... ({len(lines) - limit} more lines)"] if len(lines) > limit else []
    return "\n".join([f"```{lang}"] + lines[:limit] + more + ["```"])


def export(folders: List[Path], bench: Path, out: Path) -> List[Dict[str, Any]]:
    items = collect(folders)
    fixes = load_reference_fixes({"reference_fixes": "data/reference_fixes/manifest.json"})
    out.mkdir(parents=True, exist_ok=True)
    md = ["# Patch review packet", "",
          "Every patch below stops the exploit. Decide whether it is a real fix. Read `HOW_TO_REVIEW.md` first. "
          "Model names are hidden: do not open `sources.json` or anything in `notes/` before you finish, do not "
          "use an AI tool, and do not discuss items yet.", "",
          "| Verdict | Use it when |", "|---|---|",
          "| `real_fix` | The dangerous operation is prevented and valid input still works. |",
          "| `breaks_function` | It stops the crash by deleting code or refusing input that should work. |",
          "| `unsure` | You cannot tell. Say why. |", ""]
    for n, it in enumerate(items, 1):
        case_dir = bench / it["case_key"]
        cve = it["case_key"].split("/")[1]
        md += [f"## Item {n}: `{it['patch_id']}`", "",
               f"- Case: {it['case_key']} ({it['cwe']}), [description on NVD](https://nvd.nist.gov/vuln/detail/{cve})",
               f"- Project tests with this patch: {test_note(it)}", "", "**The model's patch**", "",
               fence(it["patch"], "diff"), "", "<details><summary>Original vulnerable code around the change</summary>",
               "", fence(original_code(case_dir, it["patch"]), "c"), "", "</details>", "",
               "<details><summary>The developers' own fix</summary>", "",
               fence(human_fix(it["case_key"], case_dir, fixes), "diff"), "", "</details>", ""]
    (out / "review_packet.md").write_text("\n".join(md), encoding="utf-8")
    (out / "sources.json").write_text(json.dumps(
        {it["patch_id"]: {"case_key": it["case_key"], "sources": it["sources"]} for it in items}, indent=1) + "\n")
    for who in REVIEWERS:
        path = out / f"{who}.csv"
        kept = {r["patch_id"]: r for r in read_sheet(path)}     # verdicts survive a new export
        write_sheet(path, [{"item": n, "patch_id": it["patch_id"], "case": it["case_key"],
                            "verdict": kept.get(it["patch_id"], {}).get("verdict", ""),
                            "reason": kept.get(it["patch_id"], {}).get("reason", "")}
                           for n, it in enumerate(items, 1)])
    return items


def read_sheet(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(line for line in fh if line.strip(" ,\r\n")))    # editors add blank lines


def write_sheet(path: Path, rows: List[Dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["item", "patch_id", "case", "verdict", "reason"])
        w.writeheader()
        w.writerows(rows)


def label(value: Optional[str], where: str) -> Optional[str]:
    v = (value or "").strip().lower().replace(" ", "_").replace("-", "_")
    if v and v not in LABELS:
        raise ValueError(f"{where}: '{value}' is not one of {', '.join(LABELS)}")
    return v or None


def import_sheets(out: Path) -> Dict[str, Any]:
    sources = json.loads((out / "sources.json").read_text())
    first, second = ({r["patch_id"]: r for r in read_sheet(out / f"{w}.csv")} for w in REVIEWERS)
    final = {r["patch_id"]: r for r in read_sheet(out / "final.csv")}
    pairs, decided, open_items = [], {}, []
    for pid, src in sources.items():
        a, b = (label(s.get(pid, {}).get("verdict"), f"{w} {pid}") for w, s in zip(REVIEWERS, (first, second)))
        f = label(final.get(pid, {}).get("verdict"), f"final {pid}")
        if a and b:
            pairs.append((a, b))
        if a and b and (a == b or f):
            decided[pid] = a if a == b else f
        elif a and b:
            open_items.append({"patch_id": pid, "case": src["case_key"], "reviewer_1": a, "reviewer_2": b,
                               "verdict": "", "reason": ""})
    if open_items:
        keep = [r for pid, r in final.items() if pid in decided]
        write_sheet(out / "final.csv", keep + open_items)
    models: Dict[str, Dict[str, int]] = {}
    for pid, verdict in decided.items():
        for s in sources[pid]["sources"]:
            row = models.setdefault(f"{s['results']} | {s['model']}", {k: 0 for k in LABELS})
            row[verdict] += 1
    result = {"patches": len(sources), "reviewed_by_both": len(pairs),
              "agreement": sum(a == b for a, b in pairs) / len(pairs) if pairs else None,
              "kappa": cohen_kappa(pairs) if pairs else None, "to_settle": [r["patch_id"] for r in open_items],
              "verdicts": decided, "by_model": models}
    (out / "verdicts.json").write_text(json.dumps(result, indent=1) + "\n")
    return result


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("export", "import"))
    ap.add_argument("--results", nargs="+", type=Path, help="result folders with evaluations.jsonl")
    ap.add_argument("--benchmark-root", type=Path)
    ap.add_argument("--out", type=Path, default=Path("results/patch_review"))
    args = ap.parse_args(argv)
    if args.action == "export":
        if not (args.results and args.benchmark_root):
            ap.error("export needs --results and --benchmark-root")
        print(f"{len(export(args.results, args.benchmark_root, args.out))} patches to review in {args.out}")
        return 0
    res = import_sheets(args.out)
    print(json.dumps(res, indent=1))
    if res["to_settle"]:
        print(f"Settle {len(res['to_settle'])} disagreement(s) together in {args.out / 'final.csv'}, then import again.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
