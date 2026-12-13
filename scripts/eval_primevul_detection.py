#!/usr/bin/env python3
"""Detection on PrimeVul's held-out test split: a second, larger detection benchmark.

Vul4C has 136 usable cases; this adds several hundred vulnerable/fixed function pairs from
PrimeVul's test split (never used for fine-tuning, which uses the train and valid files).
Every model gets the SAME detection prompt as on Vul4C (pipeline/task_prompts.py), both
versions of each pair are asked, and the same metrics are reported (accuracy, recall,
false-positive rate, pair accuracy, CWE match), with 95% confidence intervals.

There is no repair here: PrimeVul has no exploits or build scripts, so repairs could not
be validated.

Usage:
  python3 scripts/eval_primevul_detection.py --config config/experiment.json \\
      --input primevul_test_paired.jsonl --models oracle identity ollama-qwen-1.5b \\
      --vul4c-root /path/to/SoK/Vul4C-Benchmark --out results/primevul_detection

Resumable: answers already in <out>/generations.jsonl are not asked again.
Outputs: generations.jsonl, detection_summary.csv, confidence_intervals.csv, report.md,
manifest.json (pairs loaded and removed, per reason).
"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.llm_clients import build_client  # noqa: E402
from pipeline.metrics import confidence_intervals, detection_metrics, group_by  # noqa: E402
from pipeline.patch_manager import normalize_code  # noqa: E402
from pipeline.run_experiment import (  # noqa: E402
    PreparedCase, _generate_one, _table, _write_csv, append_jsonl, gen_key, latest_by, load_config,
    read_jsonl,
)
from training.build_finetune_dataset import _region, load_pairs, vul4c_fingerprint  # noqa: E402

logger = logging.getLogger("eval_primevul_detection")


def select_pairs(paths: List[Path], vul4c_root: Optional[Path], vul4c_json: Optional[Path],
                 max_lines: int, max_pairs: Optional[int]) -> (List[PreparedCase], Dict[str, int]):
    """Load PrimeVul pairs, drop unusable ones and Vul4C overlap, return them as detection cases."""
    stats: Counter = Counter()
    pairs = load_pairs(paths, stats)
    stats["pairs_loaded"] = len(pairs)
    fp = vul4c_fingerprint(vul4c_root, vul4c_json) if vul4c_root else None
    kept, seen = [], set()
    for p in pairs:
        n_v, n_f = normalize_code(p.vulnerable), normalize_code(p.fixed)
        if n_v == n_f:
            stats["removed_no_code_change"] += 1
            continue
        key = hashlib.sha1((n_v + "\0" + n_f).encode()).hexdigest()
        if key in seen:
            stats["removed_duplicate_pair"] += 1
            continue
        if max(p.vulnerable.count("\n"), p.fixed.count("\n")) + 1 > max_lines:
            stats["removed_too_long"] += 1
            continue
        if fp is not None:
            # Same CVE or identical code as a Vul4C case would mix the two benchmarks.
            if p.cve and p.cve.upper() in fp.cves:
                stats["removed_vul4c_cve"] += 1
                continue
            if any(hashlib.sha1(x.encode()).hexdigest() in fp.code for x in (n_v, n_f)):
                stats["removed_vul4c_identical_code"] += 1
                continue
        seen.add(key)
        kept.append((key, p))
    # Deterministic subset: order by content hash, so the same pairs are chosen on every machine.
    kept.sort(key=lambda kp: kp[0])
    if max_pairs:
        kept = kept[:max_pairs]
    cases = [PreparedCase(case_key=f"primevul/{key[:16]}", project=p.project or "unknown",
                          cve_id=p.cve or "", cwe_id=p.cwe, sanitizer_issue=None, files=[],
                          regions=[_region(p)], region_file_index=[0])
             for key, p in kept]
    stats["pairs_used"] = len(cases)
    return cases, dict(stats)


def run_generation(cfg: Dict[str, Any], specs: List[Dict[str, Any]], cases: List[PreparedCase],
                   out: Path, client_factory=build_client) -> None:
    gen_path = out / "generations.jsonl"
    done = {r["key"] for r in read_jsonl(gen_path) if r.get("finish_reason") != "error"}
    for spec in specs:
        todo = [(c, v) for c in cases for v in ("vulnerable", "fixed")
                if gen_key(spec["name"], "detection", c.case_key, v, 0) not in done]
        if not todo:
            logger.info("[%s] nothing to generate (all done).", spec["name"])
            continue
        logger.info("[%s] %d detection answers to generate.", spec["name"], len(todo))
        client = client_factory(spec)
        try:
            for n, (case, version) in enumerate(todo, 1):
                rec = _generate_one(client, spec, "detection", case, version, 0, float(cfg["temperature"]),
                                    cfg["detection"], cfg["repair"])
                rec["benchmark"] = "primevul_test"
                append_jsonl(gen_path, rec)
                if n % 50 == 0 or n == len(todo):
                    logger.info("[%s] %d/%d", spec["name"], n, len(todo))
        finally:
            client.close()


def write_report(out: Path, manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    recs = latest_by([r for r in read_jsonl(out / "generations.jsonl") if r["task"] == "detection"])
    det_rows = [{"model": m, **detection_metrics(rs)} for m, rs in sorted(group_by(recs, "model").items())]
    ci_rows = confidence_intervals(det_rows, [])
    _write_csv(out / "detection_summary.csv", det_rows)
    _write_csv(out / "confidence_intervals.csv", ci_rows)
    pct = ["valid_output_rate", "accuracy", "precision", "recall", "f1", "false_positive_rate",
           "pair_accuracy", "cwe_exact", "cwe_family"]
    fmt = [dict(r, interval=f"{r['rate'] * 100:.1f}% ({r['ci95_low'] * 100:.1f}-{r['ci95_high'] * 100:.1f}%)",
                counts=f"{r['k']}/{r['n']}") for r in ci_rows if r["model"] not in ("oracle", "identity")]
    lines = [
        "# Detection on PrimeVul (held-out test split)", "",
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}.", "",
        f"{manifest.get('pairs_used', 0)} vulnerable/fixed function pairs; each model is asked about both "
        "versions with the same prompt as on Vul4C. Pairs that share a CVE or identical code with a Vul4C "
        "case are removed (counts in `manifest.json`). PrimeVul's labels are automatic, so a small share of "
        "them is wrong.", "",
        "## Detection", "", _table(det_rows, ["model", "samples"] + pct, pct),
    ]
    if fmt:
        lines += ["## 95% confidence intervals", "",
                  _table(fmt, ["model", "metric", "interval", "counts"], [])]
    (out / "report.md").write_text("\n".join(lines), encoding="utf-8")
    return det_rows


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True, help="Pipeline config; its models, temperature and detection settings are used.")
    ap.add_argument("--input", nargs="+", required=True, help="PrimeVul paired test file(s), e.g. primevul_test_paired.jsonl")
    ap.add_argument("--models", nargs="+", required=True, help="Model names from the config (enabled or not).")
    ap.add_argument("--out", default="results/primevul_detection")
    ap.add_argument("--vul4c-root", help="Vul4C-Benchmark folder; pairs overlapping Vul4C are removed.")
    ap.add_argument("--vul4c-dataset-json")
    ap.add_argument("--max-lines", type=int, default=300, help="Skip functions longer than this (as in training).")
    ap.add_argument("--max-pairs", type=int, help="Use only this many pairs (same subset on every machine).")
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s")

    cfg = load_config(args.config)
    by_name = {m["name"]: m for m in cfg["models"]}
    missing = [m for m in args.models if m not in by_name]
    if missing:
        ap.error(f"models not in the config: {', '.join(missing)}")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest_path = out / "manifest.json"
    if args.report_only:
        manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    else:
        cases, stats = select_pairs([Path(p) for p in args.input],
                                    Path(args.vul4c_root) if args.vul4c_root else None,
                                    Path(args.vul4c_dataset_json) if args.vul4c_dataset_json else None,
                                    args.max_lines, args.max_pairs)
        manifest = {**stats, "inputs": [Path(p).name for p in args.input],
                    "input_sha256": {Path(p).name: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in args.input},
                    "vul4c_filter": bool(args.vul4c_root), "max_lines": args.max_lines, "max_pairs": args.max_pairs}
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        logger.info("Pairs: %s", json.dumps(stats))
        run_generation(cfg, [by_name[m] for m in args.models], cases, out)
    rows = write_report(out, manifest)
    for r in rows:
        logger.info("%s: accuracy=%s recall=%s fpr=%s pair_accuracy=%s", r["model"], r["accuracy"],
                    r["recall"], r["false_positive_rate"], r["pair_accuracy"])
    logger.info("Outputs in %s", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
