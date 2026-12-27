#!/usr/bin/env python3
"""How strongly does a model lean towards "vulnerable"? A check beyond its yes/no answers.

A model that always answers "not vulnerable" may still give vulnerable code a higher
probability than fixed code. This script reads that probability instead of the answer: with
the same detection prompt and JSON prefix as the pipeline, it takes the next-token scores of
" true" and " false" and stores

    lean = logit(" true") - logit(" false")        (> 0 means it would answer "vulnerable")

For each benchmark it reports
  * AUROC: chance that a random vulnerable function gets a higher lean than a random fixed one
    (50% = no signal), with a 95% interval from resampling pairs;
  * pair win rate: how often the vulnerable version of a pair has the higher lean than its own
    fixed version (ties count as half);
  * the scores after moving the decision threshold, which is chosen on the training
    validation set only and never on the test benchmarks.

Usage (Kaggle notebook: MODE = "lean"):
  python3 scripts/detection_lean.py --config config/docker_eval_lora.json \\
      --models qwen2.5-coder-1.5b-hf qwen2.5-coder-1.5b-lora --benchmark-root .../Vul4C-Benchmark \\
      --valid data/finetune/valid.jsonl --primevul primevul_test_paired.jsonl --out results/detection_lean

Resumable: scores already in <out>/scores.jsonl are kept. --report-only rebuilds the tables.
"""

import argparse
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.inference import DETECTION_RESPONSE_PREFIX  # noqa: E402
from pipeline.metrics import group_by, wilson_ci  # noqa: E402
from pipeline.run_experiment import (  # noqa: E402
    _table, _write_csv, append_jsonl, latest_by, load_config, prepare_cases, read_jsonl,
)
from pipeline.task_prompts import build_detection_messages  # noqa: E402
from scripts.eval_primevul_detection import select_pairs  # noqa: E402

logger = logging.getLogger("detection_lean")
VALID, TESTS = "primevul_valid", ("vul4c", "primevul_test")


# --------------------------------------------------------------------------- #
# Prompts
# --------------------------------------------------------------------------- #

def case_items(benchmark: str, cases) -> List[Dict[str, Any]]:
    """Both versions of every case, with the pipeline's own detection prompt."""
    return [{"benchmark": benchmark, "pair": c.case_key, "label": label,
             "messages": build_detection_messages(c.project, c.regions, use_new=not label)}
            for c in cases for label in (True, False)]


def valid_items(path: Path) -> List[Dict[str, Any]]:
    """Detection prompts of the training validation set (written as vulnerable, then fixed)."""
    items, pair = [], -1
    for ex in read_jsonl(path):
        if ex["meta"]["task"] != "detection":
            continue
        label = ex["meta"]["version"] == "vulnerable"
        pair += label
        items.append({"benchmark": VALID, "pair": f"valid/{pair}", "label": label,
                      "messages": ex["messages"][:-1]})
    return items


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #

def answer_token_ids(tokenizer, prompt: str) -> Tuple[List[int], int, int]:
    """Prompt ids and the first token that differs between a " true" and a " false" answer."""
    enc = lambda s: tokenizer(s, add_special_tokens=False)["input_ids"]  # noqa: E731
    ids, yes, no = enc(prompt), enc(prompt + " true"), enc(prompt + " false")
    if yes[:len(ids)] != ids or no[:len(ids)] != ids or yes[len(ids)] == no[len(ids)]:
        raise ValueError("' true' and ' false' do not start with different tokens after the prompt")
    return ids, yes[len(ids)], no[len(ids)]


def lean_of(client, messages) -> float:
    import torch

    client._ensure_loaded()
    model, tok = client._model, client._tokenizer
    ids, yes, no = answer_token_ids(tok, client._format(messages) + DETECTION_RESPONSE_PREFIX)
    x = torch.tensor([ids], device=getattr(model, "device", None))
    with torch.no_grad():
        logits = model(input_ids=x, use_cache=False, logits_to_keep=1).logits[0, -1].float()
    return float(logits[yes] - logits[no])


def score_all(spec: Dict[str, Any], items: List[Dict[str, Any]], path: Path, client_factory, score=lean_of) -> None:
    key = lambda it: f"{spec['name']}|{it['benchmark']}|{it['pair']}|{it['label']}"  # noqa: E731
    done = {r["key"] for r in read_jsonl(path)}
    todo = [it for it in items if key(it) not in done]
    logger.info("[%s] %d prompts to score, %d already done", spec["name"], len(todo), len(items) - len(todo))
    if not todo:
        return
    client = client_factory(spec)
    try:
        for n, it in enumerate(todo, 1):
            append_jsonl(path, {"key": key(it), "model": spec["name"], "benchmark": it["benchmark"],
                                "pair": it["pair"], "label": it["label"], "lean": score(client, it["messages"])})
            if n % 50 == 0 or n == len(todo):
                logger.info("[%s] %d/%d", spec["name"], n, len(todo))
    finally:
        client.close()


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #

def paired(recs: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray]:
    """Leans of the vulnerable and the fixed version, aligned by pair (complete pairs only)."""
    by = {}
    for r in recs:
        by.setdefault(r["pair"], {})[bool(r["label"])] = r["lean"]
    full = [v for _, v in sorted(by.items()) if len(v) == 2]
    return np.array([v[True] for v in full], float), np.array([v[False] for v in full], float)


def auroc(vul: np.ndarray, fix: np.ndarray) -> float:
    """Share of (vulnerable, fixed) combinations where the vulnerable one is higher; ties = half."""
    s = np.sort(fix)
    return float((np.searchsorted(s, vul, "left") + np.searchsorted(s, vul, "right")).mean() / (2 * len(fix)))


def auroc_ci(vul: np.ndarray, fix: np.ndarray, n: int = 2000, seed: int = 0) -> Tuple[float, float]:
    rng = np.random.default_rng(seed)
    vals = [auroc(vul[i], fix[i]) for i in (rng.integers(0, len(vul), len(vul)) for _ in range(n))]
    return tuple(float(x) for x in np.percentile(vals, [2.5, 97.5]))


def best_threshold(vul: np.ndarray, fix: np.ndarray) -> float:
    """Threshold with the best balanced accuracy; "vulnerable" means lean > threshold."""
    vals = np.unique(np.concatenate([vul, fix]))
    cuts = np.concatenate([[vals[0] - 1], (vals[:-1] + vals[1:]) / 2, [vals[-1] + 1]])
    return float(max(cuts, key=lambda t: (vul > t).mean() - (fix > t).mean()))


def summarize(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for model, recs in sorted(group_by(latest_by(records), "model").items()):
        bench = group_by(recs, "benchmark")
        v_vul, v_fix = paired(bench.get(VALID, []))
        cut = best_threshold(v_vul, v_fix) if len(v_vul) else None
        for name in (VALID,) + TESTS:
            vul, fix = paired(bench.get(name, []))
            if not len(vul):
                continue
            n, wins, ties = len(vul), int((vul > fix).sum()), int((vul == fix).sum())
            lo, hi = auroc_ci(vul, fix)
            w_lo, w_hi = wilson_ci(wins + ties / 2, n)
            row = {"model": model, "benchmark": name, "pairs": n, "auroc": auroc(vul, fix),
                   "auroc_low": lo, "auroc_high": hi, "pair_wins": wins, "pair_ties": ties,
                   "pair_win_rate": (wins + ties / 2) / n, "win_low": w_lo, "win_high": w_hi,
                   "median_lean_vulnerable": float(np.median(vul)), "median_lean_fixed": float(np.median(fix)),
                   "answers_vulnerable_rate": float((np.concatenate([vul, fix]) > 0).mean())}
            if cut is not None:
                tp, fp = float((vul > cut).mean()), float((fix > cut).mean())
                row.update({"threshold": cut, "moved_recall": tp, "moved_false_positive_rate": fp,
                            "moved_accuracy": (tp + 1 - fp) / 2,
                            "moved_pair_accuracy": float(((vul > cut) & (fix <= cut)).mean())})
            rows.append(row)
    return rows


def write_report(out: Path) -> List[Dict[str, Any]]:
    rows = summarize(read_jsonl(out / "scores.jsonl"))
    _write_csv(out / "lean_summary.csv", rows)
    pc = lambda x: f"{x * 100:.1f}%"  # noqa: E731
    main_rows = [{"model": r["model"], "benchmark": r["benchmark"], "pairs": r["pairs"],
                  "AUROC (95% CI)": f"{pc(r['auroc'])} ({pc(r['auroc_low'])}-{pc(r['auroc_high'])})",
                  "pair win rate (95% CI)": f"{pc(r['pair_win_rate'])} ({pc(r['win_low'])}-{pc(r['win_high'])})",
                  "ties": r["pair_ties"], "median lean vulnerable": f"{r['median_lean_vulnerable']:.2f}",
                  "median lean fixed": f"{r['median_lean_fixed']:.2f}"} for r in rows]
    moved = [{"model": r["model"], "benchmark": r["benchmark"], "threshold": f"{r['threshold']:.2f}",
              "accuracy": pc(r["moved_accuracy"]), "recall": pc(r["moved_recall"]),
              "false-positive rate": pc(r["moved_false_positive_rate"]),
              "pair accuracy": pc(r["moved_pair_accuracy"])} for r in rows if "threshold" in r]
    lines = ["# Detection lean", "",
             "lean = logit(\" true\") - logit(\" false\") right after the answer prefix. 50% AUROC and a 50% pair "
             "win rate mean the model cannot tell vulnerable from fixed code, whatever it answers.", "",
             _table(main_rows, list(main_rows[0]) if main_rows else [], []), "",
             "## With the threshold moved", "",
             f"The threshold is chosen on `{VALID}` only, so its own row is optimistic; judge by the test benchmarks.", "",
             _table(moved, list(moved[0]) if moved else [], [])]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rows


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    ap.add_argument("--models", nargs="+", required=True, help="hf_local model names from the config")
    ap.add_argument("--benchmark-root", help="Vul4C-Benchmark folder")
    ap.add_argument("--vul4c-dataset-json")
    ap.add_argument("--valid", help="valid.jsonl written by training/build_finetune_dataset.py")
    ap.add_argument("--primevul", help="primevul_test_paired.jsonl")
    ap.add_argument("--max-pairs", type=int, help="limit every benchmark to this many pairs (quick test)")
    ap.add_argument("--out", default="results/detection_lean")
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if not args.report_only:
        from pipeline.llm_clients import build_client

        cfg = load_config(args.config)
        specs = {m["name"]: m for m in cfg["models"]}
        bad = [m for m in args.models if specs.get(m, {}).get("provider") != "hf_local"]
        if bad:
            ap.error(f"not hf_local models in the config: {', '.join(bad)}")
        items: List[Dict[str, Any]] = []
        limit = 2 * args.max_pairs if args.max_pairs else None
        if args.valid:
            items += valid_items(Path(args.valid))[:limit]
        if args.benchmark_root:
            cfg["benchmark_root"] = args.benchmark_root
            cfg["vul4c_dataset_json"] = args.vul4c_dataset_json or cfg.get("vul4c_dataset_json")
            items += case_items("vul4c", prepare_cases(cfg)[0])[:limit]
        if args.primevul:
            cases, _ = select_pairs([Path(args.primevul)], Path(args.benchmark_root) if args.benchmark_root else None,
                                    Path(args.vul4c_dataset_json) if args.vul4c_dataset_json else None, 300, None)
            items += case_items("primevul_test", cases)[:limit]
        for name in args.models:
            score_all(specs[name], items, out / "scores.jsonl", build_client)
    write_report(out)
    print((out / "report.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
