#!/usr/bin/env python3
"""
Ask each hosted model in a config one tiny question, before any paid run.

Shows, for several ways of switching reasoning off: whether the host accepts the setting, which model
name it reports, and whether the model still reasons. At most seven short requests per model.

    python3 scripts/probe_api_models.py --config config/goat.json

Reasoning is "off" only if the host reports 0 reasoning tokens and returns no reasoning text. If it reports
nothing, compare the completion tokens: the answer itself needs only a few.
"""

import argparse
import copy
import json
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.llm_clients import LLMClientError, build_client  # noqa: E402

QUESTION = [{"role": "user", "content":
             "char b[8]; strcpy(b, s); where s comes from the user. Is this safe in C? Answer with one word: yes or no."}]
SHORT_ANSWER_TOKENS = 20
SETTINGS: List[Tuple[str, Optional[Dict[str, Any]]]] = [
    ("as in config", None),
    ("no setting", {}),
    ("reasoning_effort=off", {"reasoning_effort": "off"}),
    ("reasoning_effort=none", {"reasoning_effort": "none"}),
    ("reasoning.enabled=false", {"reasoning": {"enabled": False}}),
    ("thinking.type=disabled", {"thinking": {"type": "disabled"}}),
    ("enable_thinking=false", {"enable_thinking": False}),
]


def verdict(raw: Dict[str, Any], completion_tokens: Optional[int]) -> str:
    if raw.get("reasoning_chars") or raw.get("reasoning_tokens"):
        return "REASONS"
    if completion_tokens is not None and completion_tokens > SHORT_ANSWER_TOKENS:
        return "PROBABLY REASONS"
    if raw.get("reasoning_tokens") == 0:
        return "off"
    return "looks off (not reported)"


def probe(spec: Dict[str, Any], **client_args: Any) -> List[Dict[str, Any]]:
    rows = []
    for label, extra in SETTINGS:
        if extra is not None and extra == spec.get("extra_body"):
            continue        # already asked as "as in config"
        trial = copy.deepcopy(spec)
        trial["max_retries"] = 1
        if extra is not None:
            trial["extra_body"] = extra
        res = build_client(trial, **client_args).generate(QUESTION, 2000, 0.0)
        row = {"model": spec["name"], "setting": label, "error": res.error}
        if not res.error:
            row.update(answer=res.text.strip()[:30], served=res.raw.get("model"),
                       completion_tokens=res.completion_tokens, reasoning_tokens=res.raw.get("reasoning_tokens"),
                       reasoning=verdict(res.raw, res.completion_tokens))
        rows.append(row)
        if res.error and ("HTTP 401" in res.error or "upgrade_required" in res.error):
            break           # the key or the plan is the problem; more requests will not help
    return rows


def main(argv: Optional[List[str]] = None, out: Callable[[str], None] = print) -> int:
    ap = argparse.ArgumentParser(description="Check hosted models before a paid run.")
    ap.add_argument("--config", required=True)
    ap.add_argument("--models", nargs="+")
    ap.add_argument("--save", help="Also write the rows to this JSON file (it never contains the key).")
    args = ap.parse_args(argv)
    specs = [m for m in json.loads(Path(args.config).read_text())["models"] if m.get("base_url")
             and (m["name"] in args.models if args.models else m.get("enabled"))]
    rows: List[Dict[str, Any]] = []
    for spec in specs:
        out(f"\n{spec['name']} ({spec['model']})")
        try:
            new = probe(spec)
        except LLMClientError as err:
            out(f"  {err}")
            return 1
        for r in new:
            out(f"  {r['setting']:<25} " + (f"REFUSED  {r['error'][:200]}" if r["error"] else
                f"{r['reasoning']:<25} served={r['served']} completion_tokens={r['completion_tokens']} "
                f"reasoning_tokens={r['reasoning_tokens']} answer={r['answer']!r}"))
        rows += new
    if args.save:
        Path(args.save).write_text(json.dumps(rows, indent=2) + "\n")
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
