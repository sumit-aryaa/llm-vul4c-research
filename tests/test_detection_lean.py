"""Tests for scripts/detection_lean.py (how strongly a model leans towards "vulnerable")."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    import numpy as np
except ImportError as err:  # numpy comes with the local-model requirements
    raise unittest.SkipTest("numpy is not installed") from err

from scripts import detection_lean as dl


class CharTokenizer:
    def __call__(self, text, add_special_tokens=False):
        return {"input_ids": [ord(c) for c in text]}


class SpaceTokenizer(CharTokenizer):
    """Keeps ' true' and ' false' as one token each, like the Qwen tokenizer."""
    def __call__(self, text, add_special_tokens=False):
        for word, tid in ((" true", 90001), (" false", 90002)):
            if text.endswith(word):
                return {"input_ids": [ord(c) for c in text[:-len(word)]] + [tid]}
        return super().__call__(text)


class TestMetrics(unittest.TestCase):

    def test_auroc_known_values(self):
        a = lambda v, f: dl.auroc(np.array(v, float), np.array(f, float))  # noqa: E731
        self.assertEqual(a([2, 3], [0, 1]), 1.0)
        self.assertEqual(a([0, 1], [2, 3]), 0.0)
        self.assertEqual(a([1, 1], [1, 1]), 0.5)
        self.assertEqual(a([1, 3], [2, 0]), 0.75)

    def test_threshold_is_taken_from_validation_only(self):
        recs = []
        def add(bench, vul, fix):
            for i, (v, f) in enumerate(zip(vul, fix)):
                for label, lean in ((True, v), (False, f)):
                    recs.append({"key": f"m|{bench}|{i}|{label}", "model": "m", "benchmark": bench,
                                 "pair": str(i), "label": label, "lean": lean})
        add(dl.VALID, [-1, -1], [-3, -3])      # every answer is "not vulnerable", yet separable at -2
        add("vul4c", [-1, -2.5], [-3, -4])
        rows = {r["benchmark"]: r for r in dl.summarize(recs)}
        r = rows["vul4c"]
        self.assertEqual(r["threshold"], -2.0)
        self.assertEqual(r["answers_vulnerable_rate"], 0.0)
        self.assertEqual((r["auroc"], r["pair_win_rate"]), (1.0, 1.0))
        self.assertEqual((r["moved_recall"], r["moved_false_positive_rate"], r["moved_accuracy"]), (0.5, 0.0, 0.75))


class TestScoring(unittest.TestCase):

    def test_answer_tokens(self):
        ids, yes, no = dl.answer_token_ids(SpaceTokenizer(), "p:")
        self.assertEqual((ids, yes, no), ([112, 58], 90001, 90002))
        with self.assertRaises(ValueError):    # both answers start with the same (space) token
            dl.answer_token_ids(CharTokenizer(), "p:")

    def test_valid_pairs_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            valid = Path(tmp) / "valid.jsonl"
            msg = [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}]
            valid.write_text("".join(json.dumps({"messages": msg, "meta": {"task": t, "version": v}}) + "\n"
                                     for t, v in [("detection", "vulnerable"), ("detection", "fixed"),
                                                  ("repair", "vulnerable"), ("detection", "vulnerable"),
                                                  ("detection", "fixed")]))
            items = dl.valid_items(valid)
            self.assertEqual([(i["pair"], i["label"]) for i in items],
                             [("valid/0", True), ("valid/0", False), ("valid/1", True), ("valid/1", False)])
            self.assertEqual(items[0]["messages"], msg[:1])      # the answer is not shown to the model
            calls = []

            class Client:
                def close(self):
                    pass
            score = lambda c, m: calls.append(1) or 0.5  # noqa: E731
            for _ in range(2):
                dl.score_all({"name": "m"}, items, Path(tmp) / "scores.jsonl", lambda s: Client(), score)
            self.assertEqual(len(calls), 4)


if __name__ == "__main__":
    unittest.main()
