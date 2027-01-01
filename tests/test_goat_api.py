"""Command Code (GOAT) config, session header and the model probe. No network."""
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.llm_clients import build_client
from scripts.probe_api_models import probe, verdict

MSG = [{"role": "user", "content": "hi"}]


def specs(name):
    return [m for m in json.loads((REPO_ROOT / "config" / name).read_text())["models"] if m.get("base_url")]


@mock.patch.dict(os.environ, {"COMMANDCODE_API_KEY": "test-key"})
class TestGoat(unittest.TestCase):

    def test_every_request_has_its_own_session_id(self):
        for spec in specs("goat.json") + specs("goat_pass5.json"):
            seen = []
            client = build_client(spec, http_post=lambda u, h, b, t: seen.append((u, h, b)) or {
                "choices": [{"message": {"content": "ok"}}]})
            self.assertIsNone(client.generate(MSG, 10).error)
            client.generate(MSG, 10)
            ids = [h["CommandCode-Session-Id"] for _, h, _ in seen]
            self.assertEqual(len(set(ids)), 2)
            self.assertEqual(seen[0][0], "https://api.commandcode.ai/provider/v1/chat/completions")
            self.assertEqual(seen[0][1]["Authorization"], "Bearer test-key")
            self.assertEqual(seen[0][2]["reasoning_effort"], "off")

    def test_reasoning_text_is_recorded_even_without_a_token_count(self):
        reply = {"choices": [{"message": {"content": "no", "reasoning_content": "hmm"}}]}
        res = build_client(specs("goat.json")[0], http_post=lambda *a: reply).generate(MSG, 10)
        self.assertEqual((res.text, res.raw["reasoning_chars"]), ("no", 3))

    def test_configs_hold_no_key(self):
        for name in ("goat.json", "goat_pass5.json"):
            for spec in specs(name):
                self.assertEqual(spec["api_key_env"], "COMMANDCODE_API_KEY")
                self.assertNotIn("api_key", spec)

    def test_verdict(self):
        self.assertEqual(verdict({"reasoning_tokens": 0}, 2), "off")
        self.assertEqual(verdict({"reasoning_tokens": 50}, 52), "REASONS")
        self.assertEqual(verdict({"reasoning_chars": 9, "reasoning_tokens": 0}, 3), "REASONS")
        self.assertEqual(verdict({}, 400), "PROBABLY REASONS")
        self.assertEqual(verdict({}, 2), "looks off (not reported)")

    def test_probe_goes_on_after_a_refused_setting(self):
        def post(url, headers, body, timeout):
            if body.get("reasoning_effort") == "none":
                return {"error": {"message": "invalid enum"}}
            return {"model": "m", "choices": [{"message": {"content": "no"}}], "usage": {"completion_tokens": 1}}
        rows = probe(specs("goat.json")[0], http_post=post)
        self.assertEqual(len(rows), 6)
        self.assertEqual([r["setting"] for r in rows if r["error"]], ["reasoning_effort=none"])


if __name__ == "__main__":
    unittest.main()
