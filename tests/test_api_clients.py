"""Tests for hosted-API answers (OpenAI-compatible client, OpenRouter config)."""
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.llm_clients import LLMClientError, OpenAICompatibleClient

SPEC = next(m for m in json.loads((REPO_ROOT / "config" / "deepseek.json").read_text())["models"]
            if m["name"] == "deepseek-v4-pro")
MSG = [{"role": "user", "content": "hi"}]


class TestOpenRouter(unittest.TestCase):

    def ask(self, reply):
        sent = {}

        def post(url, headers, body, timeout):
            sent.update(url=url, headers=headers, body=body)
            return reply
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "test-key"}):
            return OpenAICompatibleClient(SPEC, http_post=post).generate(MSG, 100, 0.0), sent

    def test_request_fixes_model_provider_and_thinking(self):
        res, sent = self.ask({"model": "m", "provider": "DeepSeek", "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                              "usage": {"prompt_tokens": 3, "completion_tokens": 1, "cost": 0.01,
                                        "completion_tokens_details": {"reasoning_tokens": 0}}})
        self.assertEqual((res.text, res.finish_reason), ("ok", "stop"))
        self.assertEqual(sent["url"], "https://openrouter.ai/api/v1/chat/completions")
        self.assertEqual(sent["headers"]["Authorization"], "Bearer test-key")
        self.assertEqual(sent["body"]["model"], "deepseek/deepseek-v4-pro-0813")
        self.assertEqual(sent["body"]["reasoning"], {"effort": "none"})
        self.assertFalse(sent["body"]["provider"]["allow_fallbacks"])
        self.assertEqual((res.raw["provider"], res.raw["reasoning_tokens"], res.raw["cost"]), ("DeepSeek", 0, 0.01))

    def test_error_inside_a_200_reply_is_an_error(self):
        for reply in ({"error": {"code": 502, "message": "upstream"}}, {"choices": []},
                      {"choices": [{"error": {"code": 502}, "message": {"content": ""}}]}):
            res, _ = self.ask(reply)
            self.assertEqual((res.finish_reason, res.text), ("error", ""))

    def test_missing_key_is_reported(self):
        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaises(LLMClientError):
            OpenAICompatibleClient(SPEC)


if __name__ == "__main__":
    unittest.main()
