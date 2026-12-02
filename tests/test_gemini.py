"""Gemini connector, tested offline against a simulated API."""
import io
import json
import unittest
import urllib.error

from aiot.llm import GeminiLLM, OllamaError


def http_error(code, body="{}"):
    return urllib.error.HTTPError("https://x", code, "err", {}, io.BytesIO(body.encode()))


def answer(text, thought=None):
    parts = ([{"text": thought, "thought": True}] if thought else []) + [{"text": text}]
    return {"candidates": [{"content": {"parts": parts}, "finishReason": "STOP"}]}


class FakeGemini(GeminiLLM):
    def __init__(self, script, **kw):
        kw.setdefault("rpm", 0)  # no spacing unless a test asks for it
        super().__init__(api_key="test-key", sleep=lambda s: self.slept.append(s), **kw)
        self.script, self.calls, self.slept = list(script), [], []

    def _request(self, url, body=None):
        self.calls.append(body)
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


class GeminiTests(unittest.TestCase):
    SCHEMA = {"type": "object", "properties": {"is_attack": {"type": "boolean"}}}

    def test_schema_is_sent_and_answer_parsed(self):
        g = FakeGemini([answer('{"is_attack": true}')])
        self.assertEqual(g.complete("reasoning", "sys", "user", self.SCHEMA), '{"is_attack": true}')
        cfg = g.calls[0]["generationConfig"]
        self.assertEqual(cfg["responseJsonSchema"], self.SCHEMA)
        self.assertEqual(g.calls[0]["systemInstruction"]["parts"][0]["text"], "sys")

    def test_falls_back_to_the_other_schema_spelling_and_remembers_it(self):
        g = FakeGemini([http_error(400, "unknown field responseJsonSchema"),
                        answer('{"a": 1}'), answer('{"b": 2}')])
        g.complete("r", "s", "u", self.SCHEMA)
        self.assertEqual(g.mode, "response_format")
        g.complete("r", "s", "u", self.SCHEMA)
        self.assertIn("responseFormat", g.calls[-1]["generationConfig"])

    def test_rate_limit_waits_and_retries(self):
        g = FakeGemini([http_error(429), http_error(503), answer('{"ok": true}')])
        self.assertEqual(g.complete("r", "s", "u", self.SCHEMA), '{"ok": true}')
        self.assertEqual(len(g.slept), 2)

    def test_hard_quota_fails_fast_instead_of_retrying(self):
        for body in ('{"error": {"message": "Quota exceeded ... limit: 0, model: gemini-3.8-flash"}}',
                     '{"error": {"details": [{"quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]}}'):
            with self.subTest(body=body[:40]):
                g = FakeGemini([http_error(429, body)])
                g.mode = "json_schema"
                with self.assertRaises(OllamaError) as ctx:
                    g.complete("r", "s", "u", self.SCHEMA)
                self.assertIn("quota exhausted", str(ctx.exception))
                self.assertEqual(g.slept, [])

    def test_gives_up_after_max_retries(self):
        g = FakeGemini([http_error(429)] * 3, max_retries=3)
        with self.assertRaises(OllamaError):
            g.complete("r", "s", "u", self.SCHEMA)

    def test_calls_are_spaced_to_stay_under_the_rate_limit(self):
        now = [1000.0]
        g = FakeGemini([answer("{}")] * 3, rpm=6, clock=lambda: now[0])
        g._last_call[0] = 0.0
        g.sleep = lambda s: (g.slept.append(s), now.__setitem__(0, now[0] + s))
        for _ in range(3):
            g.complete("r", "s", "u", self.SCHEMA)
        self.assertEqual([round(x) for x in g.slept], [10, 10])  # 60 s / 6 rpm

    def test_thought_parts_are_dropped(self):
        g = FakeGemini([answer('{"x": 1}', thought="let me think about quarantining 10.0.0.1")])
        self.assertEqual(g.complete("r", "s", "u", self.SCHEMA), '{"x": 1}')

    def test_blocked_or_empty_answers_raise(self):
        for data in ({"promptFeedback": {"blockReason": "SAFETY"}},
                     {"candidates": [{"content": {"parts": []}, "finishReason": "MAX_TOKENS"}]}):
            with self.subTest(data=data), self.assertRaises(OllamaError):
                FakeGemini([data]).complete("r", "s", "u", self.SCHEMA)

    def test_auth_errors_are_not_retried(self):
        g = FakeGemini([http_error(403)])
        g.mode = "json_schema"
        with self.assertRaises(OllamaError):
            g.complete("r", "s", "u", self.SCHEMA)
        self.assertEqual(len(g.calls), 1)

    def test_missing_key_fails_preflight_clearly(self):
        g = GeminiLLM(api_key="")
        g.api_key = ""
        with self.assertRaises(OllamaError) as ctx:
            g.preflight()
        self.assertIn("GEMINI_API_KEY", str(ctx.exception))

    def test_pipeline_fails_closed_when_gemini_errors(self):
        from tests.test_pipeline import Fixture, contained, pipeline
        from aiot.graph import run_sequential
        g = FakeGemini([http_error(403)] * 50)
        g.mode = "json_schema"
        p = pipeline("full", g)
        run_sequential(p, Fixture.get()[4])
        self.assertEqual(contained(p), set())
        self.assertNotIn("test-key", json.dumps(p.audit.memory))  # key never logged


class DotenvTests(unittest.TestCase):
    def test_dotenv_loads_key_without_overriding_a_real_shell_value(self):
        import os
        import tempfile
        from pathlib import Path
        import main
        path = Path(tempfile.mkdtemp()) / ".env"
        path.write_text('# comment\nexport GEMINI_API_KEY="abc123"\nEMPTY=\nnot a line\n')
        old = os.environ.pop("GEMINI_API_KEY", None)
        try:
            os.environ["GEMINI_API_KEY"] = ""  # an empty shell value must not block the file
            self.assertEqual(main.load_dotenv(path), ["GEMINI_API_KEY"])
            self.assertEqual(os.environ["GEMINI_API_KEY"], "abc123")
            os.environ["GEMINI_API_KEY"] = "from-shell"
            main.load_dotenv(path)
            self.assertEqual(os.environ["GEMINI_API_KEY"], "from-shell")
        finally:
            os.environ.pop("GEMINI_API_KEY", None)
            if old is not None:
                os.environ["GEMINI_API_KEY"] = old
