"""Gemini wire contract and failure handling without live credentials."""

import json
import unittest

import httpx
from pydantic import BaseModel, ConfigDict

from app.config import Settings
from app.llm.base import LLMError
from app.llm.gemini import GeminiProvider


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    verdict: str


class GeminiProviderTests(unittest.IsolatedAsyncioTestCase):
    def test_gemini_configuration_requires_its_own_key(self):
        settings = Settings(
            webhook_secret="w" * 32, api_token="s" * 32, allowed_repositories=["owner/repo"],
            llm_provider="gemini", gemini_api_key="free-key", llm_model="gemini-3.5-flash-lite",
            triage_enabled=True,
        )
        self.assertEqual(settings.gemini_api_key.get_secret_value(), "free-key")
        with self.assertRaisesRegex(ValueError, "GEMINI_API_KEY"):
            Settings(
                webhook_secret="w" * 32, api_token="s" * 32,
                allowed_repositories=["owner/repo"],
                llm_provider="gemini", anthropic_api_key="claude-key",
                llm_model="gemini-3.5-flash-lite", triage_enabled=True,
            )

    async def test_structured_response_and_usage(self):
        def handler(request):
            self.assertEqual(str(request.url),
                             "https://generativelanguage.googleapis.com/v1beta/models/"
                             "gemini-3.5-flash-lite:generateContent")
            self.assertEqual(request.headers["x-goog-api-key"], "test-key")
            self.assertNotIn("test-key", str(request.url))
            payload = json.loads(request.content)
            self.assertEqual(payload["generationConfig"]["responseMimeType"], "application/json")
            self.assertEqual(payload["generationConfig"]["responseJsonSchema"]["properties"]
                             ["verdict"]["type"], "string")
            return httpx.Response(200, json={
                "candidates": [{"finishReason": "STOP", "content": {
                    "parts": [{"text": '{"verdict":"true_positive"}'}]}}],
                "usageMetadata": {"promptTokenCount": 21, "candidatesTokenCount": 4},
                "modelVersion": "gemini-3.5-flash-lite",
            })

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler),
                                     base_url="https://generativelanguage.googleapis.com") as client:
            async with GeminiProvider("test-key", "gemini-3.5-flash-lite", client=client) as provider:
                result = await provider.complete_structured(
                    system="Classify", user="Finding", response_model=Decision, trace_id="trace-1")
        self.assertEqual(result.output.verdict, "true_positive")
        self.assertEqual(result.provider, "gemini")
        self.assertEqual(result.usage.input_tokens, 21)

    async def test_rate_limit_and_invalid_schema_fail_closed(self):
        for response, code in [
            (httpx.Response(429, json={"error": {"message": "secret"}}), "provider_rate_limited"),
            (httpx.Response(200, json={
                "candidates": [{"finishReason": "STOP", "content": {
                    "parts": [{"text": '{"extra":"unsafe"}'}]}}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
                "modelVersion": "gemini-3.5-flash-lite",
            }), "invalid_response"),
        ]:
            with self.subTest(code=code):
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(lambda _, result=response: result),
                    base_url="https://generativelanguage.googleapis.com",
                ) as client:
                    provider = GeminiProvider("test-key", "gemini-3.5-flash-lite", client=client)
                    with self.assertRaises(LLMError) as caught:
                        await provider.complete_structured(
                            system="Classify", user="Finding", response_model=Decision,
                            trace_id="trace-1")
                self.assertEqual(caught.exception.code, code)
                self.assertNotIn("secret", str(caught.exception))
