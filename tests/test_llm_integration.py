"""SDK wire contract with mock HTTP; no live Anthropic credentials or charges."""

import importlib.util
import json
import unittest

from pydantic import BaseModel, ConfigDict

from app.llm.anthropic import AnthropicProvider


class WireOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accepted: bool


@unittest.skipUnless(importlib.util.find_spec("anthropic"), "Anthropic SDK is not installed")
class AnthropicSDKWireTests(unittest.IsolatedAsyncioTestCase):
    async def test_sdk_request_and_response_over_mock_transport(self):
        import anthropic

        # SDK 1.x moved its default transport from httpx to httpx2. Select the
        # matching installed HTTP module, keeping this test network-free.
        major = int(anthropic.__version__.split(".")[0])
        if major >= 1:
            import httpx2 as transport
        else:
            import httpx as transport

        captured = []

        async def handle(request):
            self.assertEqual(str(request.url), "https://api.anthropic.com/v1/messages")
            self.assertEqual(request.headers["x-api-key"], "mock-key")
            captured.append(json.loads(request.content))
            return transport.Response(200, json={
                "id": "msg_mock", "type": "message", "role": "assistant",
                "model": "configured-test-model", "stop_reason": "tool_use", "stop_sequence": None,
                "content": [{"type": "tool_use", "id": "toolu_mock",
                             "name": "submit_structured_result", "input": {"accepted": True}}],
                "usage": {"input_tokens": 14, "output_tokens": 8},
            })

        async with transport.AsyncClient(transport=transport.MockTransport(handle)) as http:
            async with anthropic.AsyncAnthropic(
                api_key="mock-key", http_client=http, base_url="https://api.anthropic.com", max_retries=0,
            ) as sdk:
                provider = AnthropicProvider("mock-key", "configured-test-model", client=sdk)
                result = await provider.complete_structured(
                    system="Return structured analysis.", user="Untrusted fixture",
                    response_model=WireOutput, trace_id="trace-wire-test",
                )
        self.assertTrue(result.output.accepted)
        self.assertEqual(result.usage.input_tokens, 14)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["tool_choice"]["name"], "submit_structured_result")


if __name__ == "__main__":
    unittest.main()
