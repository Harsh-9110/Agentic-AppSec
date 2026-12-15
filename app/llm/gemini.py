"""Gemini REST adapter for bounded, validated structured output.

The API origin is fixed. No response, prompt, key or exception text is logged.
The supplied client is test-owned; otherwise this class owns its HTTP client.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from typing import Any

import httpx
from pydantic import BaseModel

from app.audit import audit
from app.llm.base import LLMError, OutputT, StructuredResponse, TokenUsage

_ORIGIN = "https://generativelanguage.googleapis.com"
_MAX_PROMPT_CHARS = 200_000
_MAX_RESPONSE_CHARS = 100_000


class GeminiProvider:
    def __init__(
        self, api_key: str, model: str, timeout_seconds: float = 45,
        max_output_tokens: int = 1200, client: httpx.AsyncClient | None = None,
    ) -> None:
        if (not isinstance(api_key, str) or not api_key.strip()
                or not isinstance(model, str) or not model
                or len(model) > 128 or not all(c.isalnum() or c in "_.:-" for c in model)):
            raise LLMError("provider_unavailable")
        if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 300
                or isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int)
                or not 1 <= max_output_tokens <= 8192):
            raise LLMError("invalid_request")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.max_output_tokens = max_output_tokens
        self._key = api_key
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(base_url=_ORIGIN, timeout=timeout_seconds)
        self._closed = False

    async def __aenter__(self) -> GeminiProvider:
        if self._closed:
            raise LLMError("provider_unavailable")
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if not self._closed:
            self._closed = True
            if self._owns_client:
                await self._client.aclose()

    @staticmethod
    def _validate_request(system: str, user: str, response_model: type[BaseModel], trace_id: str) -> None:
        if (not isinstance(system, str) or not system.strip()
                or not isinstance(user, str) or not user.strip()
                or len(system) + len(user) > _MAX_PROMPT_CHARS
                or not isinstance(trace_id, str) or not trace_id or len(trace_id) > 128
                or any(ord(c) < 32 or ord(c) == 127 for c in trace_id)
                or not isinstance(response_model, type)
                or not issubclass(response_model, BaseModel)):
            raise LLMError("invalid_request")

    @staticmethod
    def _parse(data: Any, response_model: type[OutputT]) -> StructuredResponse[OutputT]:
        if not isinstance(data, dict):
            raise LLMError("invalid_response")
        candidates = data.get("candidates")
        if not isinstance(candidates, list) or len(candidates) != 1:
            raise LLMError("invalid_response")
        candidate = candidates[0]
        if not isinstance(candidate, dict):
            raise LLMError("invalid_response")
        reason = candidate.get("finishReason")
        if reason in {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII"}:
            raise LLMError("provider_refusal")
        if reason == "MAX_TOKENS":
            raise LLMError("provider_truncated")
        content = candidate.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if reason != "STOP" or not isinstance(parts, list) or len(parts) != 1:
            raise LLMError("invalid_response")
        value = parts[0].get("text") if isinstance(parts[0], dict) else None
        if not isinstance(value, str) or len(value) > _MAX_RESPONSE_CHARS:
            raise LLMError("invalid_response")
        raw_usage = data.get("usageMetadata")
        if not isinstance(raw_usage, dict):
            raise LLMError("invalid_response")
        try:
            output = response_model.model_validate_json(value, strict=True)
            usage = TokenUsage.model_validate({
                "input_tokens": raw_usage["promptTokenCount"],
                "output_tokens": raw_usage["candidatesTokenCount"],
            }, strict=True)
            model = data.get("modelVersion")
            if not isinstance(model, str) or not model or len(model) > 200:
                raise ValueError("invalid model")
        except (ValueError, TypeError, KeyError):
            raise LLMError("invalid_response") from None
        return StructuredResponse[response_model](
            output=output, usage=usage, model=model, provider="gemini",
        )

    async def complete_structured(
        self, *, system: str, user: str, response_model: type[OutputT], trace_id: str,
    ) -> StructuredResponse[OutputT]:
        self._validate_request(system, user, response_model, trace_id)
        if self._closed:
            raise LLMError("provider_unavailable")
        start = time.monotonic()
        audit("llm_request_started", trace_id, provider="gemini", model=self.model)
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": response_model.model_json_schema(),
                "maxOutputTokens": self.max_output_tokens,
            },
        }
        if len(json.dumps(payload, ensure_ascii=False)) > _MAX_PROMPT_CHARS + 100_000:
            raise LLMError("invalid_request")
        try:
            response = await asyncio.wait_for(self._client.post(
                f"/v1beta/models/{self.model}:generateContent", json=payload,
                headers={"x-goog-api-key": self._key},
            ), timeout=self.timeout_seconds)
        except (httpx.TimeoutException, asyncio.TimeoutError):
            code = "provider_timeout"
        except httpx.HTTPError:
            code = "provider_unavailable"
        else:
            code = {401: "provider_authentication", 403: "provider_authentication",
                    429: "provider_rate_limited"}.get(response.status_code)
            if code is None and response.status_code >= 400:
                code = "provider_unavailable"
        if code is not None:
            audit("llm_request_failed", trace_id, provider="gemini", code=code,
                  duration_ms=round((time.monotonic() - start) * 1000, 3))
            raise LLMError(code)
        try:
            if len(response.content) > _MAX_RESPONSE_CHARS * 2:
                raise LLMError("invalid_response")
            result = self._parse(response.json(), response_model)
        except (ValueError, TypeError):
            raise LLMError("invalid_response") from None
        except LLMError as error:
            audit("llm_request_failed", trace_id, provider="gemini", code=error.code,
                  duration_ms=round((time.monotonic() - start) * 1000, 3))
            raise
        audit("llm_request_finished", trace_id, provider="gemini", model=result.model,
              duration_ms=round((time.monotonic() - start) * 1000, 3),
              **result.usage.model_dump())
        return result
