"""Anthropic SDK adapter using one forced schema tool, with no tool execution.

The fixed API origin overrides ANTHROPIC_BASE_URL. The optional injected client
is for tests or administrator-controlled composition and remains caller-owned.
The selected model must support forced tool use; unsupported models fail safely.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import math
import time
from typing import Any

from pydantic import BaseModel

from app.audit import audit
from app.llm.base import LLMError, OutputT, StructuredResponse, TokenUsage

_TOOL_NAME = "submit_structured_result"
_API_ORIGIN = "https://api.anthropic.com"
_MAX_PROMPT_CHARS = 200_000
_MAX_RESPONSE_CHARS = 100_000


def _read(value: Any, key: str, default: Any = None) -> Any:
    return value.get(key, default) if isinstance(value, dict) else getattr(value, key, default)


def _transport_error_code(error: Exception) -> str:
    if isinstance(error, TimeoutError) or type(error).__name__ in {
        "APITimeoutError", "ReadTimeout", "ConnectTimeout", "WriteTimeout", "PoolTimeout",
    }:
        return "provider_timeout"
    status = getattr(error, "status_code", None)
    if isinstance(status, int) and status in {401, 403}:
        return "provider_authentication"
    if isinstance(status, int) and status == 429:
        return "provider_rate_limited"
    return "provider_unavailable"


class AnthropicProvider:
    def __init__(
        self, api_key: str, model: str, timeout_seconds: float = 45,
        max_output_tokens: int = 1200, client: Any | None = None,
    ) -> None:
        if (
            not isinstance(api_key, str) or not api_key.strip()
            or not isinstance(model, str) or not model.strip() or len(model) > 200
            or any(ord(char) < 32 or ord(char) == 127 for char in model)
        ):
            raise LLMError("provider_unavailable")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds)
            or not 0 < timeout_seconds <= 300
            or isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int)
            or not 1 <= max_output_tokens <= 8192
        ):
            raise LLMError("invalid_request")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.max_output_tokens = max_output_tokens
        self._closed = False
        self._owns_client = client is None
        if client is None:
            try:
                sdk = importlib.import_module("anthropic")
                client = sdk.AsyncAnthropic(
                    api_key=api_key, base_url=_API_ORIGIN, timeout=timeout_seconds,
                    max_retries=0,
                )
            except Exception:
                raise LLMError("provider_unavailable") from None
        self._client = client

    async def __aenter__(self) -> AnthropicProvider:
        if self._closed:
            raise LLMError("provider_unavailable")
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._owns_client:
            try:
                await self._client.close()
            except Exception:
                raise LLMError("provider_unavailable") from None

    @staticmethod
    def _validate_request(system: str, user: str, response_model: type[BaseModel], trace_id: str) -> None:
        if (
            not isinstance(system, str) or not isinstance(user, str)
            or not system.strip() or not user.strip()
            or len(system) + len(user) > _MAX_PROMPT_CHARS
            or not isinstance(trace_id, str) or not trace_id or len(trace_id) > 128
            or any(ord(char) < 32 or ord(char) == 127 for char in trace_id)
            or not isinstance(response_model, type) or not issubclass(response_model, BaseModel)
        ):
            raise LLMError("invalid_request")

    @staticmethod
    def _usage(message: Any) -> TokenUsage:
        raw_usage = _read(message, "usage")
        if raw_usage is None:
            raise LLMError("invalid_response")
        counts = {}
        for key in TokenUsage.model_fields:
            raw = _read(raw_usage, key)
            if raw is None and key in {"input_tokens", "output_tokens"}:
                raise LLMError("invalid_response")
            counts[key] = 0 if raw is None else raw
        try:
            return TokenUsage.model_validate(counts, strict=True)
        except (ValueError, TypeError):
            raise LLMError("invalid_response") from None

    @staticmethod
    def _parse(message: Any, response_model: type[OutputT]) -> StructuredResponse[OutputT]:
        reason = _read(message, "stop_reason")
        if reason == "refusal":
            raise LLMError("provider_refusal")
        if reason == "max_tokens":
            raise LLMError("provider_truncated")
        blocks = _read(message, "content")
        if reason != "tool_use" or not isinstance(blocks, list) or len(blocks) != 1:
            raise LLMError("invalid_response")
        block = blocks[0]
        if _read(block, "type") != "tool_use" or _read(block, "name") != _TOOL_NAME:
            raise LLMError("invalid_response")
        value = _read(block, "input")
        if not isinstance(value, dict):
            raise LLMError("invalid_response")
        try:
            encoded = json.dumps(value, allow_nan=False)
            if len(encoded) > _MAX_RESPONSE_CHARS:
                raise LLMError("invalid_response")
            # JSON-mode strict validation accepts JSON enum strings while rejecting
            # stringified numbers, extra keys and other schema violations.
            output = response_model.model_validate_json(encoded, strict=True)
            usage = AnthropicProvider._usage(message)
            model = _read(message, "model")
            if not isinstance(model, str) or not model or len(model) > 200:
                raise LLMError("invalid_response")
            return StructuredResponse[response_model](
                output=output, usage=usage, model=model, provider="anthropic",
            )
        except (ValueError, TypeError):
            raise LLMError("invalid_response") from None

    async def complete_structured(
        self, *, system: str, user: str, response_model: type[OutputT], trace_id: str,
    ) -> StructuredResponse[OutputT]:
        self._validate_request(system, user, response_model, trace_id)
        if self._closed:
            raise LLMError("provider_unavailable")
        start = time.monotonic()
        audit("llm_request_started", trace_id, provider="anthropic", model=self.model)
        try:
            # This tool has no executable function. Its input is the response data.
            message = await asyncio.wait_for(
                self._client.messages.create(
                    model=self.model, max_tokens=self.max_output_tokens,
                    system=system, messages=[{"role": "user", "content": user}],
                    tools=[{
                        "name": _TOOL_NAME,
                        "description": "Return the requested security analysis as structured data.",
                        "input_schema": response_model.model_json_schema(),
                    }],
                    tool_choice={"type": "tool", "name": _TOOL_NAME,
                                 "disable_parallel_tool_use": True},
                ), timeout=self.timeout_seconds,
            )
        except Exception as error:
            code = _transport_error_code(error)
            audit("llm_request_failed", trace_id, provider="anthropic", code=code,
                  duration_ms=round((time.monotonic() - start) * 1000, 3))
            raise LLMError(code) from None
        try:
            result = self._parse(message, response_model)
        except LLMError as error:
            # Rejected/truncated/refused output may still be billed. Preserve
            # validated observed usage, while keeping unavailable usage unknown.
            try:
                error.usage = self._usage(message)
            except LLMError:
                pass
            audit("llm_request_failed", trace_id, provider="anthropic", code=error.code,
                  duration_ms=round((time.monotonic() - start) * 1000, 3),
                  **(error.usage.model_dump() if error.usage is not None else {}))
            raise
        audit("llm_request_finished", trace_id, provider="anthropic", model=result.model,
              duration_ms=round((time.monotonic() - start) * 1000, 3),
              **result.usage.model_dump())
        return result
