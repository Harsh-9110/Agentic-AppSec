"""Typed boundary for structured providers and observed usage.

Token counts are populated only from a successful provider response. An error
has no fabricated usage and no assumed price. Callers may separately price
observed usage using an administrator-maintained rate table.
"""

from typing import Generic, Protocol, TypeVar

from pydantic import BaseModel, ConfigDict, Field

OutputT = TypeVar("OutputT", bound=BaseModel)


class TokenUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cache_creation_input_tokens: int = Field(default=0, ge=0)
    cache_read_input_tokens: int = Field(default=0, ge=0)


class StructuredResponse(BaseModel, Generic[OutputT]):
    model_config = ConfigDict(extra="forbid")

    output: OutputT
    usage: TokenUsage
    model: str
    provider: str


class LLMProvider(Protocol):
    async def complete_structured(
        self, *, system: str, user: str, response_model: type[OutputT], trace_id: str,
    ) -> StructuredResponse[OutputT]:
        """Return validated data or raise a sanitized LLMError; never execute tools."""
        ...


_ERROR_MESSAGES = {
    "provider_unavailable": "The LLM provider is unavailable or not configured",
    "provider_timeout": "The LLM provider exceeded its request time limit",
    "provider_refusal": "The LLM provider refused this request",
    "provider_truncated": "The LLM provider returned a truncated response",
    "provider_rate_limited": "The LLM provider rate limit was reached",
    "provider_authentication": "The LLM provider rejected its credentials or permissions",
    "invalid_response": "The LLM provider returned an invalid structured response",
    "invalid_request": "The structured LLM request exceeds its configured limits",
}


class LLMError(RuntimeError):
    """Safe public error; no raw provider message, response, headers, or prompt."""

    def __init__(self, code: str, *, usage: TokenUsage | None = None) -> None:
        self.code = code if code in _ERROR_MESSAGES else "provider_unavailable"
        self.usage = usage
        super().__init__(_ERROR_MESSAGES[self.code])
