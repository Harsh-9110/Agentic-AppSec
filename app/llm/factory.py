"""Create the configured structured-output provider for all AI stages."""

from app.config import Settings
from app.llm.base import LLMError


def provider_for(settings: Settings, max_output_tokens: int):
    if not settings.llm_model:
        raise LLMError("provider_unavailable")
    if settings.llm_provider == "gemini":
        from app.llm.gemini import GeminiProvider

        key = settings.gemini_api_key
        if key is None:
            raise LLMError("provider_unavailable")
        return GeminiProvider(
            key.get_secret_value(), settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
            max_output_tokens=max_output_tokens,
        )
    if settings.llm_provider == "anthropic":
        from app.llm.anthropic import AnthropicProvider

        key = settings.anthropic_api_key
        if key is None:
            raise LLMError("provider_unavailable")
        return AnthropicProvider(
            key.get_secret_value(), settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
            max_output_tokens=max_output_tokens,
        )
    raise LLMError("provider_unavailable")
