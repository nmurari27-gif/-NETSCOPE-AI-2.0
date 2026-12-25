"""Anthropic adapter for the NETSCOPE provider interface.

This adapter wraps the existing Anthropic SDK usage and maps provider-specific
errors to the normalized provider error classes. Chatbot logic does not import
the Anthropic SDK directly anymore.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import anthropic

from .base import AIRequest, AIResponse, BaseProvider
from .errors import (
    ProviderAuthError,
    ProviderError,
    ProviderQuotaError,
    ProviderRateLimitError,
    ProviderTimeoutError,
    ProviderUnavailableError,
)


def _extract_text_from_completion(completion: Any) -> str:
    text_parts: List[str] = []
    for block in completion.content:
        if hasattr(block, "text"):
            text_parts.append(block.text)
        elif isinstance(block, dict) and "text" in block:
            text_parts.append(block["text"])
    return "".join(text_parts)


def _extract_usage_from_completion(completion: Any) -> Dict[str, Any]:
    usage = getattr(completion, "usage", None)
    if usage is None:
        return {}
    return {
        "input_tokens": getattr(usage, "input_tokens", None),
        "output_tokens": getattr(usage, "output_tokens", None),
        "cache_creation_input_tokens": getattr(usage, "cache_creation_input_tokens", None),
        "cache_read_input_tokens": getattr(usage, "cache_read_input_tokens", None),
    }


def _status_code_from_api_error(api_error: anthropic.APIError) -> Optional[int]:
    status_code = getattr(api_error, "status_code", None)
    if status_code is not None:
        try:
            return int(status_code)
        except (TypeError, ValueError):
            return None
    response = getattr(api_error, "response", None)
    response_status = getattr(response, "status_code", None)
    if response_status is not None:
        try:
            return int(response_status)
        except (TypeError, ValueError):
            return None
    return None


def _looks_like_quota_exhaustion(error_text: str) -> bool:
    lowered = error_text.lower()
    quota_signals = (
        "billing",
        "quota",
        "free tier",
        "free-tier",
        "plan",
        "limit reached",
        "exceeded",
    )
    return any(signal in lowered for signal in quota_signals)


def _anthropic_error_message(exc: Exception, api_key: str) -> str:
    message = str(exc)
    if api_key:
        message = message.replace(api_key, "[REDACTED]")
    message = " ".join(message.split())
    if len(message) > 400:
        message = message[:400].rstrip() + " [truncated]"
    return message


def _build_anthropic_error(
    api_error: anthropic.APIError,
    retry_after_seconds: Optional[float],
    api_key: str = "",
) -> ProviderError:
    status_code = _status_code_from_api_error(api_error)
    message = _anthropic_error_message(api_error, api_key)

    if status_code == 401:
        return ProviderAuthError(message, retry_after_seconds=retry_after_seconds)
    if status_code == 403:
        return ProviderQuotaError(message, retry_after_seconds=retry_after_seconds)
    if status_code == 429:
        if _looks_like_quota_exhaustion(message):
            return ProviderQuotaError(message, retry_after_seconds=retry_after_seconds)
        return ProviderRateLimitError(message, retry_after_seconds=retry_after_seconds)
    if status_code is not None and status_code >= 500:
        return ProviderUnavailableError(message, retry_after_seconds=retry_after_seconds)
    return ProviderError(message, retry_after_seconds=retry_after_seconds)


def _extract_retry_after_seconds_from_exception(exception: Exception) -> Optional[float]:
    headers: Any = getattr(exception, "headers", None)
    if headers is None:
        response = getattr(exception, "response", None)
        headers = getattr(response, "headers", None)
    if not headers:
        return None

    try:
        lowered = {str(key).lower(): value for key, value in dict(headers).items()}
    except Exception:
        return None

    value = lowered.get("retry-after")
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class AnthropicProvider(BaseProvider):
    """Provider adapter for Anthropic Claude.

    Configuration comes only from Settings. Credentials are never exported to the
    chatbot layer or API responses.
    """

    def __init__(self, settings) -> None:
        self._settings = settings
        self._provider_id = "anthropic"
        self._api_key = (settings.ANTHROPIC_API_KEY or "").strip()
        self._model = (settings.ANTHROPIC_MODEL or "claude-sonnet-4-5").strip() or "claude-sonnet-4-5"
        self._timeout_seconds = float(settings.ANTHROPIC_TIMEOUT_SECONDS)

    def provider_id(self) -> str:
        return self._provider_id

    def supported_models(self) -> List[str]:
        if self._api_key:
            return [self._model]
        return []

    async def send_request(self, request: AIRequest, timeout_seconds: float) -> AIResponse:
        effective_timeout = timeout_seconds if timeout_seconds > 0 else self._timeout_seconds
        client = anthropic.AsyncAnthropic(
            api_key=self._api_key,
            timeout=effective_timeout,
        )

        try:
            completion = await client.messages.create(
                model=request.model,
                max_tokens=request.max_output_tokens,
                system=request.system_prompt,
                messages=request.messages,
            )
        except anthropic.APITimeoutError as exc:
            raise ProviderTimeoutError(_anthropic_error_message(exc, self._api_key)) from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderUnavailableError(_anthropic_error_message(exc, self._api_key)) from exc
        except anthropic.APIError as exc:
            retry_after = _extract_retry_after_seconds_from_exception(exc)
            raise _build_anthropic_error(exc, retry_after_seconds=retry_after, api_key=self._api_key) from exc

        if getattr(completion, "content", None) is None:
            raise ProviderError("Malformed response from cloud AI provider")

        text = _extract_text_from_completion(completion)
        usage = _extract_usage_from_completion(completion)
        return AIResponse(
            provider=self.provider_id(),
            model=request.model,
            text=text,
            usage=usage,
            truncated=False,
        )
