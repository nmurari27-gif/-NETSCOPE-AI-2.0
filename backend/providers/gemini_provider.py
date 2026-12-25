"""Google Gemini adapter for the NETSCOPE provider interface (Phase 2B.3).

Uses the official Google GenAI Python SDK with a user-supplied API key from
backend/.env only. Automatic SDK retries are disabled, and local request
accounting enforces conservative installation limits before any call.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional

import httpx
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types

from .base import AIRequest, AIResponse, BaseProvider
from .errors import (
    ProviderAuthError,
    ProviderError,
    ProviderNotConfiguredError,
    ProviderQuotaError,
    ProviderRateLimitError,
    ProviderTimeoutError,
    ProviderUnavailableError,
)
from usage import GeminiUsageLimiter, gemini_usage_limiter

_GEMINI_MODEL_RE = re.compile(r"^gemini-[A-Za-z0-9._-]+$")

_RATE_LIMIT_SIGNALS = (
    "rate limit",
    "rate_limit",
    "requests per minute",
    "per minute",
    "rpm",
    "too many requests",
    "throughput",
)
_QUOTA_SIGNALS = (
    "quota",
    "billing",
    "daily",
    "per day",
    "rpd",
    "spend",
    "exceeded your current",
    "plan",
    "free tier",
    "free-tier",
    "resource_exhausted",
    "resource exhausted",
)
_AUTH_SIGNALS = (
    "api key",
    "api_key",
    "invalid key",
    "credential",
    "permission",
    "unauthorized",
    "unauthenticated",
)


def _status_code_from_error(exc: Exception) -> Optional[int]:
    for attr in ("code", "status_code"):
        value = getattr(exc, attr, None)
        if value is not None:
            try:
                return int(value)
            except (TypeError, ValueError):
                pass
    response = getattr(exc, "response", None)
    response_status = getattr(response, "status_code", None)
    if response_status is not None:
        try:
            return int(response_status)
        except (TypeError, ValueError):
            return None
    return None


def _retry_after_from_exception(exc: Exception) -> Optional[float]:
    headers: Any = getattr(exc, "headers", None)
    if headers is None:
        response = getattr(exc, "response", None)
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


def _error_message(exc: Exception, api_key: str) -> str:
    message = getattr(exc, "message", None) or str(exc)
    message = str(message)
    if api_key:
        message = message.replace(api_key, "[REDACTED]")
    message = " ".join(message.split())
    if len(message) > 400:
        message = message[:400].rstrip() + " [truncated]"
    return message


def _build_gemini_error(exc: Exception, api_key: str) -> ProviderError:
    status_code = _status_code_from_error(exc)
    message = _error_message(exc, api_key)
    lowered = message.lower()
    retry_after = _retry_after_from_exception(exc)

    if status_code in (401, 403) or (
        status_code == 400 and any(signal in lowered for signal in _AUTH_SIGNALS)
    ):
        return ProviderAuthError(message, retry_after_seconds=retry_after)
    if status_code == 408:
        return ProviderTimeoutError(message)
    if status_code == 429:
        if any(signal in lowered for signal in _RATE_LIMIT_SIGNALS):
            return ProviderRateLimitError(message, retry_after_seconds=retry_after)
        if any(signal in lowered for signal in _QUOTA_SIGNALS):
            return ProviderQuotaError(message, retry_after_seconds=retry_after)
        return ProviderRateLimitError(message, retry_after_seconds=retry_after)
    if status_code is not None and status_code >= 500:
        return ProviderUnavailableError(message, retry_after_seconds=retry_after)
    if status_code == 403:
        return ProviderAuthError(message, retry_after_seconds=retry_after)
    return ProviderError(message, retry_after_seconds=retry_after)


def _extract_text_from_response(response: Any) -> str:
    try:
        text = getattr(response, "text", None)
    except Exception:
        text = None
    if isinstance(text, str) and text:
        return text

    candidates = getattr(response, "candidates", None)
    if candidates:
        parts_text: List[str] = []
        for candidate in candidates:
            content = getattr(candidate, "content", None)
            for part in getattr(content, "parts", None) or []:
                part_text = getattr(part, "text", None)
                if isinstance(part_text, str):
                    parts_text.append(part_text)
        if parts_text:
            return "".join(parts_text)

    if isinstance(text, str):
        return text
    raise ProviderError("Malformed response from cloud AI provider")


def _extract_usage_from_response(response: Any) -> Dict[str, Any]:
    usage = getattr(response, "usage_metadata", None)
    if usage is None:
        return {}
    raw = {
        "input_tokens": getattr(usage, "prompt_token_count", None),
        "output_tokens": getattr(usage, "candidates_token_count", None),
        "total_tokens": getattr(usage, "total_token_count", None),
    }
    return {key: value for key, value in raw.items() if value is not None}


def _is_truncated(response: Any) -> bool:
    candidates = getattr(response, "candidates", None) or []
    for candidate in candidates:
        finish_reason = getattr(candidate, "finish_reason", None)
        if finish_reason is not None and "MAX_TOKENS" in str(finish_reason).upper():
            return True
    return False


def _build_contents(messages: List[Dict[str, str]]) -> List[Any]:
    contents: List[Any] = []
    for message in messages or []:
        role = str(message.get("role", "user")).lower()
        gemini_role = "model" if role == "assistant" else "user"
        contents.append(
            genai_types.Content(
                role=gemini_role,
                parts=[genai_types.Part(text=str(message.get("content", "")))],
            )
        )
    return contents


class GeminiProvider(BaseProvider):
    """Provider adapter for Google Gemini (bring-your-own-key)."""

    def __init__(self, settings, limiter: Optional[GeminiUsageLimiter] = None) -> None:
        self._settings = settings
        self._provider_id = "gemini"
        self._api_key = (getattr(settings, "GEMINI_API_KEY", "") or "").strip()
        self._model = (getattr(settings, "GEMINI_MODEL", "") or "gemini-3.8-flash").strip()
        self._timeout_seconds = float(getattr(settings, "GEMINI_TIMEOUT_SECONDS", 30.0))
        self._max_output_tokens = int(getattr(settings, "GEMINI_MAX_OUTPUT_TOKENS", 1024))
        self._requests_per_minute = int(getattr(settings, "GEMINI_REQUESTS_PER_MINUTE", 4))
        self._requests_per_day = int(getattr(settings, "GEMINI_REQUESTS_PER_DAY", 18))
        self._limiter = limiter or gemini_usage_limiter

    def provider_id(self) -> str:
        return self._provider_id

    def supported_models(self) -> List[str]:
        if self._api_key:
            return [self._model]
        return []

    async def send_request(self, request: AIRequest, timeout_seconds: float) -> AIResponse:
        if not self._api_key:
            raise ProviderNotConfiguredError("GEMINI_API_KEY is empty")

        model = (request.model or "").strip()
        if not _GEMINI_MODEL_RE.match(model):
            raise ProviderError(f"Unsupported Gemini model '{model}'")

        effective_timeout = (
            float(timeout_seconds)
            if timeout_seconds is not None and float(timeout_seconds) > 0
            else self._timeout_seconds
        )

        # Local installation-level free-tier protection. Counts only requests
        # that are actually about to leave this machine.
        self._limiter.acquire(
            requests_per_minute=self._requests_per_minute,
            requests_per_day=self._requests_per_day,
        )

        max_output_tokens = max(
            1, min(int(request.max_output_tokens or self._max_output_tokens), self._max_output_tokens)
        )

        try:
            http_options = genai_types.HttpOptions(
                timeout=int(effective_timeout * 1000),
                retry_options=genai_types.HttpRetryOptions(attempts=1),
            )
            client = genai.Client(api_key=self._api_key, http_options=http_options)
            config = genai_types.GenerateContentConfig(
                system_instruction=request.system_prompt,
                max_output_tokens=max_output_tokens,
                temperature=0.2,
            )
            response = await client.aio.models.generate_content(
                model=model,
                contents=_build_contents(request.messages),
                config=config,
            )
        except (asyncio.TimeoutError, TimeoutError, httpx.TimeoutException) as exc:
            raise ProviderTimeoutError("Gemini request timed out") from exc
        except httpx.TransportError as exc:
            raise ProviderUnavailableError(f"Gemini connection error: {exc}") from exc
        except genai_errors.APIError as exc:
            raise _build_gemini_error(exc, self._api_key) from exc

        if response is None:
            raise ProviderError("Malformed response from cloud AI provider")

        text = _extract_text_from_response(response)
        return AIResponse(
            provider=self.provider_id(),
            model=model,
            text=text,
            usage=_extract_usage_from_response(response),
            truncated=_is_truncated(response),
        )
