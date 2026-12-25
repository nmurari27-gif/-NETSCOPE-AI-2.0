"""Phase 2B.3 Gemini provider, limits and no-fallback tests (synthetic mocks only)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from tests.gemini_fakes import (
    FakeGeminiClientFactory,
    make_gemini_error,
    make_gemini_response,
    make_malformed_gemini_response,
)

TEST_KEY = "test-gemini-key-not-real"


class _GeminiSettings:
    AI_PROVIDER = "gemini"
    ANTHROPIC_API_KEY = ""
    ANTHROPIC_MODEL = "claude-sonnet-4-5"
    ANTHROPIC_TIMEOUT_SECONDS = 30.0
    GEMINI_API_KEY = TEST_KEY
    GEMINI_MODEL = "gemini-3.8-flash"
    GEMINI_TIMEOUT_SECONDS = 12.0
    GEMINI_MAX_OUTPUT_TOKENS = 1024
    GEMINI_MAX_CONTEXT_CHARS = 12000
    GEMINI_REQUESTS_PER_MINUTE = 4
    GEMINI_REQUESTS_PER_DAY = 18


def _gemini_settings(**overrides):
    settings = _GeminiSettings()
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def _ai_request(model="gemini-3.8-flash", *, system="system prompt", messages=None, max_tokens=1500):
    from providers.base import AIRequest

    return AIRequest(
        provider="gemini",
        model=model,
        system_prompt=system,
        messages=messages or [{"role": "user", "content": "Summarize traffic."}],
        max_output_tokens=max_tokens,
    )


def _install_fake_client(monkeypatch, **fake_kwargs):
    import providers.gemini_provider as gemini_provider_module

    factory = FakeGeminiClientFactory(**fake_kwargs)
    monkeypatch.setattr(gemini_provider_module.genai, "Client", factory)
    return factory


def _make_provider(settings=None, limiter=None):
    from providers.gemini_provider import GeminiProvider
    from usage import GeminiUsageLimiter

    limiter = limiter or GeminiUsageLimiter()
    return GeminiProvider(settings or _gemini_settings(), limiter=limiter), limiter


# =============================================================================
# Configuration and registry
# =============================================================================

def test_gemini_default_safety_limits_are_configured():
    from config import Settings

    assert Settings.model_fields["GEMINI_REQUESTS_PER_MINUTE"].default == 4
    assert Settings.model_fields["GEMINI_REQUESTS_PER_DAY"].default == 18
    assert Settings.model_fields["GEMINI_MAX_OUTPUT_TOKENS"].default > 0
    assert Settings.model_fields["GEMINI_MAX_CONTEXT_CHARS"].default > 0
    assert Settings.model_fields["GEMINI_TIMEOUT_SECONDS"].default > 0
    assert Settings.model_fields["GEMINI_MODEL"].default == "gemini-3.8-flash"


def test_gemini_alternative_model_is_configurable_without_silent_switch(monkeypatch):
    import asyncio

    settings = _gemini_settings(GEMINI_MODEL="gemini-3.5-flash-lite")
    factory = _install_fake_client(monkeypatch, response=make_gemini_response("alt answer"))
    provider, _ = _make_provider(settings)
    assert provider.supported_models() == ["gemini-3.5-flash-lite"]
    response = asyncio.run(
        provider.send_request(
            _ai_request(model="gemini-3.5-flash-lite"), settings.GEMINI_TIMEOUT_SECONDS
        )
    )
    assert response.model == "gemini-3.5-flash-lite"
    assert factory.models.calls[0]["model"] == "gemini-3.5-flash-lite"


def test_gemini_does_not_silently_remap_explicitly_configured_model(monkeypatch):
    import asyncio

    settings = _gemini_settings(GEMINI_MODEL="gemini-2.5-flash")
    factory = _install_fake_client(monkeypatch, response=make_gemini_response("explicit answer"))
    provider, _ = _make_provider(settings)
    response = asyncio.run(
        provider.send_request(_ai_request(model="gemini-2.5-flash"), settings.GEMINI_TIMEOUT_SECONDS)
    )
    assert response.model == "gemini-2.5-flash"
    assert factory.models.calls[0]["model"] == "gemini-2.5-flash"


def test_registry_explicit_gemini_with_key_returns_gemini():
    from providers.registry import get_active_provider

    provider = get_active_provider(_gemini_settings())
    assert provider.provider_id() == "gemini"
    assert provider.supported_models() == ["gemini-3.8-flash"]


def test_registry_explicit_gemini_without_key_raises():
    from providers.errors import ProviderNotConfiguredError
    from providers.registry import get_active_provider

    settings = _gemini_settings(GEMINI_API_KEY="")
    with pytest.raises(ProviderNotConfiguredError) as caught:
        get_active_provider(settings)
    assert "GEMINI_API_KEY" in caught.value.message


def test_registry_does_not_select_gemini_implicitly():
    from providers.registry import get_active_provider

    settings = _gemini_settings(AI_PROVIDER="", ANTHROPIC_API_KEY="")
    provider = get_active_provider(settings)
    assert provider.provider_id() == "noop"


# =============================================================================
# Contract and successful response
# =============================================================================

def test_gemini_provider_contract():
    provider, _ = _make_provider()
    assert provider.provider_id() == "gemini"
    assert provider.supported_models() == ["gemini-3.8-flash"]

    empty_provider, _ = _make_provider(_gemini_settings(GEMINI_API_KEY=""))
    assert empty_provider.supported_models() == []


def test_gemini_provider_valid_mock_response(monkeypatch):
    import asyncio

    settings = _gemini_settings()
    factory = _install_fake_client(
        monkeypatch,
        response=make_gemini_response("Gemini answer"),
    )
    provider, _ = _make_provider(settings)
    request = _ai_request(
        messages=[
            {"role": "user", "content": "first question"},
            {"role": "assistant", "content": "prior answer"},
            {"role": "user", "content": "follow up"},
        ],
        max_tokens=2048,
    )
    response = asyncio.run(provider.send_request(request, settings.GEMINI_TIMEOUT_SECONDS))

    assert response.provider == "gemini"
    assert response.model == "gemini-3.8-flash"
    assert response.text == "Gemini answer"
    assert response.truncated is False
    assert response.usage["input_tokens"] == 21
    assert response.usage["output_tokens"] == 9
    assert response.usage["total_tokens"] == 30

    assert len(factory.init_calls) == 1
    init_kwargs = factory.init_calls[0]
    assert init_kwargs["api_key"] == TEST_KEY
    http_options = init_kwargs["http_options"]
    assert http_options.timeout == 12000
    assert http_options.retry_options.attempts == 1

    assert len(factory.models.calls) == 1
    call = factory.models.calls[0]
    assert call["model"] == "gemini-3.8-flash"
    config = call["config"]
    assert config.system_instruction == "system prompt"
    assert config.max_output_tokens == 1024  # capped by GEMINI_MAX_OUTPUT_TOKENS
    contents = call["contents"]
    assert [c.role for c in contents] == ["user", "model", "user"]
    assert [c.parts[0].text for c in contents] == ["first question", "prior answer", "follow up"]


def test_gemini_provider_marks_max_tokens_truncation(monkeypatch):
    import asyncio

    settings = _gemini_settings()
    _install_fake_client(
        monkeypatch,
        response=make_gemini_response("partial", finish_reason="MAX_TOKENS"),
    )
    provider, _ = _make_provider(settings)
    response = asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert response.truncated is True
    assert response.text == "partial"


def test_gemini_provider_usage_metadata_optional(monkeypatch):
    import asyncio

    settings = _gemini_settings()
    _install_fake_client(monkeypatch, response=make_gemini_response("no usage", with_usage=False))
    provider, _ = _make_provider(settings)
    response = asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert response.text == "no usage"
    assert response.usage == {}


# =============================================================================
# Error handling
# =============================================================================

def test_gemini_provider_invalid_key_maps_to_auth_error(monkeypatch):
    import asyncio

    from providers.errors import ProviderAuthError

    settings = _gemini_settings()
    error = make_gemini_error(
        400,
        "API key not valid. Please pass a valid API key.",
        error_status="INVALID_ARGUMENT",
    )
    _install_fake_client(monkeypatch, error=error)
    provider, _ = _make_provider(settings)
    with pytest.raises(ProviderAuthError) as caught:
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert TEST_KEY not in caught.value.message


def test_gemini_provider_error_message_redacts_api_key(monkeypatch):
    import asyncio

    from providers.errors import ProviderAuthError

    settings = _gemini_settings()
    error = make_gemini_error(401, f"API key {TEST_KEY} is invalid", error_status="UNAUTHENTICATED")
    _install_fake_client(monkeypatch, error=error)
    provider, _ = _make_provider(settings)
    with pytest.raises(ProviderAuthError) as caught:
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert TEST_KEY not in caught.value.message
    assert "[REDACTED]" in caught.value.message


def test_gemini_provider_missing_key_send_raises():
    import asyncio

    from providers.errors import ProviderNotConfiguredError

    provider, _ = _make_provider(_gemini_settings(GEMINI_API_KEY=""))
    with pytest.raises(ProviderNotConfiguredError):
        asyncio.run(provider.send_request(_ai_request(), 10.0))


def test_gemini_provider_unsupported_model_rejected_without_network(monkeypatch):
    import asyncio

    from providers.errors import ProviderError

    settings = _gemini_settings()
    factory = _install_fake_client(monkeypatch, response=make_gemini_response("unused"))
    provider, limiter = _make_provider(settings)
    with pytest.raises(ProviderError):
        asyncio.run(
            provider.send_request(_ai_request(model="not-a-gemini-model"), settings.GEMINI_TIMEOUT_SECONDS)
        )
    assert factory.models.calls == []
    assert factory.init_calls == []
    assert limiter.snapshot(settings.GEMINI_REQUESTS_PER_MINUTE, settings.GEMINI_REQUESTS_PER_DAY)["requests_today"] == 0


def test_gemini_provider_timeout_maps_to_timeout_error(monkeypatch):
    import asyncio

    from providers.errors import ProviderTimeoutError

    settings = _gemini_settings()
    _install_fake_client(monkeypatch, timeout=True)
    provider, _ = _make_provider(settings)
    with pytest.raises(ProviderTimeoutError):
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))


def test_gemini_provider_connection_failure_maps_to_unavailable(monkeypatch):
    import asyncio

    from providers.errors import ProviderUnavailableError

    settings = _gemini_settings()
    _install_fake_client(monkeypatch, connection_error=True)
    provider, _ = _make_provider(settings)
    with pytest.raises(ProviderUnavailableError):
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))


def test_gemini_provider_rate_limit_error(monkeypatch):
    import asyncio

    from providers.errors import ProviderRateLimitError

    settings = _gemini_settings()
    error = make_gemini_error(
        429,
        "Rate limit exceeded for requests per minute.",
        error_status="RESOURCE_EXHAUSTED",
        headers={"retry-after": "12"},
    )
    _install_fake_client(monkeypatch, error=error)
    provider, _ = _make_provider(settings)
    with pytest.raises(ProviderRateLimitError) as caught:
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert caught.value.retry_after_seconds == 12.0


def test_gemini_provider_quota_exhaustion_error(monkeypatch):
    import asyncio

    from providers.errors import ProviderQuotaError

    settings = _gemini_settings()
    error = make_gemini_error(
        429,
        "You exceeded your current quota, please check your plan and billing details.",
        error_status="RESOURCE_EXHAUSTED",
    )
    _install_fake_client(monkeypatch, error=error)
    provider, _ = _make_provider(settings)
    with pytest.raises(ProviderQuotaError):
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))


def test_gemini_provider_server_error_maps_to_unavailable(monkeypatch):
    import asyncio

    from providers.errors import ProviderUnavailableError

    settings = _gemini_settings()
    error = make_gemini_error(503, "The service is currently unavailable.", error_status="UNAVAILABLE")
    _install_fake_client(monkeypatch, error=error)
    provider, _ = _make_provider(settings)
    with pytest.raises(ProviderUnavailableError):
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))


def test_gemini_provider_malformed_response_raises_provider_error(monkeypatch):
    import asyncio

    from providers.errors import ProviderError

    settings = _gemini_settings()
    _install_fake_client(monkeypatch, response=make_malformed_gemini_response())
    provider, limiter = _make_provider(settings)
    with pytest.raises(ProviderError):
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    # The outbound request happened, so it is counted.
    assert limiter.snapshot(settings.GEMINI_REQUESTS_PER_MINUTE, settings.GEMINI_REQUESTS_PER_DAY)["requests_today"] == 1


# =============================================================================
# Request accounting and local free-tier limits
# =============================================================================

def test_gemini_request_accounting_enforces_per_minute_limit(monkeypatch):
    import asyncio

    from providers.errors import ProviderRateLimitError
    from usage import GeminiUsageLimiter

    clock = {"now": 1_700_000_000.0}
    settings = _gemini_settings(GEMINI_REQUESTS_PER_MINUTE=2, GEMINI_REQUESTS_PER_DAY=18)
    factory = _install_fake_client(monkeypatch, response=make_gemini_response("ok"))
    limiter = GeminiUsageLimiter(clock=lambda: clock["now"])
    provider, _ = _make_provider(settings, limiter=limiter)

    asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    with pytest.raises(ProviderRateLimitError) as caught:
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert caught.value.retry_after_seconds >= 1
    assert len(factory.models.calls) == 2

    snapshot = limiter.snapshot(2, 18)
    assert snapshot["requests_last_minute"] == 2
    assert snapshot["requests_today"] == 2

    clock["now"] += 61.0
    asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert len(factory.models.calls) == 3


def test_gemini_request_accounting_enforces_daily_limit_and_resets(monkeypatch):
    import asyncio

    from providers.errors import ProviderQuotaError
    from usage import GeminiUsageLimiter

    clock = {"now": 1_700_006_400.0}  # 2023-11-15 00:00 UTC
    settings = _gemini_settings(GEMINI_REQUESTS_PER_MINUTE=10, GEMINI_REQUESTS_PER_DAY=2)
    factory = _install_fake_client(monkeypatch, response=make_gemini_response("ok"))
    limiter = GeminiUsageLimiter(clock=lambda: clock["now"])
    provider, _ = _make_provider(settings, limiter=limiter)

    asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    with pytest.raises(ProviderQuotaError) as caught:
        asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert caught.value.retry_after_seconds >= 1
    assert len(factory.models.calls) == 2
    assert limiter.snapshot(10, 2)["requests_today"] == 2

    clock["now"] += 86_400.0
    asyncio.run(provider.send_request(_ai_request(), settings.GEMINI_TIMEOUT_SECONDS))
    assert len(factory.models.calls) == 3
    assert limiter.snapshot(10, 2)["requests_today"] == 1


# =============================================================================
# Chat integration: quota fallback, no paid fallback, no provider switch
# =============================================================================

async def test_chat_gemini_quota_uses_local_fallback_without_provider_switch(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot
    import providers.anthropic_provider as anthropic_provider_module
    import providers.gemini_provider as gemini_provider_module

    quota_error = make_gemini_error(
        429,
        "You exceeded your current quota, please check your plan and billing details.",
        error_status="RESOURCE_EXHAUSTED",
    )
    gemini_factory = FakeGeminiClientFactory(error=quota_error)
    monkeypatch.setattr(gemini_provider_module.genai, "Client", gemini_factory)

    anthropic_calls = []

    class _AnthropicMessages:
        async def create(self, **kwargs):
            anthropic_calls.append(kwargs)
            return SimpleNamespace(content=[SimpleNamespace(text="paid model must not run")])

    class _AnthropicClient:
        def __init__(self):
            self.messages = _AnthropicMessages()

    monkeypatch.setattr(
        anthropic_provider_module.anthropic, "AsyncAnthropic", lambda **kwargs: _AnthropicClient()
    )
    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(chatbot.settings, "GEMINI_API_KEY", TEST_KEY)
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")

    session_id = await grant_chat_consent("hello", provider="gemini")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 200, response.text
    reply = response.json()["reply"]
    assert "Cloud AI quota exhausted or blocked" in reply
    assert "Local network analysis is still available" in reply
    assert "not making paid calls or switching providers automatically" in reply
    assert len(gemini_factory.models.calls) == 1
    assert anthropic_calls == []
    assert TEST_KEY not in response.text
