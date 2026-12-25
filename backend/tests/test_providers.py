"""Phase 2B.1 provider interface and no-key/no-quota tests.

These tests use mocked providers so no real external credentials are required.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import anthropic
import httpx2
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
SAMPLE_PCAP = BACKEND_DIR / "samples" / "sample_capture.pcap"


class _FakeAnthropicClient:
    """Stand-in AsyncAnthropic for provider tests."""

    def __init__(self, *, send_response=None, send_error=None, send_timeout=False):
        self.send_response = send_response
        self.send_error = send_error
        self.send_timeout = send_timeout
        self.calls: List[Dict[str, Any]] = []
        self.messages = self

    async def create(self, model=None, max_tokens=None, system=None, messages=None, **kwargs):
        self.calls.append({
            "model": model,
            "max_tokens": max_tokens,
            "system_used": bool(system),
            "message_count": len(messages) if messages else 0,
        })
        if self.send_timeout:
            raise anthropic.APITimeoutError(httpx2.Request("POST", "https://api.anthropic.com/v1/messages"))
        if self.send_error is not None:
            raise self.send_error
        return self.send_response


def _make_completion(text="provider reply", usage=None):
    class _Block:
        def __init__(self, text):
            self.text = text

    class _Completion:
        def __init__(self, text, usage):
            self.content = [_Block(text)]
            self.usage = usage

    return _Completion(text, usage)


def _make_usage(input_tokens=12, output_tokens=4):
    class _Usage:
        def __init__(self, inp, out):
            self.input_tokens = inp
            self.output_tokens = out
            self.cache_creation_input_tokens = None
            self.cache_read_input_tokens = None

    return _Usage(input_tokens, output_tokens)


def _anthropic_api_error(status_code, text="upstream error", headers=None):
    request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    response = httpx2.Response(status_code, headers=headers or {}, request=request)
    if status_code == 401:
        error_cls = anthropic.AuthenticationError
    elif status_code == 403:
        error_cls = anthropic.PermissionDeniedError
    elif status_code == 429:
        error_cls = anthropic.RateLimitError
    elif status_code >= 500:
        error_cls = anthropic.InternalServerError
    else:
        error_cls = anthropic.APIStatusError
    return error_cls(text, response=response, body=None)


def _install_anthropic_fake(monkeypatch, *, send_response=None, send_error=None, send_timeout=False):
    fake = _FakeAnthropicClient(send_response=send_response, send_error=send_error, send_timeout=send_timeout)

    def factory(api_key=None, timeout=None, **kwargs):
        fake.init_kwargs = {"api_key": api_key, "timeout": timeout}
        return fake

    monkeypatch.setattr(anthropic, "AsyncAnthropic", factory)
    return fake


class _SettingsForTests:
    AI_PROVIDER = ""
    ANTHROPIC_API_KEY = ""
    ANTHROPIC_MODEL = "claude-sonnet-4-5"
    ANTHROPIC_TIMEOUT_SECONDS = 30.0


def _settings_with_key(key="sk-ant-test-not-real-key", ai_provider=""):
    settings = _SettingsForTests()
    settings.AI_PROVIDER = ai_provider
    settings.ANTHROPIC_API_KEY = key
    return settings


# =============================================================================
# Provider interface contract
# =============================================================================

def test_ai_request_snapshot_keeps_no_credential():
    from providers.base import AIRequest

    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="system",
        messages=[{"role": "user", "content": "hello"}],
        max_output_tokens=1500,
    )
    snapshot = request.to_snapshot()
    assert snapshot["provider"] == "anthropic"
    assert snapshot["model"] == "claude-sonnet-4-5"
    assert snapshot["message_count"] == 1
    assert "api_key" not in snapshot
    assert "key" not in snapshot


def test_ai_response_keeps_no_credential():
    from providers.base import AIResponse

    response = AIResponse(
        provider="anthropic",
        model="claude-sonnet-4-5",
        text="reply",
        usage={"input_tokens": 12, "output_tokens": 4},
    )
    assert response.provider == "anthropic"
    assert response.text == "reply"
    assert "api_key" not in response.usage


def test_noop_provider_returns_clear_signal():
    import asyncio
    from providers.base import AIRequest
    from providers.noop_provider import NO_CLOUD_SIGNAL, NoOpProvider

    provider = NoOpProvider()
    assert provider.provider_id() == "noop"
    assert provider.supported_models() == []

    response = asyncio.run(provider.send_request(
        AIRequest(provider="noop", model="", system_prompt="", messages=[], max_output_tokens=1500),
        timeout_seconds=30.0,
    ))
    assert response.provider == "noop"
    assert response.text == NO_CLOUD_SIGNAL
    assert response.usage == {}
    assert response.truncated is False


# =============================================================================
# Anthropic adapter
# =============================================================================

def test_anthropic_provider_builds_request_with_configured_model(monkeypatch):
    settings = _settings_with_key()
    settings.ANTHROPIC_MODEL = "claude-sonnet-4-5"
    settings.ANTHROPIC_TIMEOUT_SECONDS = 30.0

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest

    provider = AnthropicProvider(settings)
    assert provider.provider_id() == "anthropic"
    assert provider.supported_models() == ["claude-sonnet-4-5"]

    fake = _install_anthropic_fake(monkeypatch, send_response=_make_completion("hello"))
    request = AIRequest(
        provider="anthropic",
        model=settings.ANTHROPIC_MODEL,
        system_prompt="system prompt",
        messages=[{"role": "user", "content": "question"}],
        max_output_tokens=1500,
    )
    response = asyncio.run(provider.send_request(request, settings.ANTHROPIC_TIMEOUT_SECONDS))
    assert response.provider == "anthropic"
    assert response.text == "hello"
    assert len(fake.calls) == 1
    assert fake.calls[0]["model"] == settings.ANTHROPIC_MODEL
    assert fake.calls[0]["max_tokens"] == 1500
    assert fake.calls[0]["system_used"] is True
    assert fake.calls[0]["message_count"] == 1


def test_anthropic_provider_uses_provided_timeout_over_settings(monkeypatch):
    settings = _settings_with_key()
    settings.ANTHROPIC_TIMEOUT_SECONDS = 30.0

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest

    provider = AnthropicProvider(settings)
    fake = _install_anthropic_fake(monkeypatch, send_response=_make_completion("ok"))
    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[],
        max_output_tokens=1500,
    )
    asyncio.run(provider.send_request(request, timeout_seconds=5.0))
    assert fake.init_kwargs["timeout"] == 5.0


def test_anthropic_provider_returns_usage_when_available(monkeypatch):
    settings = _settings_with_key()

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest

    provider = AnthropicProvider(settings)
    fake = _install_anthropic_fake(
        monkeypatch,
        send_response=_make_completion("reply", usage=_make_usage(20, 7)),
    )
    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    response = asyncio.run(provider.send_request(request, 30.0))
    assert response.usage["input_tokens"] == 20
    assert response.usage["output_tokens"] == 7


def test_anthropic_provider_auth_error_maps_to_auth_error(monkeypatch):
    settings = _settings_with_key()

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest
    from providers.errors import ProviderAuthError

    provider = AnthropicProvider(settings)
    _install_anthropic_fake(monkeypatch, send_error=_anthropic_api_error(401, "invalid key"))
    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    with pytest.raises(ProviderAuthError) as caught:
        asyncio.run(provider.send_request(request, 30.0))
    assert caught.value.retry_after_seconds is None


def test_anthropic_provider_rate_limit_error_maps_from_429(monkeypatch):
    settings = _settings_with_key()

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest
    from providers.errors import ProviderRateLimitError

    provider = AnthropicProvider(settings)
    _install_anthropic_fake(
        monkeypatch,
        send_error=_anthropic_api_error(429, "rate limit", headers={"retry-after": "12"}),
    )
    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    with pytest.raises(ProviderRateLimitError) as caught:
        asyncio.run(provider.send_request(request, 30.0))
    assert caught.value.retry_after_seconds == 12.0


def test_anthropic_provider_quota_error_maps_from_429_quota_text(monkeypatch):
    settings = _settings_with_key()

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest
    from providers.errors import ProviderQuotaError

    provider = AnthropicProvider(settings)
    _install_anthropic_fake(
        monkeypatch,
        send_error=_anthropic_api_error(429, "Billing quota exceeded", headers={"retry-after": "60"}),
    )
    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    with pytest.raises(ProviderQuotaError) as caught:
        asyncio.run(provider.send_request(request, 30.0))
    assert caught.value.retry_after_seconds == 60.0


def test_anthropic_provider_500_maps_to_unavailable(monkeypatch):
    settings = _settings_with_key()

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest
    from providers.errors import ProviderUnavailableError

    provider = AnthropicProvider(settings)
    _install_anthropic_fake(monkeypatch, send_error=_anthropic_api_error(500, "upstream unavailable"))
    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    with pytest.raises(ProviderUnavailableError):
        asyncio.run(provider.send_request(request, 30.0))


def test_anthropic_provider_timeout_maps_to_timeout_error(monkeypatch):
    settings = _settings_with_key()

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest
    from providers.errors import ProviderTimeoutError

    provider = AnthropicProvider(settings)
    _install_anthropic_fake(monkeypatch, send_timeout=True)
    request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    with pytest.raises(ProviderTimeoutError):
        asyncio.run(provider.send_request(request, 30.0))


def test_anthropic_provider_connection_failure_maps_to_unavailable(monkeypatch):
    settings = _settings_with_key()

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest
    from providers.errors import ProviderUnavailableError

    request_obj = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    connection_error = anthropic.APIConnectionError(request=request_obj)
    provider = AnthropicProvider(settings)
    _install_anthropic_fake(monkeypatch, send_error=connection_error)
    ai_request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    with pytest.raises(ProviderUnavailableError):
        asyncio.run(provider.send_request(ai_request, 30.0))


def test_anthropic_provider_malformed_response_raises_provider_error(monkeypatch):
    settings = _settings_with_key()

    class _MalformedCompletion:
        content = None

    import asyncio
    from providers.anthropic_provider import AnthropicProvider
    from providers.base import AIRequest
    from providers.errors import ProviderError

    provider = AnthropicProvider(settings)
    _install_anthropic_fake(monkeypatch, send_response=_MalformedCompletion())
    ai_request = AIRequest(
        provider="anthropic",
        model="claude-sonnet-4-5",
        system_prompt="",
        messages=[{"role": "user", "content": "x"}],
    )
    with pytest.raises(ProviderError):
        asyncio.run(provider.send_request(ai_request, 30.0))


def test_anthropic_provider_explicit_empty_key_is_not_treated_as_user_key():
    settings = _settings_with_key(key="")

    from providers.anthropic_provider import AnthropicProvider

    provider = AnthropicProvider(settings)
    assert provider.supported_models() == []


# =============================================================================
# Registry selection rules
# =============================================================================

def test_registry_no_key_returns_noop():
    from providers.registry import get_active_provider

    settings = _settings_with_key(key="")
    provider = get_active_provider(settings)
    assert provider.provider_id() == "noop"


def test_registry_implicit_anthropic_with_key_returns_anthropic():
    from providers.registry import get_active_provider

    settings = _settings_with_key(key="sk-ant-test-not-real-key")
    provider = get_active_provider(settings)
    assert provider.provider_id() == "anthropic"
    assert provider.supported_models() == ["claude-sonnet-4-5"]


def test_registry_explicit_anthropic_with_key_returns_anthropic():
    from providers.registry import get_active_provider

    settings = _settings_with_key(key="sk-ant-test-not-real-key", ai_provider="anthropic")
    provider = get_active_provider(settings)
    assert provider.provider_id() == "anthropic"


def test_registry_explicit_anthropic_without_key_raises():
    from providers.errors import ProviderNotConfiguredError
    from providers.registry import get_active_provider

    settings = _settings_with_key(key="", ai_provider="anthropic")
    with pytest.raises(ProviderNotConfiguredError):
        get_active_provider(settings)


def test_registry_unknown_provider_raises():
    from providers.errors import ProviderNotConfiguredError
    from providers.registry import get_active_provider

    settings = _settings_with_key(key="", ai_provider="gemini")
    with pytest.raises(ProviderNotConfiguredError):
        get_active_provider(settings)


# =============================================================================
# No-key and no-quota chatbot path
# =============================================================================

async def _upload_sample_capture(admin_client):
    upload = await admin_client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200, upload.text
    return upload.json()


async def test_chat_no_key_returns_grounded_fallback_with_cloud_note(admin_client, monkeypatch):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "")

    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    top_source_ip = analysis["source_ips"][0]["ip"]

    response = await admin_client.post(
        "/chat",
        json={"message": "what is the top source ip", "capture_id": capture_id},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["session_id"]
    assert top_source_ip in body["reply"]
    assert "CLOUD_AI_NOT_CONFIGURED" in body["reply"]
    assert "Cloud AI is not configured" in body["reply"]

    history = await admin_client.get(f"/chat/{body['session_id']}/history")
    assert history.status_code == 200
    messages = history.json()["messages"]
    assert len(messages) == 2
    assert messages[0]["content"] == "what is the top source ip"
    assert "Cloud AI is not configured" in messages[-1]["content"]


async def test_chat_explicit_provider_without_key_reports_configuration_issue(admin_client, monkeypatch):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "anthropic")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "")

    response = await admin_client.post("/chat", json={"message": "hello"})
    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "Cloud AI configuration error" in detail
    assert "ANTHROPIC_API_KEY" in detail


async def test_chat_invalid_key_returns_502_with_cloud_auth_error(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    monkeypatch.setattr(
        anthropic,
        "AsyncAnthropic",
        lambda api_key=None, timeout=None, **kwargs: _FakeAnthropicClient(
            send_error=_anthropic_api_error(401, "invalid key")
        ),
    )

    session_id = await grant_chat_consent("hello")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 502
    detail = response.json()["detail"]
    assert "Cloud AI authentication error" in detail
    assert "sk-ant-test-not-real-key" not in detail


async def test_chat_rate_limit_returns_local_fallback_with_rate_message(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    fake = _FakeAnthropicClient(
        send_error=_anthropic_api_error(429, "rate limit", headers={"retry-after": "10"})
    )
    monkeypatch.setattr(anthropic, "AsyncAnthropic", lambda api_key=None, timeout=None, **kwargs: fake)

    session_id = await grant_chat_consent("hello")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    reply = body["reply"]
    assert "Cloud AI rate limit reached" in reply
    assert "Retry-after suggests waiting about 10 second" in reply
    assert "Local network analysis is still available" in reply
    assert len(fake.calls) == 1

    history = await admin_client.get(f"/chat/{body['session_id']}/history")
    assert history.status_code == 200
    messages = history.json()["messages"]
    assert len(messages) == 4
    assert messages[-2]["content"] == "hello"
    assert "Cloud AI rate limit reached" in messages[-1]["content"]


async def test_chat_quota_exhaustion_returns_local_fallback_with_quota_message(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    fake = _FakeAnthropicClient(
        send_error=_anthropic_api_error(429, "Billing quota exceeded", headers={"retry-after": "30"})
    )
    monkeypatch.setattr(anthropic, "AsyncAnthropic", lambda api_key=None, timeout=None, **kwargs: fake)

    session_id = await grant_chat_consent("hello")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    reply = body["reply"]
    assert "Cloud AI quota exhausted or blocked" in reply
    assert "Retry-after suggests waiting about 30 second" in reply
    assert "This installation is not making paid calls or switching providers automatically" in reply
    assert "Local network analysis is still available" in reply
    assert len(fake.calls) == 1


async def test_chat_500_returns_502_with_provider_error(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    monkeypatch.setattr(
        anthropic,
        "AsyncAnthropic",
        lambda api_key=None, timeout=None, **kwargs: _FakeAnthropicClient(
            send_error=_anthropic_api_error(500, "upstream unavailable")
        ),
    )

    session_id = await grant_chat_consent("hello")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 502
    detail = response.json()["detail"]
    assert "Cloud AI provider error" in detail
    assert "Anthropic API Error" in detail


async def test_chat_does_not_auto_retry_on_rate_limit(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    fake = _FakeAnthropicClient(
        send_error=_anthropic_api_error(429, "rate limit", headers={"retry-after": "10"})
    )
    monkeypatch.setattr(anthropic, "AsyncAnthropic", lambda api_key=None, timeout=None, **kwargs: fake)

    session_id = await grant_chat_consent("hello")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 200
    assert len(fake.calls) == 1


# =============================================================================
# Security checks
# =============================================================================

async def test_chat_response_does_not_contain_api_key(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    monkeypatch.setattr(
        anthropic,
        "AsyncAnthropic",
        lambda api_key=None, timeout=None, **kwargs: _FakeAnthropicClient(
            send_response=_make_completion("reply")
        ),
    )

    session_id = await grant_chat_consent("hello")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 200, response.text
    body_text = response.text
    assert "sk-ant-test-not-real-key" not in body_text
    assert "sk-ant-" not in body_text


async def test_provider_error_details_do_not_leak_key_for_401(
    admin_client, monkeypatch, grant_chat_consent
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    monkeypatch.setattr(
        anthropic,
        "AsyncAnthropic",
        lambda api_key=None, timeout=None, **kwargs: _FakeAnthropicClient(
            send_error=_anthropic_api_error(401, "invalid key")
        ),
    )

    session_id = await grant_chat_consent("hello")
    response = await admin_client.post(
        "/chat", json={"message": "hello", "session_id": session_id}
    )
    assert response.status_code == 502
    assert "sk-ant-test-not-real-key" not in response.text
