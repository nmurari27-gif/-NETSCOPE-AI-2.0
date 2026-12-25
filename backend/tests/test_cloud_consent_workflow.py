"""Phase 2B.3 sanitized preview and explicit consent workflow tests."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

from privacy import CLOUD_CONSENT_REQUIRED, UNTRUSTED_EVIDENCE_BEGIN, UNTRUSTED_EVIDENCE_END
from tests.gemini_fakes import FakeGeminiClientFactory, make_gemini_response

BACKEND_DIR = Path(__file__).resolve().parents[1]
SAMPLE_PCAP = BACKEND_DIR / "samples" / "sample_capture.pcap"
TEST_KEY = "test-gemini-key-not-real"


class _ConfiguredGemini:
    def __init__(self, monkeypatch, *, response=None):
        import chatbot
        import providers.gemini_provider as gemini_provider_module

        self.factory = FakeGeminiClientFactory(
            response=response or make_gemini_response("Sanitized Gemini answer.")
        )
        monkeypatch.setattr(gemini_provider_module.genai, "Client", self.factory)
        monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "gemini")
        monkeypatch.setattr(chatbot.settings, "GEMINI_API_KEY", TEST_KEY)
        monkeypatch.setattr(chatbot.settings, "GEMINI_MODEL", "gemini-3.8-flash")
        monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "")


async def _upload_sample_capture(client):
    upload = await client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200, upload.text
    return upload.json()


async def _preview(client, *, message, capture_id=None, session_id=None, selected_packet_id=None):
    payload = {"message": message}
    if capture_id:
        payload["capture_id"] = capture_id
    if session_id:
        payload["session_id"] = session_id
    if selected_packet_id is not None:
        payload["selected_packet_id"] = selected_packet_id
    return await client.post("/chat/cloud/preview", json=payload)


async def _consent(client, *, session_id, digest, approve, provider="gemini"):
    return await client.post(
        "/chat/cloud/consent",
        json={
            "session_id": session_id,
            "provider": provider,
            "preview_digest": digest,
            "approve": approve,
        },
    )


# =============================================================================
# Status and authentication
# =============================================================================

async def test_cloud_endpoints_require_authentication(client):
    assert (await client.get("/chat/cloud/status")).status_code == 401
    assert (
        await client.post(
            "/chat/cloud/preview",
            json={"message": "hello", "session_id": "x", "preview_digest": "a" * 64},
        )
    ).status_code == 401
    assert (
        await client.post(
            "/chat/cloud/consent",
            json={"session_id": "x", "preview_digest": "a" * 64, "approve": True},
        )
    ).status_code == 401


async def test_cloud_status_reports_provider_model_and_warning_without_key(
    admin_client, monkeypatch
):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(chatbot.settings, "GEMINI_API_KEY", TEST_KEY)
    monkeypatch.setattr(chatbot.settings, "GEMINI_MODEL", "gemini-3.8-flash")

    response = await admin_client.get("/chat/cloud/status")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cloud_configured"] is True
    assert body["provider"] == "gemini"
    assert body["model"] == "gemini-3.8-flash"
    assert body["approval_required"] is True
    assert "unpaid" in body["privacy_warning"]
    assert "improve" in body["privacy_warning"]
    assert "Google" in body["privacy_warning"]
    assert "18 years" in body["privacy_warning"]
    assert "sensitive" in body["privacy_warning"]
    assert "professional or business" in body["privacy_warning"]
    assert "under 18" in body["privacy_warning"]
    assert "only paid Gemini API services" in body["privacy_warning"]
    assert "European Economic Area" in body["privacy_warning"]
    assert "Switzerland" in body["privacy_warning"]
    assert "United Kingdom" in body["privacy_warning"]
    assert body["usage"]["requests_per_minute"] == 4
    assert body["usage"]["requests_per_day"] == 18
    assert TEST_KEY not in response.text


async def test_cloud_status_reports_misconfiguration_without_leaking_key(admin_client, monkeypatch):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(chatbot.settings, "GEMINI_API_KEY", "")

    response = await admin_client.get("/chat/cloud/status")
    assert response.status_code == 200
    body = response.json()
    assert body["cloud_configured"] is False
    assert body["provider"] is None
    assert "GEMINI_API_KEY" in body["configuration_error"]
    assert "AI_PROVIDER=gemini" in body["configuration_error"]


async def test_cloud_status_reports_local_mode_without_provider(admin_client, monkeypatch):
    import chatbot

    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "")
    monkeypatch.setattr(chatbot.settings, "GEMINI_API_KEY", "")

    response = await admin_client.get("/chat/cloud/status")
    assert response.status_code == 200
    body = response.json()
    assert body["cloud_configured"] is False
    assert body["provider"] is None
    assert body["configuration_error"] is None


# =============================================================================
# Preview generation and sanitization
# =============================================================================

async def test_preview_returns_sanitized_context_provider_model_warning_and_digest(
    admin_client, monkeypatch
):
    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    original_ips = [
        item["ip"]
        for item in analysis["source_ips"] + analysis["dest_ips"]
        if item["ip"] and item["ip"] != "-"
    ]
    assert original_ips

    message = (
        "Summarize traffic from 192.168.1.50 with password=PreviewSecret! "
        "and alice@example.com api_key=sk-ant-api03-REALKEY123456789"
    )
    response = await _preview(admin_client, message=message, capture_id=capture_id)
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["provider"] == "gemini"
    assert body["model"] == "gemini-3.8-flash"
    assert body["session_id"]
    assert len(body["preview_digest"]) == 64
    assert body["max_output_tokens"] > 0
    assert "unpaid" in body["privacy_warning"]
    assert "18 years" in body["privacy_warning"]
    assert "exact sanitized preview" in body["notice"]
    assert UNTRUSTED_EVIDENCE_BEGIN in body["sanitized_context"]
    assert UNTRUSTED_EVIDENCE_END in body["sanitized_context"]
    assert "HOST_" in body["sanitized_context"]
    assert body["sanitized_messages"][-1]["role"] == "user"

    serialized = response.text
    for raw in (
        "PreviewSecret!",
        "alice@example.com",
        "192.168.1.50",
        "sk-ant-api03-REALKEY123456789",
        TEST_KEY,
    ):
        assert raw not in serialized
    for original_ip in original_ips:
        assert original_ip not in serialized
    assert "[REDACTED_PASSWORD]" in body["sanitized_messages"][-1]["content"]
    assert "[REDACTED_EMAIL]" in body["sanitized_messages"][-1]["content"]
    assert "[REDACTED_API_KEY]" in body["sanitized_messages"][-1]["content"]
    assert "HOST_" in body["sanitized_messages"][-1]["content"]

    # Preview creation must not send evidence or persist chat messages.
    assert configured.factory.models.calls == []
    assert configured.factory.init_calls == []
    history = await admin_client.get(f"/chat/{body['session_id']}/history")
    assert history.status_code == 200
    assert history.json()["messages"] == []


async def test_preview_includes_sanitized_conversation_history(admin_client, monkeypatch):
    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    original_ips = [
        item["ip"]
        for item in analysis["source_ips"] + analysis["dest_ips"]
        if item["ip"] and item["ip"] != "-"
    ]

    first = await admin_client.post(
        "/chat",
        json={"message": "password=HistorySecret! contact bob@example.com", "capture_id": capture_id},
    )
    assert first.status_code == 200, first.text
    session_id = first.json()["session_id"]
    assert configured.factory.models.calls == []

    response = await _preview(
        admin_client, message="follow up on this capture", capture_id=capture_id, session_id=session_id
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body["sanitized_messages"]) == 3
    serialized = "\n".join(m["content"] for m in body["sanitized_messages"])
    assert "HistorySecret!" not in serialized
    assert "bob@example.com" not in serialized
    assert "[REDACTED_PASSWORD]" in serialized
    assert "[REDACTED_EMAIL]" in serialized
    for original_ip in original_ips:
        assert original_ip not in serialized
        assert original_ip not in body["sanitized_context"]
    assert configured.factory.models.calls == []


async def test_preview_respects_max_context_limit(admin_client, monkeypatch):
    import chatbot

    configured = _ConfiguredGemini(monkeypatch)
    monkeypatch.setattr(chatbot.settings, "GEMINI_MAX_CONTEXT_CHARS", 500)
    analysis = await _upload_sample_capture(admin_client)
    response = await _preview(
        admin_client, message="summarize traffic", capture_id=analysis["capture_id"]
    )
    assert response.status_code == 200, response.text
    context = response.json()["sanitized_context"]
    assert "[evidence truncated to the configured context limit]" in context
    assert context.strip().endswith(UNTRUSTED_EVIDENCE_END)
    assert configured.factory.models.calls == []


# =============================================================================
# Approval, rejection, digest binding and isolation
# =============================================================================

async def test_no_cloud_request_without_approval(admin_client, monkeypatch):
    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    preview = await _preview(admin_client, message="summarize the traffic", capture_id=capture_id)
    assert preview.status_code == 200, preview.text
    session_id = preview.json()["session_id"]

    response = await admin_client.post(
        "/chat",
        json={"message": "summarize the traffic", "capture_id": capture_id, "session_id": session_id},
    )
    assert response.status_code == 200, response.text
    assert CLOUD_CONSENT_REQUIRED in response.json()["reply"]
    assert configured.factory.models.calls == []
    assert configured.factory.init_calls == []


async def test_approval_for_matching_digest_enables_single_cloud_request(
    admin_client, monkeypatch, caplog
):
    configured = _ConfiguredGemini(
        monkeypatch,
        response=make_gemini_response("Approved Gemini answer."),
    )
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    original_ips = [
        item["ip"]
        for item in analysis["source_ips"] + analysis["dest_ips"]
        if item["ip"] and item["ip"] != "-"
    ]
    message = "summarize the traffic"

    preview = await _preview(admin_client, message=message, capture_id=capture_id)
    assert preview.status_code == 200, preview.text
    preview_body = preview.json()
    session_id = preview_body["session_id"]
    digest = preview_body["preview_digest"]

    consent = await _consent(
        admin_client, session_id=session_id, digest=digest, approve=True, provider="gemini"
    )
    assert consent.status_code == 200, consent.text
    assert consent.json()["status"] == "approved"
    assert configured.factory.models.calls == []

    with caplog.at_level(logging.INFO, logger="netscope.privacy"):
        chat = await admin_client.post(
            "/chat",
            json={"message": message, "capture_id": capture_id, "session_id": session_id},
        )
    assert chat.status_code == 200, chat.text
    assert chat.json()["reply"] == "Approved Gemini answer."
    assert len(configured.factory.models.calls) == 1

    call = configured.factory.models.calls[0]
    system_text = call["config"].system_instruction
    messages_text = "\n".join(c.text for c in call["contents"] for c in c.parts)
    assert UNTRUSTED_EVIDENCE_BEGIN in system_text
    assert "HOST_" in system_text
    assert "sample_capture.pcap" in system_text
    for original_ip in original_ips:
        assert original_ip not in system_text
        assert original_ip not in messages_text
    assert TEST_KEY not in system_text
    assert TEST_KEY not in messages_text
    assert original_ips[0] not in caplog.text
    assert TEST_KEY not in caplog.text
    assert "privacy.cloud_evidence_authorized" in caplog.text

    # Approval is consumed by the request and cannot be replayed.
    second = await admin_client.post(
        "/chat",
        json={"message": message, "capture_id": capture_id, "session_id": session_id},
    )
    assert second.status_code == 200
    assert CLOUD_CONSENT_REQUIRED in second.json()["reply"]
    assert len(configured.factory.models.calls) == 1


async def test_rejection_leaves_local_analysis_available(admin_client, monkeypatch):
    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    top_source_ip = analysis["source_ips"][0]["ip"]

    preview = await _preview(
        admin_client, message="what is the top source ip", capture_id=capture_id
    )
    assert preview.status_code == 200
    preview_body = preview.json()
    session_id = preview_body["session_id"]

    rejection = await _consent(
        admin_client,
        session_id=session_id,
        digest=preview_body["preview_digest"],
        approve=False,
        provider="gemini",
    )
    assert rejection.status_code == 200, rejection.text
    assert rejection.json()["status"] == "rejected"
    assert "Local" in rejection.json()["message"]

    chat = await admin_client.post(
        "/chat",
        json={
            "message": "what is the top source ip",
            "capture_id": capture_id,
            "session_id": session_id,
        },
    )
    assert chat.status_code == 200, chat.text
    reply = chat.json()["reply"]
    assert top_source_ip in reply
    assert CLOUD_CONSENT_REQUIRED in reply
    assert configured.factory.models.calls == []

    # Local capture features remain available.
    assert (await admin_client.get(f"/captures/{capture_id}")).status_code == 200
    assert (await admin_client.get(f"/captures/{capture_id}/packets")).status_code == 200


async def test_changed_prompt_or_evidence_invalidates_previous_approval(admin_client, monkeypatch):
    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]

    preview = await _preview(
        admin_client, message="what is the top source ip", capture_id=capture_id
    )
    assert preview.status_code == 200
    preview_body = preview.json()
    session_id = preview_body["session_id"]
    approval = await _consent(
        admin_client,
        session_id=session_id,
        digest=preview_body["preview_digest"],
        approve=True,
        provider="gemini",
    )
    assert approval.status_code == 200

    changed = await admin_client.post(
        "/chat",
        json={
            "message": "show the DNS queries instead",
            "capture_id": capture_id,
            "session_id": session_id,
        },
    )
    assert changed.status_code == 200, changed.text
    assert CLOUD_CONSENT_REQUIRED in changed.json()["reply"]
    assert configured.factory.models.calls == []


async def test_changed_selected_packet_invalidates_previous_approval(admin_client, monkeypatch):
    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]

    packets = await admin_client.get(
        f"/captures/{capture_id}/packets", params={"page": 1, "page_size": 2}
    )
    assert packets.status_code == 200
    packet_ids = [p["id"] for p in packets.json()["packets"] if p.get("id")]
    assert len(packet_ids) >= 2
    selected_id = packet_ids[0]
    other_id = packet_ids[1]

    preview = await _preview(
        admin_client,
        message="explain this selected packet",
        capture_id=capture_id,
        selected_packet_id=selected_id,
    )
    assert preview.status_code == 200, preview.text
    preview_body = preview.json()
    session_id = preview_body["session_id"]
    approval = await _consent(
        admin_client,
        session_id=session_id,
        digest=preview_body["preview_digest"],
        approve=True,
        provider="gemini",
    )
    assert approval.status_code == 200

    changed = await admin_client.post(
        "/chat",
        json={
            "message": "explain this selected packet",
            "capture_id": capture_id,
            "selected_packet_id": other_id,
            "session_id": session_id,
        },
    )
    assert changed.status_code == 200, changed.text
    assert CLOUD_CONSENT_REQUIRED in changed.json()["reply"]
    assert configured.factory.models.calls == []


async def test_approval_is_isolated_between_investigations(admin_client, monkeypatch):
    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    message = "summarize the traffic"

    preview_a = await _preview(admin_client, message=message, capture_id=capture_id)
    preview_b = await _preview(admin_client, message=message, capture_id=capture_id)
    assert preview_a.status_code == 200 and preview_b.status_code == 200
    session_a = preview_a.json()["session_id"]
    session_b = preview_b.json()["session_id"]
    assert session_a != session_b

    approval = await _consent(
        admin_client,
        session_id=session_a,
        digest=preview_a.json()["preview_digest"],
        approve=True,
        provider="gemini",
    )
    assert approval.status_code == 200

    chat_a = await admin_client.post(
        "/chat",
        json={"message": message, "capture_id": capture_id, "session_id": session_a},
    )
    assert chat_a.status_code == 200
    assert chat_a.json()["reply"] == "Sanitized Gemini answer."
    assert len(configured.factory.models.calls) == 1

    chat_b = await admin_client.post(
        "/chat",
        json={"message": message, "capture_id": capture_id, "session_id": session_b},
    )
    assert chat_b.status_code == 200
    assert CLOUD_CONSENT_REQUIRED in chat_b.json()["reply"]
    assert len(configured.factory.models.calls) == 1


async def test_consent_rejects_provider_mismatch_and_blocks_other_provider(
    admin_client, monkeypatch
):
    import chatbot
    import providers.anthropic_provider as anthropic_provider_module

    configured = _ConfiguredGemini(monkeypatch)
    analysis = await _upload_sample_capture(admin_client)
    capture_id = analysis["capture_id"]
    message = "summarize the traffic"

    preview = await _preview(admin_client, message=message, capture_id=capture_id)
    assert preview.status_code == 200
    preview_body = preview.json()
    session_id = preview_body["session_id"]

    mismatch = await _consent(
        admin_client,
        session_id=session_id,
        digest=preview_body["preview_digest"],
        approve=True,
        provider="anthropic",
    )
    assert mismatch.status_code == 409
    assert "provider" in mismatch.json()["detail"].lower()

    approval = await _consent(
        admin_client,
        session_id=session_id,
        digest=preview_body["preview_digest"],
        approve=True,
        provider="gemini",
    )
    assert approval.status_code == 200

    anthropic_calls = []

    class _AnthropicMessages:
        async def create(self, **kwargs):
            anthropic_calls.append(kwargs)
            return SimpleNamespace(content=[SimpleNamespace(text="should not run")])

    class _AnthropicClient:
        def __init__(self):
            self.messages = _AnthropicMessages()

    monkeypatch.setattr(
        anthropic_provider_module.anthropic, "AsyncAnthropic", lambda **kwargs: _AnthropicClient()
    )
    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "anthropic")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")

    chat = await admin_client.post(
        "/chat",
        json={"message": message, "capture_id": capture_id, "session_id": session_id},
    )
    assert chat.status_code == 200, chat.text
    assert CLOUD_CONSENT_REQUIRED in chat.json()["reply"]
    assert configured.factory.models.calls == []
    assert anthropic_calls == []


async def test_consent_endpoint_enforces_session_ownership_and_exists(client, tokens, monkeypatch):
    _ConfiguredGemini(monkeypatch)
    client.headers["Authorization"] = f"Bearer {tokens['admin']}"
    analysis = await _upload_sample_capture(client)
    preview = await _preview(
        client, message="ownership check", capture_id=analysis["capture_id"]
    )
    assert preview.status_code == 200
    preview_body = preview.json()

    client.headers["Authorization"] = f"Bearer {tokens['user']}"
    forbidden = await _consent(
        client,
        session_id=preview_body["session_id"],
        digest=preview_body["preview_digest"],
        approve=True,
    )
    assert forbidden.status_code == 403

    client.headers["Authorization"] = f"Bearer {tokens['admin']}"
    missing = await _consent(
        client,
        session_id="does-not-exist",
        digest=preview_body["preview_digest"],
        approve=True,
    )
    assert missing.status_code == 404
