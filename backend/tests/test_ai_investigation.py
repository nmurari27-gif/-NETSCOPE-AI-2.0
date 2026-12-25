"""Phase 2C.2 AI investigation tests (synthetic mocks only)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from tests.gemini_fakes import FakeGeminiClientFactory, make_gemini_response

BACKEND_DIR = Path(__file__).resolve().parents[1]
SAMPLE_PCAP = BACKEND_DIR / "samples" / "sample_capture.pcap"


def _configure_gemini(monkeypatch):
    import chatbot
    import investigations
    import providers.gemini_provider as gemini_provider_module

    TEST_KEY = "test-gemini-key-not-real"
    factory = FakeGeminiClientFactory(response=make_gemini_response(
        '{"summary": "AI summary", "findings": ['
        '{"id": "AI-001", "title": "AI Finding", "description": "desc", '
        '"severity": "MEDIUM", "confidence": "medium", '
        '"supporting_finding_ids": [], "supporting_evidence_ids": [], '
        '"reasoning": "r", "limitations": "l", "recommendations": "rec"}]}'
    ))
    monkeypatch.setattr(gemini_provider_module.genai, "Client", factory)
    monkeypatch.setattr(chatbot.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(chatbot.settings, "GEMINI_API_KEY", TEST_KEY)
    monkeypatch.setattr(chatbot.settings, "GEMINI_MODEL", "gemini-3.8-flash")
    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "")
    monkeypatch.setattr(investigations.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(investigations.settings, "GEMINI_API_KEY", TEST_KEY)
    monkeypatch.setattr(investigations.settings, "GEMINI_MODEL", "gemini-3.8-flash")
    monkeypatch.setattr(investigations.settings, "ANTHROPIC_API_KEY", "")
    return factory


async def _upload_and_investigate(admin_client):
    upload = await admin_client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200, upload.text
    capture_id = upload.json()["capture_id"]
    inv = await admin_client.post("/investigations", json={"capture_id": capture_id})
    assert inv.status_code == 201, inv.text
    return inv.json()


async def test_ai_preview_requires_auth(client):
    assert (await client.post("/investigations/x/ai/preview")).status_code == 401


async def test_ai_no_provider_returns_unavailable(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    # ensure no provider
    import investigations
    monkeypatch.setattr(investigations.settings, "AI_PROVIDER", "")
    monkeypatch.setattr(investigations.settings, "GEMINI_API_KEY", "")
    monkeypatch.setattr(investigations.settings, "ANTHROPIC_API_KEY", "")

    # preview should 409 (no provider configured)
    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    assert preview.status_code == 409

    # analyze returns unavailable
    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})
    assert analyze.status_code == 200
    body = analyze.json()
    assert body["status"] == "unavailable"


async def test_ai_full_flow_with_mocked_gemini(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    _configure_gemini(monkeypatch)

    # preview
    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    assert preview.status_code == 200, preview.text
    pdata = preview.json()
    assert pdata["preview_digest"]
    digest = pdata["preview_digest"]

    # consent
    consent = await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    assert consent.status_code == 200, consent.text
    assert consent.json()["status"] == "approved"

    # analyze
    analyze = await admin_client.post(
        f"/investigations/{inv['id']}/ai/analyze",
        json={"request_digest": digest},
    )
    assert analyze.status_code == 200, analyze.text
    body = analyze.json()
    assert body["status"] == "completed", body
    run = body["run"]
    assert run["findings_count"] == 1
    assert run["findings"][0]["title"] == "AI Finding"

    # list runs
    runs = await admin_client.get(f"/investigations/{inv['id']}/ai/runs")
    assert runs.status_code == 200
    assert len(runs.json()) == 1

    # get run detail
    run_id = runs.json()[0]["id"]
    detail = await admin_client.get(f"/investigations/{inv['id']}/ai/runs/{run_id}")
    assert detail.status_code == 200
    assert detail.json()["findings"][0]["finding_id"] == "AI-001"


async def test_ai_consent_rejection_blocks_analyze(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    _configure_gemini(monkeypatch)

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]

    # reject
    consent = await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": False, "preview_digest": digest, "provider": "gemini"},
    )
    assert consent.status_code == 200
    assert consent.json()["status"] == "rejected"

    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})
    assert analyze.status_code == 200
    assert analyze.json()["status"] == "consent_required"


async def test_ai_changed_evidence_requires_new_consent(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    _configure_gemini(monkeypatch)

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]

    consent = await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    assert consent.status_code == 200

    # analyze with wrong digest
    analyze = await admin_client.post(
        f"/investigations/{inv['id']}/ai/analyze",
        json={"request_digest": "0" * 64},
    )
    assert analyze.status_code == 200
    assert analyze.json()["status"] == "changed"


async def test_ai_fabricated_evidence_refs_dropped(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)

    import investigations
    import providers.gemini_provider as gemini_provider_module

    TEST_KEY = "test-gemini-key-not-real"
    factory = FakeGeminiClientFactory(response=make_gemini_response(
        '{"summary": "s", "findings": ['
        '{"id": "AI-002", "title": "Bad", "description": "d", '
        '"severity": "HIGH", "confidence": "high", '
        '"supporting_finding_ids": ["FND-999"], "supporting_evidence_ids": ["fake:evidence"], '
        '"reasoning": "r", "limitations": "l", "recommendations": "rec"}]}'
    ))
    monkeypatch.setattr(gemini_provider_module.genai, "Client", factory)
    monkeypatch.setattr(investigations.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(investigations.settings, "GEMINI_API_KEY", TEST_KEY)
    monkeypatch.setattr(investigations.settings, "GEMINI_MODEL", "gemini-3.8-flash")
    monkeypatch.setattr(investigations.settings, "ANTHROPIC_API_KEY", "")

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]
    await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})
    assert analyze.status_code == 200
    body = analyze.json()
    assert body["status"] == "completed"
    # Fabricated refs -> finding dropped
    assert body["run"]["findings_count"] == 0


async def test_ai_malformed_response_failed(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)

    import investigations
    import providers.gemini_provider as gemini_provider_module

    TEST_KEY = "test-gemini-key-not-real"
    factory = FakeGeminiClientFactory(response=make_gemini_response("not json at all"))
    monkeypatch.setattr(gemini_provider_module.genai, "Client", factory)
    monkeypatch.setattr(investigations.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(investigations.settings, "GEMINI_API_KEY", TEST_KEY)
    monkeypatch.setattr(investigations.settings, "GEMINI_MODEL", "gemini-3.8-flash")
    monkeypatch.setattr(investigations.settings, "ANTHROPIC_API_KEY", "")

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]
    await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})
    assert analyze.status_code == 200
    assert analyze.json()["status"] == "failed"


async def test_ai_quota_exhaustion(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)

    import investigations
    import providers.gemini_provider as gemini_provider_module
    from google.genai import errors as genai_errors
    from tests.gemini_fakes import make_gemini_error

    TEST_KEY = "test-gemini-key-not-real"
    factory = FakeGeminiClientFactory(error=make_gemini_error(429, "quota exceeded", error_status="RESOURCE_EXHAUSTED"))
    monkeypatch.setattr(gemini_provider_module.genai, "Client", factory)
    monkeypatch.setattr(investigations.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(investigations.settings, "GEMINI_API_KEY", TEST_KEY)
    monkeypatch.setattr(investigations.settings, "GEMINI_MODEL", "gemini-3.8-flash")
    monkeypatch.setattr(investigations.settings, "ANTHROPIC_API_KEY", "")

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]
    await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})
    assert analyze.status_code == 200
    assert analyze.json()["status"] == "failed"




async def test_ai_multiple_runs_allowed(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    _configure_gemini(monkeypatch)

    for _ in range(2):
        preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
        digest = preview.json()["preview_digest"]
        await admin_client.post(
            f"/investigations/{inv['id']}/ai/consent",
            json={"approve": True, "preview_digest": digest, "provider": "gemini"},
        )
        await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})

    runs = await admin_client.get(f"/investigations/{inv['id']}/ai/runs")
    assert runs.status_code == 200
    assert len(runs.json()) == 2


async def test_ai_persists_after_restart(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    _configure_gemini(monkeypatch)

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]
    await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})

    from database import engine
    await engine.dispose()
    runs = await admin_client.get(f"/investigations/{inv['id']}/ai/runs")
    assert runs.status_code == 200
    assert len(runs.json()) == 1


async def test_ai_empty_investigation(admin_client, monkeypatch):
    # Empty investigation (no capture/scan)
    inv_resp = await admin_client.post("/investigations", json={})
    assert inv_resp.status_code == 201
    inv = inv_resp.json()
    assert inv["status"] == "completed"

    _configure_gemini(monkeypatch)
    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    assert preview.status_code == 200
    digest = preview.json()["preview_digest"]
    await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})
    assert analyze.status_code == 200
    assert analyze.json()["status"] == "completed"


async def test_ai_consent_requires_matching_preview_digest(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    _configure_gemini(monkeypatch)

    # Missing digest rejected (400)
    missing = await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "provider": "gemini"},
    )
    assert missing.status_code == 400

    # Blank digest rejected (400)
    blank = await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": "   ", "provider": "gemini"},
    )
    assert blank.status_code == 400

    # Stale/mismatched digest rejected (409)
    stale = await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": "f" * 64, "provider": "gemini"},
    )
    assert stale.status_code == 409

    # Ensure no consent was granted by failed attempts
    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={})
    assert analyze.status_code == 200
    assert analyze.json()["status"] == "consent_required"


async def test_ai_analyze_returns_404_and_403(client, tokens, monkeypatch):
    admin_headers = {"Authorization": f"Bearer {tokens['admin']}"}
    user_headers = {"Authorization": f"Bearer {tokens['user']}"}

    # 404 for missing investigation
    not_found = await client.post("/investigations/does-not-exist/ai/analyze", json={}, headers=admin_headers)
    assert not_found.status_code == 404

    # Cross-user isolation (403) across all AI endpoints
    upload = await client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
        headers=admin_headers,
    )
    assert upload.status_code == 200, upload.text
    inv_resp = await client.post(
        "/investigations",
        json={"capture_id": upload.json()["capture_id"]},
        headers=admin_headers,
    )
    assert inv_resp.status_code == 201, inv_resp.text
    inv = inv_resp.json()

    _configure_gemini(monkeypatch)
    preview = await client.post(f"/investigations/{inv['id']}/ai/preview", headers=admin_headers)
    assert preview.status_code == 200
    digest = preview.json()["preview_digest"]
    consent = await client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
        headers=admin_headers,
    )
    assert consent.status_code == 200
    analyze = await client.post(
        f"/investigations/{inv['id']}/ai/analyze",
        json={"request_digest": digest},
        headers=admin_headers,
    )
    assert analyze.status_code == 200
    run_id = analyze.json()["run"]["id"]

    # Non-owner user must get 403 on every AI endpoint
    assert (await client.post(f"/investigations/{inv['id']}/ai/preview", headers=user_headers)).status_code == 403
    assert (
        await client.post(
            f"/investigations/{inv['id']}/ai/consent",
            json={"approve": True, "preview_digest": digest, "provider": "gemini"},
            headers=user_headers,
        )
    ).status_code == 403
    assert (await client.post(f"/investigations/{inv['id']}/ai/analyze", json={}, headers=user_headers)).status_code == 403
    assert (await client.get(f"/investigations/{inv['id']}/ai/runs", headers=user_headers)).status_code == 403
    assert (await client.get(f"/investigations/{inv['id']}/ai/runs/{run_id}", headers=user_headers)).status_code == 403


async def test_ai_consent_is_single_use(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    _configure_gemini(monkeypatch)

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]
    await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    first = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={"request_digest": digest})
    assert first.status_code == 200
    assert first.json()["status"] == "completed"

    # Re-running without new consent must be blocked
    second = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={"request_digest": digest})
    assert second.status_code == 200
    assert second.json()["status"] == "consent_required"


async def test_ai_unexpected_exception_does_not_leak_details(admin_client, monkeypatch):
    inv = await _upload_and_investigate(admin_client)
    import investigations
    import providers.gemini_provider as gemini_provider_module

    class _BoomModels:
        async def generate_content(self, **_kwargs):
            raise RuntimeError("secret-internal-path C:\\private\\key.pem leaked-token")

    class _BoomAio:
        def __init__(self):
            self.models = _BoomModels()

    class _BoomClient:
        def __init__(self, **_kwargs):
            self.aio = _BoomAio()

    monkeypatch.setattr(gemini_provider_module.genai, "Client", _BoomClient)
    monkeypatch.setattr(investigations.settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(investigations.settings, "GEMINI_API_KEY", "test-gemini-key-not-real")
    monkeypatch.setattr(investigations.settings, "GEMINI_MODEL", "gemini-3.8-flash")
    monkeypatch.setattr(investigations.settings, "ANTHROPIC_API_KEY", "")

    preview = await admin_client.post(f"/investigations/{inv['id']}/ai/preview")
    digest = preview.json()["preview_digest"]
    await admin_client.post(
        f"/investigations/{inv['id']}/ai/consent",
        json={"approve": True, "preview_digest": digest, "provider": "gemini"},
    )
    analyze = await admin_client.post(f"/investigations/{inv['id']}/ai/analyze", json={"request_digest": digest})
    assert analyze.status_code == 200
    body = analyze.json()
    assert body["status"] == "failed"
    assert "leaked-token" not in (body["message"] or "")
    assert "key.pem" not in (body["message"] or "")

    runs = await admin_client.get(f"/investigations/{inv['id']}/ai/runs")
    assert runs.status_code == 200
    assert "leaked-token" not in (runs.json()[0]["error_message"] or "")


def test_anthropic_error_message_redacts_api_key():
    from providers.anthropic_provider import _anthropic_error_message

    raw = "auth failed for sk-ant-test-secret-value-123456789 " + ("x" * 500)
    sanitized = _anthropic_error_message(RuntimeError(raw), "sk-ant-test-secret-value-123456789")
    assert "sk-ant-test-secret-value-123456789" not in sanitized
    assert "[REDACTED]" in sanitized
    assert sanitized.endswith("[truncated]")
