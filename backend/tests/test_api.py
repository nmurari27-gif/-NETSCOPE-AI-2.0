"""End-to-end API tests for the NETSCOPE AI 2.0 backend foundation."""
import os
from pathlib import Path
from types import SimpleNamespace

import anthropic
import httpx
import pytest

from privacy import UNTRUSTED_DATA_POLICY, UNTRUSTED_EVIDENCE_BEGIN

BACKEND_DIR = Path(__file__).resolve().parents[1]
SAMPLE_PCAP = BACKEND_DIR / "samples" / "sample_capture.pcap"


async def test_health_endpoint(client: httpx.AsyncClient):
    resp = await client.get("/")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "online"
    assert body["version"] == "2.0.0"


async def test_anonymous_access_is_rejected(client: httpx.AsyncClient):
    assert (await client.get("/auth/me")).status_code == 401
    assert (await client.get("/scan/history")).status_code == 401
    assert (await client.get("/captures")).status_code == 401
    assert (await client.get("/captures/interfaces")).status_code == 401


async def test_admin_signup_login_and_me(admin_client: httpx.AsyncClient):
    me = await admin_client.get("/auth/me")
    assert me.status_code == 200
    data = me.json()
    assert data["email"] == "admin@netscope.test"
    assert data["is_admin"] is True


async def test_invite_code_cannot_be_reused(admin_client: httpx.AsyncClient):
    inv = await admin_client.post("/auth/invite-codes", json={"is_admin": False, "expires_in_days": 1})
    assert inv.status_code == 201
    code = inv.json()["code"]

    first = await admin_client.post(
        "/auth/signup",
        json={"email": "first@netscope.test", "password": "Passw0rd123", "invite_code": code},
    )
    assert first.status_code == 201

    second = await admin_client.post(
        "/auth/signup",
        json={"email": "second@netscope.test", "password": "Passw0rd123", "invite_code": code},
    )
    assert second.status_code == 400


async def test_bad_login_is_rejected(client: httpx.AsyncClient):
    resp = await client.post(
        "/auth/login",
        json={"email": "nobody@netscope.test", "password": "WrongPass1"},
    )
    assert resp.status_code == 401


async def test_admin_secret_header_does_not_bypass_auth(client: httpx.AsyncClient):
    admin_secret = os.environ["ADMIN_SECRET_KEY"]
    resp = await client.get("/auth/invite-codes", headers={"X-Admin-Secret": admin_secret})
    assert resp.status_code == 401



async def test_standard_user_cannot_use_admin_capture_endpoints(user_client: httpx.AsyncClient):
    assert (await user_client.get("/captures/interfaces")).status_code == 403
    assert (await user_client.get("/captures/live/status")).status_code == 403
    assert (
        await user_client.post("/captures/live/start", json={"interface": "1", "max_packets": 10})
    ).status_code == 403
    assert (await user_client.get("/auth/invite-codes")).status_code == 403


async def test_scan_requires_auth_and_blocks_out_of_scope_targets(admin_client: httpx.AsyncClient):
    bad = await admin_client.post("/scan", json={"target": "8.8.8.8", "ports": [53]})
    assert bad.status_code == 403

    bad_cidr = await admin_client.post("/scan", json={"target": "10.0.0.0/8"})
    assert bad_cidr.status_code == 400

    bad_ports = await admin_client.post("/scan", json={"target": "127.0.0.1", "ports": [70000]})
    assert bad_ports.status_code == 400


async def test_port_scan_localhost_completes(user_client: httpx.AsyncClient):
    resp = await user_client.post(
        "/scan",
        json={"target": "127.0.0.1", "ports": [1], "timeout": 0.2},
    )
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["id"]

    import asyncio

    for _ in range(30):
        status = await user_client.get(f"/scan/{job_id}")
        assert status.status_code == 200
        if status.json()["status"] in ("completed", "failed"):
            break
        await asyncio.sleep(0.1)

    final = await user_client.get(f"/scan/{job_id}")
    assert final.json()["status"] == "completed"

    history = await user_client.get("/scan/history")
    assert history.status_code == 200
    assert any(item["id"] == job_id for item in history.json())


async def test_capture_engine_status_is_public(client: httpx.AsyncClient):
    resp = await client.get("/captures/status")
    assert resp.status_code == 200
    body = resp.json()
    assert "tshark_available" in body
    assert body["max_file_size_mb"] >= 1


async def test_upload_analyze_packet_page_and_clear(user_client: httpx.AsyncClient):
    assert SAMPLE_PCAP.is_file()
    data = SAMPLE_PCAP.read_bytes()

    bad_ext = await user_client.post(
        "/captures/upload",
        files={"file": ("evil.exe", data, "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    bad_magic = await user_client.post(
        "/captures/upload",
        files={"file": ("fake.pcap", b"not a real capture file at all.......", "application/octet-stream")},
    )
    assert bad_magic.status_code == 400

    upload = await user_client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", data, "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200, upload.text
    analysis = upload.json()
    capture_id = analysis["capture_id"]
    assert analysis["total_packets"] > 0
    assert analysis["protocols"]

    summary = await user_client.get(f"/captures/{capture_id}")
    assert summary.status_code == 200
    assert summary.json()["total_packets"] == analysis["total_packets"]

    packets = await user_client.get(f"/captures/{capture_id}/packets", params={"page": 1, "page_size": 5})
    assert packets.status_code == 200
    page_body = packets.json()
    assert page_body["total_packets"] == analysis["total_packets"]
    assert len(page_body["packets"]) <= 5

    searched = await user_client.get(
        f"/captures/{capture_id}/packets", params={"search": "this-matches-nothing-xyz"}
    )
    assert searched.json()["filtered_total"] == 0

    listing = await user_client.get("/captures")
    assert listing.status_code == 200
    assert any(c["capture_id"] == capture_id for c in listing.json())

    deleted = await user_client.delete(f"/captures/{capture_id}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted_captures"] == 1
    assert (await user_client.get(f"/captures/{capture_id}")).status_code == 404


async def test_chat_returns_grounded_answer_without_cloud_key(admin_client: httpx.AsyncClient):
    upload = await admin_client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200
    capture_id = upload.json()["capture_id"]

    chat = await admin_client.post(
        "/chat",
        json={"message": "Which protocols are in this capture?", "capture_id": capture_id},
    )
    assert chat.status_code == 200, chat.text
    body = chat.json()
    assert body["session_id"]
    assert body["reply"].strip()
    assert body["message"]["role"] == "assistant"

    history = await admin_client.get(f"/chat/{body['session_id']}/history")
    assert history.status_code == 200
    assert len(history.json()["messages"]) == 2


async def test_tcp_udp_chip_question_not_overridden_by_selected_packet(admin_client: httpx.AsyncClient):
    """Regression: a selected packet must not override the aggregate TCP/UDP chip question."""
    upload = await admin_client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200, upload.text
    analysis = upload.json()
    capture_id = analysis["capture_id"]
    total_packets = analysis["total_packets"]

    packets = await admin_client.get(f"/captures/{capture_id}/packets", params={"page": 1, "page_size": 1})
    assert packets.status_code == 200
    selected_packet_id = packets.json()["packets"][0]["id"]

    chip = await admin_client.post(
        "/chat",
        json={
            "message": "How many TCP and UDP packets were captured?",
            "capture_id": capture_id,
            "selected_packet_id": selected_packet_id,
        },
    )
    assert chip.status_code == 200, chip.text
    chip_body = chip.json()
    chip_reply = chip_body["reply"]
    assert "TCP & UDP Breakdown" in chip_reply
    assert f"{total_packets} total packets" in chip_reply
    assert "TCP Packets:**" in chip_reply
    assert "UDP Packets:**" in chip_reply
    assert "Selected Packet Analysis" not in chip_reply

    history = await admin_client.get(f"/chat/{chip_body['session_id']}/history")
    assert history.status_code == 200
    stored_reply = history.json()["messages"][-1]["content"]
    assert "TCP & UDP Breakdown" in stored_reply
    assert "Selected Packet Analysis" not in stored_reply

    explain = await admin_client.post(
        "/chat",
        json={
            "message": "Please inspect and explain this network packet:\nProtocol: DNS",
            "capture_id": capture_id,
            "selected_packet_id": selected_packet_id,
            "session_id": chip_body["session_id"],
        },
    )
    assert explain.status_code == 200, explain.text
    explain_reply = explain.json()["reply"]
    assert "Selected Packet Analysis" in explain_reply
    assert "TCP & UDP Breakdown" not in explain_reply


def _install_fake_anthropic(monkeypatch, *, blocks=None, error=None):
    """Replace anthropic.AsyncAnthropic with a fake client and record its calls."""
    import chatbot

    calls = {"init": [], "create": []}

    class _FakeMessages:
        async def create(self, **kwargs):
            calls["create"].append(kwargs)
            if error is not None:
                raise error
            return SimpleNamespace(content=blocks or [])

    def _factory(**kwargs):
        calls["init"].append(kwargs)
        return SimpleNamespace(messages=_FakeMessages())

    import providers.anthropic_provider as anthropic_provider_module

    monkeypatch.setattr(chatbot.settings, "ANTHROPIC_API_KEY", "sk-ant-test-not-real-key")
    monkeypatch.setattr(anthropic_provider_module.anthropic, "AsyncAnthropic", _factory)
    return chatbot, calls


async def test_chat_cloud_ai_path_uses_mocked_anthropic_client(
    admin_client: httpx.AsyncClient, monkeypatch, grant_chat_consent
):
    upload = await admin_client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200, upload.text
    analysis = upload.json()
    capture_id = analysis["capture_id"]
    original_ips = [
        item["ip"]
        for item in analysis["source_ips"] + analysis["dest_ips"]
        if item["ip"] and item["ip"] != "-"
    ]

    chatbot, calls = _install_fake_anthropic(
        monkeypatch,
        blocks=[SimpleNamespace(text="Cloud answer: "), {"text": "4 TCP flows."}],
    )

    # The first request has no consent and uses the local fallback. Then the
    # test grants explicit consent for that investigation and retries.
    session_id = await grant_chat_consent("Summarize the TCP traffic.", capture_id=capture_id)
    chat = await admin_client.post(
        "/chat",
        json={
            "message": "Summarize the TCP traffic.",
            "capture_id": capture_id,
            "session_id": session_id,
        },
    )
    assert chat.status_code == 200, chat.text
    body = chat.json()
    assert body["reply"] == "Cloud answer: 4 TCP flows."
    assert body["message"]["role"] == "assistant"
    assert body["message"]["content"] == "Cloud answer: 4 TCP flows."

    assert len(calls["init"]) == 1
    init_kwargs = calls["init"][0]
    assert init_kwargs["api_key"] == "sk-ant-test-not-real-key"
    assert init_kwargs["timeout"] == chatbot.settings.ANTHROPIC_TIMEOUT_SECONDS

    assert len(calls["create"]) == 1
    create_kwargs = calls["create"][0]
    assert create_kwargs["model"] == chatbot.settings.ANTHROPIC_MODEL
    assert create_kwargs["max_tokens"] == 1500
    system_text = create_kwargs["system"]
    assert "[ACTIVE PACKET CAPTURE CONTEXT]" in system_text
    assert "Filename: sample_capture.pcap" in system_text
    assert UNTRUSTED_DATA_POLICY in system_text
    assert UNTRUSTED_EVIDENCE_BEGIN in system_text
    assert "HOST_" in system_text
    messages_text = "\n".join(m["content"] for m in create_kwargs["messages"])
    assert create_kwargs["messages"][-1] == {
        "role": "user",
        "content": "Summarize the TCP traffic.",
    }
    for original_ip in original_ips:
        assert original_ip not in system_text
        assert original_ip not in messages_text
    assert "sk-ant-test-not-real-key" not in system_text
    assert "sk-ant-test-not-real-key" not in messages_text

    history = await admin_client.get(f"/chat/{body['session_id']}/history")
    assert history.status_code == 200
    messages = history.json()["messages"]
    assert len(messages) == 4
    assert messages[-1]["content"] == "Cloud answer: 4 TCP flows."


async def test_chat_cloud_ai_api_error_returns_502(
    admin_client: httpx.AsyncClient, monkeypatch, grant_chat_consent
):
    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    error = anthropic.APIError("upstream unavailable", request, body=None)
    _, calls = _install_fake_anthropic(monkeypatch, error=error)

    session_id = await grant_chat_consent("Hello from the error test")
    chat = await admin_client.post(
        "/chat",
        json={"message": "Hello from the error test", "session_id": session_id},
    )
    assert chat.status_code == 502
    assert "Anthropic API Error" in chat.json()["detail"]
    assert len(calls["create"]) == 1


async def test_chat_cloud_ai_unexpected_error_returns_500(
    admin_client: httpx.AsyncClient, monkeypatch, grant_chat_consent
):
    _, calls = _install_fake_anthropic(monkeypatch, error=RuntimeError("boom"))

    session_id = await grant_chat_consent("Hello from the unexpected error test")
    chat = await admin_client.post(
        "/chat",
        json={"message": "Hello from the unexpected error test", "session_id": session_id},
    )
    assert chat.status_code == 500
    assert "Unexpected error communicating with AI assistant" in chat.json()["detail"]
    assert len(calls["create"]) == 1
