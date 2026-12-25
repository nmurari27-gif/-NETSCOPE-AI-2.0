"""IDOR evidence tests for multi-user isolation in NETSCOPE AI 2.0."""
import httpx
import pytest
import secrets
import time

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Re-implement _signup_and_login locally to avoid import issues
async def _signup_and_login(c, email, invite_code, password="Passw0rd123"):
    resp = await c.post("/auth/signup", json={"email": email, "password": password, "invite_code": invite_code})
    assert resp.status_code == 201, resp.text
    login = await c.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return login.json()["access_token"]


async def _make_user(client, admin_client, email):
    """Create a regular user and return (token, invite_code)."""
    inv = await admin_client.post("/auth/invite-codes", json={"is_admin": False, "expires_in_days": 7})
    assert inv.status_code == 201, inv.text
    code = inv.json()["code"]
    token = await _signup_and_login(client, email, code)
    return token, code


@pytest.fixture(scope="function")
async def two_users(initialized_app, tokens):
    """Create two isolated regular users and return their clients/tokens."""
    transport = httpx.ASGITransport(app=initialized_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as admin_c:
        admin_c.headers["Authorization"] = f"Bearer {tokens['admin']}"
        # User A
        suffix = secrets.token_hex(4)
        email_a = f"usera_{suffix}@idor.test"
        email_b = f"userb_{suffix}@idor.test"
        inv_a = await admin_c.post("/auth/invite-codes", json={"is_admin": False, "expires_in_days": 7})
        assert inv_a.status_code == 201
        code_a = inv_a.json()["code"]
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c_a:
            token_a = await _signup_and_login(c_a, email_a, code_a)
            # User B
            inv_b = await admin_c.post("/auth/invite-codes", json={"is_admin": False, "expires_in_days": 7})
            assert inv_b.status_code == 201
            code_b = inv_b.json()["code"]
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c_b:
                token_b = await _signup_and_login(c_b, email_b, code_b)
                yield {
                    "admin_token": tokens["admin"],
                    "user_a_token": token_a,
                    "user_b_token": token_b,
                    "admin_client": admin_c,
                    "client_a": c_a,
                    "client_b": c_b,
                    "transport": transport,
                }


# ---------------------------------------------------------------------------
# Helper to set auth header
# ---------------------------------------------------------------------------
def _auth(client, token):
    client.headers["Authorization"] = f"Bearer {token}"
    return client


# ---------------------------------------------------------------------------
# IDOR: Captures
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_idor_capture_list_isolation(two_users):
    """User B cannot see User A's captures in list."""
    d = two_users
    ca = d["client_a"]
    cb = d["client_b"]
    _auth(ca, d["user_a_token"])
    _auth(cb, d["user_b_token"])

    # User A uploads a capture (use sample endpoint)
    resp = await ca.post("/captures/sample")
    assert resp.status_code == 200, resp.text
    capture_id = resp.json()["capture_id"]

    # User B lists captures - should not include A's capture
    list_b = await cb.get("/captures")
    assert list_b.status_code == 200
    ids_b = [c["capture_id"] for c in list_b.json()]
    assert capture_id not in ids_b, "User B can see User A's capture in list"

    # User B tries to get A's capture detail -> 403
    detail_b = await cb.get(f"/captures/{capture_id}")
    assert detail_b.status_code == 403, f"Expected 403, got {detail_b.status_code}"

    # User B tries to get A's capture packets -> 403
    pkts_b = await cb.get(f"/captures/{capture_id}/packets")
    assert pkts_b.status_code == 403, f"Expected 403, got {pkts_b.status_code}"

    # User B tries to delete A's capture -> 403
    del_b = await cb.delete(f"/captures/{capture_id}")
    assert del_b.status_code == 403, f"Expected 403, got {del_b.status_code}"

    # Verify A's capture still exists
    detail_a = await ca.get(f"/captures/{capture_id}")
    assert detail_a.status_code == 200


# ---------------------------------------------------------------------------
# IDOR: Scans
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_idor_scan_isolation(two_users):
    """User B cannot access User A's scans."""
    d = two_users
    ca = d["client_a"]
    cb = d["client_b"]
    _auth(ca, d["user_a_token"])
    _auth(cb, d["user_b_token"])

    # User A creates a scan
    resp = await ca.post("/scan", json={"target": "127.0.0.1"})
    assert resp.status_code == 202, resp.text
    scan_id = resp.json()["id"]

    # User B lists scan history - should not include A's scan
    hist_b = await cb.get("/scan/history")
    assert hist_b.status_code == 200
    ids_b = [s["id"] for s in hist_b.json()]
    assert scan_id not in ids_b, "User B can see User A's scan in history"

    # User B tries to get A's scan detail -> 403
    detail_b = await cb.get(f"/scan/{scan_id}")
    assert detail_b.status_code == 403, f"Expected 403, got {detail_b.status_code}"


# ---------------------------------------------------------------------------
# IDOR: Investigations
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_idor_investigation_isolation(two_users):
    """User B cannot access User A's investigations."""
    d = two_users
    ca = d["client_a"]
    cb = d["client_b"]
    _auth(ca, d["user_a_token"])
    _auth(cb, d["user_b_token"])

    # User A uploads a capture and creates an investigation
    cap_resp = await ca.post("/captures/sample")
    assert cap_resp.status_code == 200
    capture_id = cap_resp.json()["capture_id"]

    inv_resp = await ca.post("/investigations", json={"capture_id": capture_id, "title": "A's investigation"})
    assert inv_resp.status_code == 201, inv_resp.text
    inv_id = inv_resp.json()["id"]

    # User B lists investigations - should not include A's
    list_b = await cb.get("/investigations")
    assert list_b.status_code == 200
    ids_b = [i["id"] for i in list_b.json()]
    assert inv_id not in ids_b, "User B can see User A's investigation in list"

    # User B tries to get A's investigation detail -> 403
    detail_b = await cb.get(f"/investigations/{inv_id}")
    assert detail_b.status_code == 403, f"Expected 403, got {detail_b.status_code}"

    # User B tries to get A's investigation evidence -> 403
    ev_b = await cb.get(f"/investigations/{inv_id}/evidence")
    assert ev_b.status_code == 403, f"Expected 403, got {ev_b.status_code}"

    # User B tries to get A's investigation package -> 403
    pkg_b = await cb.get(f"/investigations/{inv_id}/package")
    assert pkg_b.status_code == 403, f"Expected 403, got {pkg_b.status_code}"

    # User B tries to create investigation using A's capture -> 403
    cross_inv = await cb.post("/investigations", json={"capture_id": capture_id})
    assert cross_inv.status_code == 403, f"Expected 403, got {cross_inv.status_code}"

    # User B tries to access AI runs for A's investigation -> 403
    runs_b = await cb.get(f"/investigations/{inv_id}/ai/runs")
    assert runs_b.status_code == 403, f"Expected 403, got {runs_b.status_code}"

    # User B tries AI preview on A's investigation -> 403
    preview_b = await cb.post(f"/investigations/{inv_id}/ai/preview")
    assert preview_b.status_code in (403, 404, 409, 503), f"Expected 403/404/409/503, got {preview_b.status_code}"

    # User B tries AI analyze on A's investigation -> 403
    analyze_b = await cb.post(f"/investigations/{inv_id}/ai/analyze", json={})
    assert analyze_b.status_code in (403, 404, 409, 503), f"Expected 403/404/409/503, got {analyze_b.status_code}"

    # User B tries AI consent on A's investigation -> 403
    consent_b = await cb.post(f"/investigations/{inv_id}/ai/consent", json={"approve": True, "preview_digest": "x" * 32})
    assert consent_b.status_code in (403, 404, 409, 503), f"Expected 403/404/409/503, got {consent_b.status_code}"


# ---------------------------------------------------------------------------
# IDOR: Chat sessions
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_idor_chat_session_isolation(two_users):
    """User B cannot access User A's chat sessions."""
    d = two_users
    ca = d["client_a"]
    cb = d["client_b"]
    _auth(ca, d["user_a_token"])
    _auth(cb, d["user_b_token"])

    # User A creates a chat session
    resp = await ca.post("/chat", json={"message": "Hello from user A"})
    assert resp.status_code == 200, resp.text
    session_id = resp.json()["session_id"]

    # User B lists chat sessions - should not include A's
    list_b = await cb.get("/chat/sessions")
    assert list_b.status_code == 200
    ids_b = [s["id"] for s in list_b.json()]
    assert session_id not in ids_b, "User B can see User A's chat session in list"

    # User B tries to get A's chat history -> 403
    hist_b = await cb.get(f"/chat/{session_id}/history")
    assert hist_b.status_code == 403, f"Expected 403, got {hist_b.status_code}"

    # User B tries cloud preview with A's session -> 403
    preview_b = await cb.post("/chat/cloud/preview", json={"session_id": session_id, "message": "test"})
    assert preview_b.status_code in (403, 404, 409, 503), f"Expected 403/404/409/503, got {preview_b.status_code}"

    # User B tries cloud consent with A's session -> 403
    consent_b = await cb.post("/chat/cloud/consent", json={"session_id": session_id, "approve": True, "preview_digest": "x" * 32})
    assert consent_b.status_code in (403, 404, 409, 503), f"Expected 403/404/409/503, got {consent_b.status_code}"

    # User B tries to send message in A's session -> 403
    msg_b = await cb.post("/chat", json={"session_id": session_id, "message": "injected"})
    assert msg_b.status_code == 403, f"Expected 403, got {msg_b.status_code}"


# ---------------------------------------------------------------------------
# IDOR: Chat selected_packet_id / capture_id cross-user
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_idor_chat_capture_reference(two_users):
    """User B cannot reference User A's capture in chat."""
    d = two_users
    ca = d["client_a"]
    cb = d["client_b"]
    _auth(ca, d["user_a_token"])
    _auth(cb, d["user_b_token"])

    # User A uploads a capture
    cap_resp = await ca.post("/captures/sample")
    assert cap_resp.status_code == 200
    capture_id = cap_resp.json()["capture_id"]

    # User B tries to reference A's capture in chat -> 403
    chat_b = await cb.post("/chat", json={"message": "test", "capture_id": capture_id})
    assert chat_b.status_code == 403, f"Expected 403, got {chat_b.status_code}"

    # User B tries cloud preview referencing A's capture -> 403
    preview_b = await cb.post("/chat/cloud/preview", json={"message": "test", "capture_id": capture_id})
    assert preview_b.status_code in (403, 404, 409, 503), f"Expected 403/404/409/503, got {preview_b.status_code}"


@pytest.mark.asyncio
async def test_idor_anonymous_rejected(initialized_app):
    """Anonymous users get 401 on all protected endpoints."""
    transport = httpx.ASGITransport(app=initialized_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        endpoints = [
            ("GET", "/captures"),
            ("GET", "/scan/history"),
            ("GET", "/investigations"),
            ("GET", "/chat/sessions"),
            ("GET", "/auth/me"),
        ]
        for method, path in endpoints:
            if method == "GET":
                resp = await c.get(path)
            else:
                resp = await c.post(path, json={})
            assert resp.status_code in (401, 403), f"{method} {path}: expected 401/403, got {resp.status_code}"