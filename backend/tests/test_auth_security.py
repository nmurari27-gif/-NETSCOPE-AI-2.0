"""Security tests for invitation-based registration in NETSCOPE AI 2.0."""
import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _create_invite(client: httpx.AsyncClient, is_admin: bool = False, expires_in_days: int = None) -> str:
    """Create an invite code and return it."""
    payload = {"is_admin": is_admin}
    if expires_in_days is not None:
        payload["expires_in_days"] = expires_in_days
    resp = await client.post("/auth/invite-codes", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()["code"]


# ---------------------------------------------------------------------------
# Invitation validation tests
# ---------------------------------------------------------------------------

async def test_valid_invitation(client: httpx.AsyncClient, admin_client: httpx.AsyncClient):
    """A valid invitation code allows successful registration."""
    code = await _create_invite(admin_client, is_admin=False, expires_in_days=7)
    resp = await client.post(
        "/auth/signup",
        json={"email": "validinv@test.com", "password": "Passw0rd123", "invite_code": code},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["email"] == "validinv@test.com"
    assert data["is_admin"] is False


async def test_invalid_invitation(client: httpx.AsyncClient):
    """A non-existent invitation code is rejected."""
    resp = await client.post(
        "/auth/signup",
        json={"email": "invalidinv@test.com", "password": "Passw0rd123", "invite_code": "NETSCOPE-NONEXISTENT"},
    )
    assert resp.status_code == 400


async def test_consumed_invitation(client: httpx.AsyncClient, admin_client: httpx.AsyncClient):
    """A previously consumed invitation code is rejected."""
    code = await _create_invite(admin_client, is_admin=False, expires_in_days=7)
    # First use
    first = await client.post(
        "/auth/signup",
        json={"email": "firstuse@test.com", "password": "Passw0rd123", "invite_code": code},
    )
    assert first.status_code == 201
    # Second use
    second = await client.post(
        "/auth/signup",
        json={"email": "seconduse@test.com", "password": "Passw0rd123", "invite_code": code},
    )
    assert second.status_code == 400
    assert "consumed" in second.json()["detail"].lower() or "expired" in second.json()["detail"].lower()


async def test_regular_user_invitation(client: httpx.AsyncClient, admin_client: httpx.AsyncClient):
    """A regular (non-admin) invitation creates a non-admin user."""
    code = await _create_invite(admin_client, is_admin=False, expires_in_days=7)
    resp = await client.post(
        "/auth/signup",
        json={"email": "regularinv@test.com", "password": "Passw0rd123", "invite_code": code},
    )
    assert resp.status_code == 201
    assert resp.json()["is_admin"] is False


async def test_admin_invitation(client: httpx.AsyncClient, admin_client: httpx.AsyncClient):
    """An admin invitation creates an admin user."""
    code = await _create_invite(admin_client, is_admin=True, expires_in_days=7)
    resp = await client.post(
        "/auth/signup",
        json={"email": "admininv@test.com", "password": "Passw0rd123", "invite_code": code},
    )
    assert resp.status_code == 201
    assert resp.json()["is_admin"] is True


async def test_invitation_expiration_boundary(client: httpx.AsyncClient, admin_client: httpx.AsyncClient):
    """An invitation at the expiration boundary is handled correctly."""
    # Create an invite with 1 day expiry - should still be valid
    code = await _create_invite(admin_client, is_admin=False, expires_in_days=1)
    resp = await client.post(
        "/auth/signup",
        json={"email": "boundaryinv@test.com", "password": "Passw0rd123", "invite_code": code},
    )
    assert resp.status_code == 201


# ---------------------------------------------------------------------------
# Concurrent registration test
# ---------------------------------------------------------------------------

async def test_concurrent_registration_same_invite(admin_client: httpx.AsyncClient):
    """Two concurrent registrations with the same invite: exactly one succeeds."""
    code = await _create_invite(admin_client, is_admin=False, expires_in_days=7)

    # Fire two requests concurrently using the same client
    # (signup is a public endpoint, auth header doesn't matter)
    results = await asyncio.gather(
        admin_client.post(
            "/auth/signup",
            json={"email": "concurrent1@test.com", "password": "Passw0rd123", "invite_code": code},
        ),
        admin_client.post(
            "/auth/signup",
            json={"email": "concurrent2@test.com", "password": "Passw0rd123", "invite_code": code},
        ),
        return_exceptions=True,
    )

    statuses = []
    for r in results:
        if isinstance(r, Exception):
            statuses.append(("exception", str(r)))
        else:
            statuses.append((r.status_code, r.text))

    success_count = sum(1 for s, _ in statuses if s == 201)
    fail_count = sum(1 for s, _ in statuses if s == 400)
    assert success_count == 1, f"Expected 1 success, got {success_count}: {statuses}"
    assert fail_count == 1, f"Expected 1 failure, got {fail_count}: {statuses}"


# ---------------------------------------------------------------------------
# Authentication tests
# ---------------------------------------------------------------------------

async def test_login_requires_email_and_password(client: httpx.AsyncClient):
    """Login endpoint requires email and password."""
    # Missing password
    resp = await client.post("/auth/login", json={"email": "test@test.com"})
    assert resp.status_code == 422
    # Missing email
    resp = await client.post("/auth/login", json={"password": "Passw0rd123"})
    assert resp.status_code == 422


async def test_signup_requires_email_password_invite(client: httpx.AsyncClient):
    """Signup endpoint requires email, password and invitation code."""
    # Missing invite_code
    resp = await client.post(
        "/auth/signup",
        json={"email": "test@test.com", "password": "Passw0rd123"},
    )
    assert resp.status_code == 422
    # Missing password
    resp = await client.post(
        "/auth/signup",
        json={"email": "test@test.com", "invite_code": "NETSCOPE-XXXX"},
    )
    assert resp.status_code == 422
    # Missing email
    resp = await client.post(
        "/auth/signup",
        json={"password": "Passw0rd123", "invite_code": "NETSCOPE-XXXX"},
    )
    assert resp.status_code == 422


async def test_regular_user_cannot_access_admin_endpoints(user_client: httpx.AsyncClient):
    """Regular users get 403 on admin-only endpoints."""
    assert (await user_client.get("/auth/invite-codes")).status_code == 403
    assert (await user_client.post("/auth/invite-codes", json={"is_admin": False})).status_code == 403


async def test_admin_login_and_invite_generation(admin_client: httpx.AsyncClient):
    """Admin can log in and generate invite codes."""
    me = await admin_client.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["is_admin"] is True

    inv = await admin_client.post("/auth/invite-codes", json={"is_admin": False, "expires_in_days": 7})
    assert inv.status_code == 201
    assert inv.json()["code"].startswith("NETSCOPE-")
    assert inv.json()["is_used"] is False
    assert inv.json()["is_admin"] is False