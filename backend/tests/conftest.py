import os
import secrets
import sys
from pathlib import Path

import httpx
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Test configuration must be set before the app modules are imported.
ADMIN_INVITE = "NETSCOPE-" + secrets.token_hex(8).upper()
JWT_SECRET = secrets.token_hex(32)
ADMIN_SECRET = secrets.token_hex(32)
TEST_DB_FILE = BACKEND_DIR / "test_netscope.db"
TEST_USAGE_DB_FILE = BACKEND_DIR / "test_netscope_usage.db"

os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./test_netscope.db"
os.environ["JWT_SECRET"] = JWT_SECRET
os.environ["ADMIN_SECRET_KEY"] = ADMIN_SECRET
os.environ["INITIAL_ADMIN_INVITE_CODE"] = ADMIN_INVITE
os.environ["CORS_ORIGINS"] = "http://127.0.0.1:5173"
os.environ["LOGIN_RATE_LIMIT"] = "1000/1minute"
os.environ["SIGNUP_RATE_LIMIT"] = "1000/1minute"
os.environ["CHAT_RATE_LIMIT"] = "1000/1minute"
os.environ["SCAN_RATE_LIMIT"] = "1000/1minute"
os.environ["CAPTURE_RATE_LIMIT"] = "1000/1minute"
os.environ["INVESTIGATION_RATE_LIMIT"] = "1000/1minute"
os.environ["ANTHROPIC_API_KEY"] = ""
os.environ["SCAN_ALLOWED_CIDRS"] = "127.0.0.1/32,::1/128"
# Keep test state out of the normal development database.
os.environ["TSHARK_PATH"] = ""

for _test_db_file in (TEST_DB_FILE, TEST_USAGE_DB_FILE):
    if _test_db_file.exists():
        try:
            _test_db_file.unlink()
        except PermissionError:
            pass


@pytest.fixture(scope="session")
async def initialized_app():
    from database import init_db
    from main import app

    await init_db()
    yield app


@pytest.fixture()
async def client(initialized_app):
    transport = httpx.ASGITransport(app=initialized_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c


async def _signup_and_login(
    c: httpx.AsyncClient, email: str, invite_code: str, password: str = "Passw0rd123"
) -> str:
    resp = await c.post(
        "/auth/signup",
        json={"email": email, "password": password, "invite_code": invite_code},
    )
    assert resp.status_code == 201, resp.text
    login = await c.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return login.json()["access_token"]


@pytest.fixture(scope="session")
async def tokens(initialized_app):
    transport = httpx.ASGITransport(app=initialized_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        admin_token = await _signup_and_login(c, "admin@netscope.test", ADMIN_INVITE)
        c.headers["Authorization"] = f"Bearer {admin_token}"
        inv = await c.post("/auth/invite-codes", json={"is_admin": False, "expires_in_days": 1})
        assert inv.status_code == 201, inv.text
        user_token = await _signup_and_login(c, "analyst@netscope.test", inv.json()["code"])
        c.headers.pop("Authorization", None)
    return {"admin": admin_token, "user": user_token}


@pytest.fixture()
async def admin_client(client: httpx.AsyncClient, tokens):
    client.headers["Authorization"] = f"Bearer {tokens['admin']}"
    return client


@pytest.fixture()
async def user_client(client: httpx.AsyncClient, tokens):
    client.headers["Authorization"] = f"Bearer {tokens['user']}"
    return client


@pytest.fixture()
def cloud_consent(monkeypatch):
    """Enable the cloud evidence master switch and return the consent manager."""
    import chatbot
    from consent import cloud_consent_manager

    monkeypatch.setattr(chatbot.settings, "CLOUD_EVIDENCE_TRANSMISSION_ENABLED", True)
    return cloud_consent_manager


@pytest.fixture()
def grant_chat_consent(admin_client, cloud_consent):
    """Create a chat session, then grant explicit consent for that investigation."""

    async def _grant(message: str, capture_id=None, provider: str = "anthropic") -> str:
        payload = {"message": message}
        if capture_id:
            payload["capture_id"] = capture_id
        seed = await admin_client.post("/chat", json=payload)
        assert seed.status_code == 200, seed.text
        session_id = seed.json()["session_id"]
        cloud_consent.grant(session_id, provider)
        return session_id

    return _grant


@pytest.fixture(autouse=True)
def reset_gemini_usage_limiter():
    """Keep installation-level Gemini request accounting isolated per test."""
    try:
        from usage import gemini_usage_limiter
    except ImportError:
        yield
        return
    gemini_usage_limiter.reset()
    yield
    gemini_usage_limiter.reset()
