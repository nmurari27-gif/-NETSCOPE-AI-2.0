"""Phase 2B.3 persistent Gemini quota accounting tests."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from providers.errors import ProviderQuotaError, ProviderRateLimitError
from usage import GeminiUsageLimiter, resolve_usage_db_path, utc_day_start


def _limiter(db_path, clock):
    return GeminiUsageLimiter(clock=lambda: clock["now"], db_path=str(db_path))


def test_installed_limiter_uses_sqlite_persistence():
    from usage import gemini_usage_limiter

    assert gemini_usage_limiter.persistent is True


def test_usage_survives_limiter_restart(tmp_path):
    db = tmp_path / "usage.db"
    clock = {"now": 1_700_000_000.0}

    first = _limiter(db, clock)
    first.acquire(requests_per_minute=2, requests_per_day=18)
    first.acquire(requests_per_minute=2, requests_per_day=18)

    restarted = _limiter(db, clock)
    snapshot = restarted.snapshot(2, 18)
    assert snapshot["requests_last_minute"] == 2
    assert snapshot["requests_today"] == 2

    with pytest.raises(ProviderRateLimitError):
        restarted.acquire(requests_per_minute=2, requests_per_day=18)
    assert _limiter(db, clock).snapshot(2, 18)["requests_today"] == 2


def test_rolling_minute_window_survives_restart(tmp_path):
    db = tmp_path / "usage.db"
    clock = {"now": 1_700_000_000.0}

    _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=10)

    clock["now"] += 59.0
    with pytest.raises(ProviderRateLimitError) as caught:
        _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=10)
    assert caught.value.retry_after_seconds >= 1

    clock["now"] += 1.0
    _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=10)
    snapshot = _limiter(db, clock).snapshot(1, 10)
    assert snapshot["requests_last_minute"] == 1
    assert snapshot["requests_today"] == 2


def test_utc_daily_window_survives_restart_and_resets_at_midnight(tmp_path):
    db = tmp_path / "usage.db"
    day_start = utc_day_start(1_700_000_000.0)
    clock = {"now": day_start + 3_600.0}

    _limiter(db, clock).acquire(requests_per_minute=10, requests_per_day=2)
    clock["now"] = day_start + 7_200.0
    _limiter(db, clock).acquire(requests_per_minute=10, requests_per_day=2)

    clock["now"] = day_start + 7_300.0
    with pytest.raises(ProviderQuotaError) as caught:
        _limiter(db, clock).acquire(requests_per_minute=10, requests_per_day=2)
    assert caught.value.retry_after_seconds >= 1
    assert _limiter(db, clock).snapshot(10, 2)["requests_today"] == 2

    clock["now"] = day_start + 86_400.0 + 1.0
    _limiter(db, clock).acquire(requests_per_minute=10, requests_per_day=2)
    snapshot = _limiter(db, clock).snapshot(10, 2)
    assert snapshot["requests_today"] == 1
    assert snapshot["requests_last_minute"] == 1


def test_blocked_requests_are_not_counted_and_do_not_duplicate(tmp_path):
    db = tmp_path / "usage.db"
    clock = {"now": 1_700_000_000.0}
    _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=2)

    for _ in range(3):
        with pytest.raises(ProviderRateLimitError):
            _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=2)
    assert _limiter(db, clock).snapshot(1, 2)["requests_today"] == 1

    clock["now"] += 61.0
    _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=2)
    # The daily limit is checked first once it is reached.
    for _ in range(3):
        with pytest.raises(ProviderQuotaError):
            _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=2)

    clock["now"] += 61.0
    with pytest.raises(ProviderQuotaError):
        _limiter(db, clock).acquire(requests_per_minute=1, requests_per_day=2)
    snapshot = _limiter(db, clock).snapshot(1, 2)
    assert snapshot["requests_today"] == 2
    assert snapshot["requests_last_minute"] == 0


def test_concurrent_acquires_are_atomic_across_limiter_instances(tmp_path):
    db = tmp_path / "usage.db"
    clock = {"now": 1_700_000_000.0}
    _limiter(db, clock).snapshot(3, 10)  # ensure the schema exists first

    def attempt(_):
        try:
            _limiter(db, clock).acquire(requests_per_minute=3, requests_per_day=10)
            return "accepted"
        except ProviderRateLimitError:
            return "rate_limited"
        except ProviderQuotaError:
            return "quota"

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, range(12)))

    assert results.count("accepted") == 3
    assert results.count("rate_limited") == 9
    snapshot = _limiter(db, clock).snapshot(3, 10)
    assert snapshot["requests_last_minute"] == 3
    assert snapshot["requests_today"] == 3


def test_existing_sqlite_records_are_preserved(tmp_path):
    db = tmp_path / "existing.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE existing_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT INTO existing_records (value) VALUES (?)", ("keep-me",))
    conn.commit()
    conn.close()

    clock = {"now": 1_700_000_000.0}
    limiter = _limiter(db, clock)
    limiter.acquire(requests_per_minute=4, requests_per_day=18)
    assert limiter.snapshot(4, 18)["requests_today"] == 1

    conn = sqlite3.connect(str(db))
    try:
        assert conn.execute("SELECT value FROM existing_records").fetchall() == [("keep-me",)]
        assert conn.execute("SELECT COUNT(*) FROM ai_usage_events").fetchone()[0] == 1
    finally:
        conn.close()


def test_resolve_usage_db_path_handles_relative_memory_and_non_sqlite():
    assert resolve_usage_db_path("sqlite+aiosqlite:///./netscope.db") == str(
        Path("netscope_usage.db")
    )
    assert resolve_usage_db_path("sqlite+aiosqlite:///:memory:") is None
    assert resolve_usage_db_path("postgresql+asyncpg://u:p@localhost/db") is None
