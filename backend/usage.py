"""Installation-level request accounting for cloud AI providers (Phase 2B.3).

The production limiter stores one timestamped row per accepted outbound
request in a dedicated local SQLite file next to the main NETSCOPE database
(default table ``ai_usage_events``). A separate file avoids lock conflicts with
the main application database transaction and leaves existing NETSCOPE records
untouched. An accepted request is inserted in the same ``BEGIN IMMEDIATE``
transaction that checks the rolling minute window and the current UTC day, so
blocked requests are never counted and concurrent requests cannot overrun the
limit. Rows contain no prompts, responses, credentials, or investigation
content.

A limiter built without ``db_path`` uses the original in-memory behaviour for
isolated unit tests. The installed limiter uses the SQLite usage file derived
from ``DATABASE_URL``. Google's own quota remains authoritative.
"""

from __future__ import annotations

import math
import os
import sqlite3
import time
from collections import deque
from pathlib import Path
from threading import Lock
from typing import Callable, Deque, Dict, Optional

from providers.errors import ProviderQuotaError, ProviderRateLimitError

_SECONDS_PER_DAY = 86_400.0
_MINUTE_WINDOW_SECONDS = 60.0
_PRUNE_RETENTION_DAYS = 7.0
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS ai_usage_events ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
    "provider VARCHAR(32) NOT NULL, "
    "requested_at FLOAT NOT NULL)"
)
_INDEX = (
    "CREATE INDEX IF NOT EXISTS ix_ai_usage_events_provider_requested_at "
    "ON ai_usage_events (provider, requested_at)"
)


def utc_day_start(now: float) -> float:
    """Return the Unix timestamp of 00:00 UTC for the day that contains ``now``."""
    return math.floor(now / _SECONDS_PER_DAY) * _SECONDS_PER_DAY


def resolve_usage_db_path(database_url: Optional[str] = None) -> Optional[str]:
    """Return the dedicated SQLite quota file path next to the main DB.

    Returns None for non-SQLite or in-memory databases (in-memory limiter fallback).
    """
    if database_url is None:
        try:
            from config import settings

            database_url = settings.DATABASE_URL
        except Exception:
            database_url = os.environ.get("DATABASE_URL", "")
    if not database_url or not str(database_url).startswith("sqlite"):
        return None
    if ":memory:" in str(database_url):
        return None
    try:
        from sqlalchemy.engine import make_url

        database = make_url(str(database_url)).database
    except Exception:
        return None
    if not database or database == ":memory:":
        return None
    main_path = Path(database)
    return str(main_path.with_name(f"{main_path.stem}_usage.db"))


class GeminiUsageLimiter:
    """Sliding-window request limiter with optional SQLite persistence."""

    def __init__(
        self,
        clock: Optional[Callable[[], float]] = None,
        db_path: Optional[str] = None,
        provider: str = "gemini",
    ) -> None:
        self._clock = clock or time.time
        self._lock = Lock()
        self._provider = provider
        self._db_path = db_path
        self._schema_ready = False
        # In-memory fallback state (only used when db_path is None).
        self._minute_events: Deque[float] = deque()
        self._day_key = ""
        self._day_count = 0

    @property
    def persistent(self) -> bool:
        return bool(self._db_path)

    # ------------------------------------------------------------------
    # SQLite mode
    # ------------------------------------------------------------------
    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        if self._schema_ready:
            return
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ai_usage_events'"
        ).fetchone()
        if exists is None:
            conn.execute(_SCHEMA)
            conn.execute(_INDEX)
        self._schema_ready = True

    def _acquire_persistent(self, now: float, requests_per_minute: int, requests_per_day: int) -> None:
        with self._lock:
            conn = self._open_connection()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                day_start = utc_day_start(now)

                # Keep a safety margin of old rows, but never prune anything that
                # can still count toward the current daily or rolling windows.
                prune_before = day_start - _PRUNE_RETENTION_DAYS * _SECONDS_PER_DAY
                conn.execute(
                    "DELETE FROM ai_usage_events WHERE provider = ? AND requested_at < ?",
                    (self._provider, prune_before),
                )

                day_count = conn.execute(
                    "SELECT COUNT(*) FROM ai_usage_events "
                    "WHERE provider = ? AND requested_at >= ?",
                    (self._provider, day_start),
                ).fetchone()[0]

                if requests_per_day > 0 and day_count >= requests_per_day:
                    conn.execute("ROLLBACK")
                    seconds_until_reset = day_start + _SECONDS_PER_DAY - now
                    raise ProviderQuotaError(
                        f"Gemini daily request limit reached ({requests_per_day} requests per day). "
                        "Local network analysis remains available.",
                        retry_after_seconds=max(1.0, float(math.ceil(seconds_until_reset))),
                    )

                minute_row = conn.execute(
                    "SELECT COUNT(*), MIN(requested_at) FROM ai_usage_events "
                    "WHERE provider = ? AND requested_at > ?",
                    (self._provider, now - _MINUTE_WINDOW_SECONDS),
                ).fetchone()
                minute_count = int(minute_row[0] or 0)
                if requests_per_minute > 0 and minute_count >= requests_per_minute:
                    oldest = minute_row[1]
                    conn.execute("ROLLBACK")
                    wait_seconds = (
                        _MINUTE_WINDOW_SECONDS - (now - float(oldest))
                        if oldest is not None
                        else _MINUTE_WINDOW_SECONDS
                    )
                    raise ProviderRateLimitError(
                        f"Gemini per-minute request limit reached ({requests_per_minute} requests per minute). "
                        "Local network analysis remains available.",
                        retry_after_seconds=max(1.0, float(math.ceil(wait_seconds))),
                    )

                conn.execute(
                    "INSERT INTO ai_usage_events (provider, requested_at) VALUES (?, ?)",
                    (self._provider, now),
                )
                conn.execute("COMMIT")
            except (ProviderQuotaError, ProviderRateLimitError):
                raise
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def _snapshot_persistent(self, now: float, requests_per_minute: int, requests_per_day: int) -> Dict[str, int]:
        with self._lock:
            conn = self._open_connection()
            try:
                self._ensure_schema(conn)
                day_start = utc_day_start(now)
                minute_count = conn.execute(
                    "SELECT COUNT(*) FROM ai_usage_events "
                    "WHERE provider = ? AND requested_at > ?",
                    (self._provider, now - _MINUTE_WINDOW_SECONDS),
                ).fetchone()[0]
                day_count = conn.execute(
                    "SELECT COUNT(*) FROM ai_usage_events "
                    "WHERE provider = ? AND requested_at >= ?",
                    (self._provider, day_start),
                ).fetchone()[0]
            finally:
                conn.close()
        return {
            "requests_last_minute": int(minute_count or 0),
            "requests_today": int(day_count or 0),
            "requests_per_minute": int(requests_per_minute),
            "requests_per_day": int(requests_per_day),
        }

    def _reset_persistent(self) -> None:
        with self._lock:
            conn = self._open_connection()
            try:
                self._ensure_schema(conn)
                conn.execute(
                    "DELETE FROM ai_usage_events WHERE provider = ?",
                    (self._provider,),
                )
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # In-memory mode
    # ------------------------------------------------------------------
    @staticmethod
    def _day_key_for(now: float) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(now))

    def _roll(self, now: float) -> None:
        day_key = self._day_key_for(now)
        if day_key != self._day_key:
            self._day_key = day_key
            self._day_count = 0
        while self._minute_events and now - self._minute_events[0] >= _MINUTE_WINDOW_SECONDS:
            self._minute_events.popleft()

    def _acquire_memory(self, now: float, requests_per_minute: int, requests_per_day: int) -> None:
        with self._lock:
            self._roll(now)
            if requests_per_day > 0 and self._day_count >= requests_per_day:
                day_start = utc_day_start(now)
                seconds_until_reset = day_start + _SECONDS_PER_DAY - now
                raise ProviderQuotaError(
                    f"Gemini daily request limit reached ({requests_per_day} requests per day). "
                    "Local network analysis remains available.",
                    retry_after_seconds=max(1.0, float(math.ceil(seconds_until_reset))),
                )
            if requests_per_minute > 0 and len(self._minute_events) >= requests_per_minute:
                wait_seconds = _MINUTE_WINDOW_SECONDS - (now - self._minute_events[0])
                raise ProviderRateLimitError(
                    f"Gemini per-minute request limit reached ({requests_per_minute} requests per minute). "
                    "Local network analysis remains available.",
                    retry_after_seconds=max(1.0, float(math.ceil(wait_seconds))),
                )
            self._minute_events.append(now)
            self._day_count += 1

    def _snapshot_memory(self, now: float, requests_per_minute: int, requests_per_day: int) -> Dict[str, int]:
        with self._lock:
            self._roll(now)
            return {
                "requests_last_minute": len(self._minute_events),
                "requests_today": self._day_count,
                "requests_per_minute": int(requests_per_minute),
                "requests_per_day": int(requests_per_day),
            }

    def _reset_memory(self) -> None:
        with self._lock:
            self._minute_events.clear()
            self._day_key = ""
            self._day_count = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def acquire(self, *, requests_per_minute: int, requests_per_day: int) -> None:
        now = self._clock()
        if self._db_path:
            self._acquire_persistent(now, requests_per_minute, requests_per_day)
        else:
            self._acquire_memory(now, requests_per_minute, requests_per_day)

    def snapshot(self, requests_per_minute: int, requests_per_day: int) -> Dict[str, int]:
        now = self._clock()
        if self._db_path:
            return self._snapshot_persistent(now, requests_per_minute, requests_per_day)
        return self._snapshot_memory(now, requests_per_minute, requests_per_day)

    def reset(self) -> None:
        if self._db_path:
            self._reset_persistent()
        else:
            self._reset_memory()


gemini_usage_limiter = GeminiUsageLimiter(db_path=resolve_usage_db_path())
