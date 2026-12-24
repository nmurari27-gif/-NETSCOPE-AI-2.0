"""Small helper for writing security audit records."""

from typing import Optional

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from models import AuditLog


def _client_ip(request: Optional[Request]) -> Optional[str]:
    if request is None or request.client is None:
        return None
    return request.client.host


def _user_agent(request: Optional[Request]) -> Optional[str]:
    if request is None:
        return None
    value = request.headers.get("user-agent")
    return value[:512] if value else None


async def write_audit_log(
    db: AsyncSession,
    *,
    action: str,
    request: Optional[Request] = None,
    user_id: Optional[int] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    outcome: str = "success",
    detail: Optional[str] = None,
) -> None:
    """Store one audit record. Commits the current transaction."""
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        detail=detail,
        ip_address=_client_ip(request),
        user_agent=_user_agent(request),
    )
    db.add(entry)
    await db.commit()