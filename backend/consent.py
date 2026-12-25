"""Cloud evidence consent records (Phase 2B.2).

Cloud evidence transmission is denied by default. Explicit consent is recorded
per investigation and provider. A preview digest can bind the consent to one
sanitized evidence preview for the next milestone.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Dict, Optional


@dataclass(frozen=True)
class CloudConsentRecord:
    investigation_id: str
    provider_id: str
    preview_digest: Optional[str]
    granted_at: datetime


class CloudEvidenceConsentManager:
    """Process-local, default-deny consent record store."""

    def __init__(self) -> None:
        self._records: Dict[str, CloudConsentRecord] = {}
        self._lock = Lock()

    def grant(
        self,
        investigation_id: str,
        provider_id: str,
        preview_digest: Optional[str] = None,
    ) -> CloudConsentRecord:
        record = CloudConsentRecord(
            investigation_id=investigation_id,
            provider_id=(provider_id or "").strip().lower(),
            preview_digest=preview_digest,
            granted_at=datetime.now(timezone.utc),
        )
        with self._lock:
            self._records[investigation_id] = record
        return record

    def revoke(self, investigation_id: str) -> None:
        with self._lock:
            self._records.pop(investigation_id, None)

    def get(self, investigation_id: str) -> Optional[CloudConsentRecord]:
        with self._lock:
            return self._records.get(investigation_id)

    def is_granted(
        self,
        investigation_id: str,
        provider_id: str,
        preview_digest: Optional[str] = None,
    ) -> bool:
        record = self.get(investigation_id)
        if record is None:
            return False
        if record.provider_id != (provider_id or "").strip().lower():
            return False
        if record.preview_digest is not None and preview_digest is not None:
            return record.preview_digest == preview_digest
        return True


cloud_consent_manager = CloudEvidenceConsentManager()
