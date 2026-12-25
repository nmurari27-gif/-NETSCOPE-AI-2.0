"""Investigation API endpoints (Phase 2C.1)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from audit import write_audit_log
from auth import get_current_user, limiter
from config import settings
from database import get_db
from investigation_engine import build_evidence_package, run_investigation
from providers import registry
from providers.errors import ProviderNotConfiguredError
from ai_investigation import build_ai_preview, run_ai_analysis
from consent import cloud_consent_manager
from models import (
    AiFinding,
    AiInvestigation,
    Investigation,
    InvestigationEvent,
    InvestigationEvidence,
    PacketCapture,
    ScanJob,
    User,
)
from schemas import (
    InvestigationCreateRequest,
    InvestigationDetailResponse,
    InvestigationEventResponse,
    InvestigationEvidenceDetail,
    InvestigationEvidenceMeta,
    InvestigationFindingResponse,
    InvestigationSummaryResponse,
    AiAnalyzeResponse,
    AiConsentRequest,
    AiFindingResponse,
    AiConsentResponse,
    AiInvestigationDetailResponse,
    AiInvestigationSummaryResponse,
    AiPreviewResponse,
)

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _json_load(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
    except Exception:
        return default
    return parsed if parsed is not None else default


def _summary_dict(row: Investigation) -> Dict[str, Any]:
    summary = _json_load(row.summary_json, {})
    return summary if isinstance(summary, dict) else {}


def _to_summary(row: Investigation) -> InvestigationSummaryResponse:
    summary = _summary_dict(row)
    severity_counts = summary.get("severity_counts") or {}
    return InvestigationSummaryResponse(
        id=row.id,
        title=row.title,
        status=row.status,
        capture_id=row.capture_id,
        scan_id=row.scan_id,
        error_message=row.error_message,
        findings_count=int(summary.get("findings_count", 0) or 0),
        severity_counts={str(k): int(v or 0) for k, v in severity_counts.items()},
        highest_severity=summary.get("highest_severity"),
        evidence_count=int(summary.get("evidence_count", 0) or 0),
        packets_analyzed=int(summary.get("packets_analyzed", 0) or 0),
        packets_total=int(summary.get("packets_total", 0) or 0),
        limitations=[str(item) for item in (summary.get("limitations") or [])],
        created_at=row.created_at,
        updated_at=row.updated_at,
        completed_at=row.completed_at,
    )


def _to_finding(row: Any) -> InvestigationFindingResponse:
    refs = _json_load(row.supporting_evidence_ids_json, [])
    if not isinstance(refs, list):
        refs = []
    return InvestigationFindingResponse(
        finding_id=row.finding_id,
        rule_id=row.rule_id,
        title=row.title,
        description=row.description,
        severity=row.severity,
        supporting_evidence_ids=[str(item) for item in refs],
        detection_method=row.detection_method,
        occurred_at=row.occurred_at,
        confidence=row.confidence,
        limitations=row.limitations,
        recommended_action=row.recommended_action,
    )


def _to_detail(row: Investigation) -> InvestigationDetailResponse:
    base = _to_summary(row)
    return InvestigationDetailResponse(
        **base.model_dump(),
        findings=[_to_finding(f) for f in row.findings],
        events=[
            InvestigationEventResponse(status=e.status, message=e.message, created_at=e.created_at)
            for e in row.events
        ],
        evidence=[
            InvestigationEvidenceMeta(
                evidence_id=ev.evidence_id,
                source_type=ev.source_type,
                source_id=ev.source_id,
                created_at=ev.created_at,
            )
            for ev in row.evidence_records
        ],
    )


def _detail_query():
    return select(Investigation).options(
        selectinload(Investigation.findings),
        selectinload(Investigation.events),
        selectinload(Investigation.evidence_records),
    )


async def _get_authorized_investigation(
    db: AsyncSession,
    investigation_id: str,
    current_user: User,
) -> Investigation:
    res = await db.execute(_detail_query().where(Investigation.id == investigation_id))
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found",
        )
    if row.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this investigation",
        )
    return row


async def _validate_capture_reference(
    db: AsyncSession, capture_id: str, current_user: User
) -> PacketCapture:
    res = await db.execute(select(PacketCapture).where(PacketCapture.id == capture_id))
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Capture '{capture_id}' not found",
        )
    if row.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this packet capture",
        )
    return row


async def _validate_scan_reference(db: AsyncSession, scan_id: str, current_user: User) -> ScanJob:
    res = await db.execute(select(ScanJob).where(ScanJob.id == scan_id))
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan job with ID '{scan_id}' not found",
        )
    if row.created_by_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this scan job",
        )
    return row


@router.post("", response_model=InvestigationDetailResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.INVESTIGATION_RATE_LIMIT)
async def create_investigation(
    request: Request,
    body: InvestigationCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    capture_row: Optional[PacketCapture] = None
    scan_row: Optional[ScanJob] = None
    if body.capture_id:
        capture_row = await _validate_capture_reference(db, body.capture_id, current_user)
    if body.scan_id:
        scan_row = await _validate_scan_reference(db, body.scan_id, current_user)

    if body.title:
        title = body.title[:255]
    elif capture_row is not None:
        title = f"Investigation: {capture_row.filename}"[:255]
    elif scan_row is not None:
        title = f"Investigation: scan {scan_row.target}"[:255]
    else:
        title = "Investigation (no evidence sources)"

    now = datetime.now(timezone.utc)
    investigation = Investigation(
        id=uuid4().hex,
        user_id=current_user.id,
        title=title,
        status="created",
        capture_id=body.capture_id or None,
        scan_id=body.scan_id or None,
        summary_json="{}",
        created_at=now,
        updated_at=now,
    )
    db.add(investigation)
    db.add(
        InvestigationEvent(
            investigation_id=investigation.id,
            status="created",
            message="Investigation record created.",
            created_at=now,
        )
    )
    await db.commit()

    await write_audit_log(
        db,
        action="investigation.create",
        request=request,
        user_id=current_user.id,
        resource_type="investigation",
        resource_id=investigation.id,
        detail=title,
    )

    await run_investigation(db, investigation.id)
    detail = await _get_authorized_investigation(db, investigation.id, current_user)
    return _to_detail(detail)


@router.get("", response_model=List[InvestigationSummaryResponse])
async def list_investigations(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Investigation)
        .where(Investigation.user_id == current_user.id)
        .order_by(Investigation.created_at.desc())
        .limit(50)
    )
    return [_to_summary(row) for row in res.scalars().all()]


@router.get("/{investigation_id}/evidence", response_model=List[InvestigationEvidenceDetail])
async def get_investigation_evidence(
    investigation_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    row = await _get_authorized_investigation(db, investigation_id, current_user)
    return [
        InvestigationEvidenceDetail(
            evidence_id=ev.evidence_id,
            source_type=ev.source_type,
            source_id=ev.source_id,
            created_at=ev.created_at,
            payload=_json_load(ev.payload_json, {}),
        )
        for ev in row.evidence_records
    ]


@router.get("/{investigation_id}/package", response_model=Dict[str, Any])
async def get_investigation_package(
    investigation_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    row = await _get_authorized_investigation(db, investigation_id, current_user)
    return build_evidence_package(row, row.evidence_records, row.findings, settings)


@router.get("/{investigation_id}", response_model=InvestigationDetailResponse)
async def get_investigation(
    investigation_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    row = await _get_authorized_investigation(db, investigation_id, current_user)
    return _to_detail(row)


# =============================================================================
# AI Investigation Endpoints (Phase 2C.2)
# =============================================================================

class AiAnalysisRequest(BaseModel):
    request_digest: Optional[str] = Field(default=None, max_length=128)
    provider_override: Optional[str] = Field(default=None, max_length=32)


@router.post("/{investigation_id}/ai/analyze", response_model=AiAnalyzeResponse)
@limiter.limit(settings.INVESTIGATION_RATE_LIMIT)
async def ai_analyze_investigation(
    request: Request,
    investigation_id: str,
    body: AiAnalysisRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    analysis_status, run, error_msg, preview = await run_ai_analysis(
        db=db,
        investigation_id=investigation_id,
        current_user=current_user,
        preview_digest_override=body.request_digest,
    )
    if analysis_status == "not_found":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found",
        )
    if analysis_status == "forbidden":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this investigation",
        )
    if analysis_status == "unavailable":
        return AiAnalyzeResponse(
            status=analysis_status,
            message=error_msg,
            run=None,
            preview_digest=None,
        )
    if analysis_status in ("consent_required", "changed", "failed"):
        return AiAnalyzeResponse(
            status=analysis_status,
            message=error_msg,
            run=None,
            preview_digest=preview.preview_digest if preview else None,
        )
    # completed
    findings = [
        AiFindingResponse(
            finding_id=f.finding_id,
            title=f.title,
            description=f.description,
            severity=f.severity,
            confidence=f.confidence,
            supporting_finding_ids=_json_load(f.supporting_finding_ids_json, []),
            supporting_evidence_ids=_json_load(f.supporting_evidence_ids_json, []),
            reasoning=f.reasoning,
            limitations=f.limitations,
            recommendations=f.recommendations,
        )
        for f in run.findings
    ]
    detail = AiInvestigationDetailResponse(
        id=run.id,
        investigation_id=run.investigation_id,
        status=run.status,
        provider=run.provider,
        model=run.model,
        preview_digest=run.preview_digest,
        evidence_digest=run.evidence_digest,
        error_message=run.error_message,
        summary=run.summary,
        findings_count=len(findings),
        created_at=run.created_at,
        completed_at=run.completed_at,
        findings=findings,
    )
    return AiAnalyzeResponse(
        status=analysis_status,
        message=None,
        run=detail,
        preview_digest=preview.preview_digest if preview else None,
    )


# =============================================================================
# AI Investigation Endpoints (Phase 2C.2) - Preview, Consent, Runs
# =============================================================================

@router.post("/{investigation_id}/ai/preview", response_model=AiPreviewResponse)
@limiter.limit(settings.INVESTIGATION_RATE_LIMIT)
async def ai_preview_investigation(
    request: Request,
    investigation_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Investigation)
        .options(
            selectinload(Investigation.evidence_records),
            selectinload(Investigation.findings),
        )
        .where(Investigation.id == investigation_id)
    )
    investigation = res.scalar_one_or_none()
    if investigation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    if investigation.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access forbidden")
    if investigation.status != "completed":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Investigation is not completed")

    try:
        provider = registry.get_active_provider(settings)
    except ProviderNotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"Cloud AI configuration error: {exc.message}")

    provider_id = provider.provider_id()
    if provider_id == "noop":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="No cloud AI provider is configured for this installation.")

    preview = build_ai_preview(
        investigation=investigation,
        evidence_rows=list(investigation.evidence_records),
        finding_rows=list(investigation.findings),
        settings_obj=settings,
        provider_id=provider_id,
    )
    return AiPreviewResponse(
        investigation_id=investigation.id,
        provider=preview.provider,
        model=preview.model,
        privacy_warning=preview.privacy_warning,
        preview_digest=preview.preview_digest,
        evidence_digest=preview.evidence_digest,
        sanitized_context=preview.rendered_evidence,
        max_output_tokens=preview.max_output_tokens,
        notice="Approval applies only to this exact sanitized preview, investigation and provider.",
    )


@router.post("/{investigation_id}/ai/consent", response_model=AiConsentResponse)
@limiter.limit(settings.INVESTIGATION_RATE_LIMIT)
async def ai_consent_investigation(
    request: Request,
    investigation_id: str,
    body: AiConsentRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Investigation)
        .options(
            selectinload(Investigation.evidence_records),
            selectinload(Investigation.findings),
        )
        .where(Investigation.id == investigation_id)
    )
    investigation = res.scalar_one_or_none()
    if investigation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    if investigation.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access forbidden")

    try:
        provider = registry.get_active_provider(settings)
    except ProviderNotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"Cloud AI configuration error: {exc.message}")
    provider_id = provider.provider_id()
    if provider_id == "noop":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="No cloud AI provider is configured for this installation.")

    if body.provider and body.provider.strip().lower() != provider_id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Cloud provider changed. Generate a new preview for '{provider_id}'.")

    if body.approve:
        if investigation.status != "completed":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Investigation is not completed")
        digest = (body.preview_digest or "").strip()
        if not digest:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="preview_digest is required to approve cloud transmission.",
            )
        current_preview = build_ai_preview(
            investigation=investigation,
            evidence_rows=list(investigation.evidence_records),
            finding_rows=list(investigation.findings),
            settings_obj=settings,
            provider_id=provider_id,
        )
        if digest != current_preview.preview_digest:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Preview digest is stale or does not match the current sanitized evidence. Generate a new preview before approving.",
            )
        cloud_consent_manager.grant(investigation.id, provider_id, preview_digest=digest)
        return AiConsentResponse(
            investigation_id=investigation.id,
            provider=provider_id,
            status="approved",
            message="Transmission approved for this exact sanitized preview.",
        )
    cloud_consent_manager.revoke(investigation.id)
    return AiConsentResponse(
        investigation_id=investigation.id,
        provider=provider_id,
        status="rejected",
        message="Transmission rejected. Local network analysis remains available.",
    )


@router.get("/{investigation_id}/ai/runs", response_model=List[AiInvestigationSummaryResponse])
async def list_ai_runs(
    investigation_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Investigation).where(Investigation.id == investigation_id))
    investigation = res.scalar_one_or_none()
    if investigation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    if investigation.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access forbidden")

    q = await db.execute(
        select(AiInvestigation)
        .options(selectinload(AiInvestigation.findings))
        .where(AiInvestigation.investigation_id == investigation_id)
        .order_by(AiInvestigation.created_at.desc())
    )
    runs = q.scalars().all()
    out = []
    for r in runs:
        cnt = len(r.findings) if r.findings else 0
        out.append(AiInvestigationSummaryResponse(
            id=r.id,
            investigation_id=r.investigation_id,
            status=r.status,
            provider=r.provider,
            model=r.model,
            preview_digest=r.preview_digest,
            evidence_digest=r.evidence_digest,
            error_message=r.error_message,
            summary=r.summary,
            findings_count=cnt,
            created_at=r.created_at,
            completed_at=r.completed_at,
        ))
    return out


@router.get("/{investigation_id}/ai/runs/{run_id}", response_model=AiInvestigationDetailResponse)
async def get_ai_run(
    investigation_id: str,
    run_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Investigation).where(Investigation.id == investigation_id))
    investigation = res.scalar_one_or_none()
    if investigation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    if investigation.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access forbidden")

    q = await db.execute(
        select(AiInvestigation)
        .options(selectinload(AiInvestigation.findings))
        .where(AiInvestigation.id == run_id, AiInvestigation.investigation_id == investigation_id)
    )
    run = q.scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI run not found")

    findings = []
    for f in run.findings:
        findings.append(AiFindingResponse(
            finding_id=f.finding_id,
            title=f.title,
            description=f.description,
            severity=f.severity,
            confidence=f.confidence,
            supporting_finding_ids=_json_load(f.supporting_finding_ids_json, []),
            supporting_evidence_ids=_json_load(f.supporting_evidence_ids_json, []),
            reasoning=f.reasoning,
            limitations=f.limitations,
            recommendations=f.recommendations,
        ))
    return AiInvestigationDetailResponse(
        id=run.id,
        investigation_id=run.investigation_id,
        status=run.status,
        provider=run.provider,
        model=run.model,
        preview_digest=run.preview_digest,
        evidence_digest=run.evidence_digest,
        error_message=run.error_message,
        summary=run.summary,
        findings_count=len(findings),
        created_at=run.created_at,
        completed_at=run.completed_at,
        findings=findings,
    )
