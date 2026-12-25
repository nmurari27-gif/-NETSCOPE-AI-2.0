"""Deterministic local investigation engine (Phase 2C.1).

Collects stored capture, packet, scanner and historical analysis records into
evidence snapshots, evaluates the registered detection rules, persists findings
with lifecycle events, and prepares a bounded sanitized evidence package for a
future Phase 2C.2 approval workflow. No AI provider is called from this module.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession

from cloud_context import known_secrets_from_settings
from config import settings
from detection_rules import (
    HISTORICAL_RULE_ID,
    MAX_EVIDENCE_REFS_PER_FINDING,
    RULE_ORDER,
    SEVERITY_LEVELS,
    SEVERITY_RANK,
    HistoricalFindingRecord,
    PacketRecord,
    RuleContext,
    RuleFinding,
    ScanResultRecord,
    evaluate_rules,
    historical_target_rule,
)
from models import (
    CapturePacket,
    Investigation,
    InvestigationEvent,
    InvestigationEvidence,
    InvestigationFinding,
    PacketCapture,
    ScanJob,
)
from privacy import EvidenceSanitizer, compute_evidence_digest

logger = logging.getLogger("netscope.investigation")

PACKAGE_VERSION = "netscope-investigation-package-v1"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.isoformat()


def _parse_json(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
    except Exception:
        return default
    return parsed if parsed is not None else default


def _parse_dt(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _add_event(status: str, message: Optional[str]) -> InvestigationEvent:
    return InvestigationEvent(status=status, message=message, created_at=_utcnow())


async def _set_status(db: AsyncSession, investigation: Investigation, status: str, message: Optional[str]) -> None:
    investigation.status = status
    investigation.updated_at = _utcnow()
    db.add(
        InvestigationEvent(
            investigation_id=investigation.id,
            status=status,
            message=message,
            created_at=_utcnow(),
        )
    )
    await db.commit()


def _evidence_row(
    *,
    evidence_id: str,
    source_type: str,
    source_id: str,
    payload: Dict[str, Any],
    observed_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    return {
        "evidence_id": evidence_id,
        "source_type": source_type,
        "source_id": source_id,
        "payload": payload,
        "observed_at": observed_at,
        "created_at": _utcnow(),
    }


async def _collect_capture_evidence(
    db: AsyncSession,
    investigation: Investigation,
    limitations: List[str],
) -> Tuple[
    Optional[Dict[str, Any]],
    Optional[datetime],
    List[PacketRecord],
    List[HistoricalFindingRecord],
    List[Dict[str, Any]],
]:
    evidence: List[Dict[str, Any]] = []
    if not investigation.capture_id:
        limitations.append("No packet capture was selected for this investigation.")
        return None, None, [], [], evidence

    res = await db.execute(select(PacketCapture).where(PacketCapture.id == investigation.capture_id))
    capture = res.scalar_one_or_none()
    if capture is None:
        limitations.append(
            f"Selected packet capture '{investigation.capture_id}' is no longer available; "
            "capture evidence could not be collected."
        )
        return None, None, [], [], evidence

    try:
        summary = json.loads(capture.summary_json or "{}")
    except Exception:
        summary = {}
        limitations.append(
            "Stored capture summary could not be parsed as JSON; summary-derived details were skipped."
        )
    if not isinstance(summary, dict):
        summary = {}
        limitations.append("Stored capture summary is not a JSON object; summary-derived details were skipped.")
    start_time = _parse_dt(summary.get("start_time"))

    capture_evidence_id = f"capture:{capture.id}"
    protocols: List[Dict[str, Any]] = []
    for item in (summary.get("protocols") or [])[:20]:
        if isinstance(item, dict):
            protocols.append(
                {
                    "protocol": str(item.get("protocol", ""))[:32],
                    "count": _safe_int(item.get("count", 0)),
                    "percentage": float(item.get("percentage", 0.0) or 0.0),
                }
            )
    capture_payload = {
        "capture_id": capture.id,
        "filename": capture.filename,
        "engine": capture.engine,
        "tshark_available": bool(capture.tshark_available),
        "total_packets": _safe_int(capture.total_packets),
        "total_bytes": _safe_int(capture.total_bytes),
        "duration_seconds": float(capture.duration_seconds or 0.0),
        "severity": capture.severity,
        "created_at": _iso(capture.created_at),
        "protocols": protocols,
        "summary_findings_count": len(summary.get("suspicious_activity") or []),
    }
    evidence.append(
        _evidence_row(
            evidence_id=capture_evidence_id,
            source_type="capture",
            source_id=capture.id,
            payload=capture_payload,
            observed_at=capture.created_at,
        )
    )

    max_packets = int(settings.INVESTIGATION_MAX_PACKETS)
    packet_rows = (
        await db.execute(
            select(CapturePacket)
            .where(CapturePacket.capture_id == capture.id)
            .order_by(CapturePacket.frame_number.asc())
            .limit(max_packets + 1)
        )
    ).scalars().all()
    truncated = len(packet_rows) > max_packets
    if truncated:
        packet_rows = packet_rows[:max_packets]

    recorded_total = _safe_int(capture.total_packets)
    packets_total = max(recorded_total, len(packet_rows))
    if not packet_rows:
        limitations.append(
            "Selected capture has no stored packet records; packet-level correlation and rules were skipped."
        )
    elif truncated:
        limitations.append(
            f"Capture contains {packets_total} recorded packet(s); only the first {max_packets} were analyzed "
            f"(INVESTIGATION_MAX_PACKETS={max_packets}). Pattern counts and coverage may be incomplete for "
            "later packets."
        )
    elif recorded_total != len(packet_rows):
        limitations.append(
            f"Capture metadata reports {recorded_total} packet(s), but {len(packet_rows)} packet record(s) "
            "were loaded for analysis."
        )

    packets: List[PacketRecord] = []
    for row in packet_rows:
        evidence_id = f"packet:{capture.id}:{row.frame_number}"
        payload = {
            "frame_number": row.frame_number,
            "timestamp": float(row.timestamp or 0.0),
            "protocol": row.protocol,
            "source_ip": row.source_ip,
            "source_port": row.source_port,
            "dest_ip": row.dest_ip,
            "dest_port": row.dest_port,
            "length": _safe_int(row.length),
            "tcp_flags": _safe_int(row.tcp_flags),
            "info": (row.info or "")[:500],
            "dns_query": row.dns_query,
            "http_method": row.http_method,
            "http_host": row.http_host,
            "http_uri": row.http_uri[:300] if row.http_uri else None,
        }
        evidence.append(
            _evidence_row(
                evidence_id=evidence_id,
                source_type="packet",
                source_id=f"{capture.id}:{row.frame_number}",
                payload=payload,
                observed_at=None,
            )
        )
        packets.append(
            PacketRecord(
                evidence_id=evidence_id,
                frame_number=row.frame_number,
                timestamp=float(row.timestamp or 0.0),
                protocol=row.protocol,
                source_ip=row.source_ip,
                source_port=row.source_port,
                dest_ip=row.dest_ip,
                dest_port=row.dest_port,
                length=_safe_int(row.length),
                tcp_flags=_safe_int(row.tcp_flags),
                info=row.info or "",
                dns_query=row.dns_query,
                http_method=row.http_method,
                http_host=row.http_host,
                http_uri=row.http_uri,
            )
        )

    historical: List[HistoricalFindingRecord] = []
    raw_findings = summary.get("suspicious_activity") or []
    if not isinstance(raw_findings, list):
        raw_findings = []
    for idx, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            continue
        evidence_id = f"historical_finding:{capture.id}:{idx}"
        title = str(item.get("title") or "Historical capture finding")[:200]
        severity = str(item.get("severity") or "INFORMATIONAL").upper()
        category = str(item.get("category") or "Historical Capture Finding")[:120]
        description = str(item.get("description") or "")[:800]
        source_ip = item.get("source_ip")
        dest_ip = item.get("dest_ip")
        dest_port = item.get("dest_port")
        packet_count = _safe_int(item.get("packet_count", 0))
        evidence.append(
            _evidence_row(
                evidence_id=evidence_id,
                source_type="historical_finding",
                source_id=f"{capture.id}:{idx}",
                payload={
                    "index": idx,
                    "title": title,
                    "severity": severity,
                    "category": category,
                    "description": description,
                    "source_ip": source_ip,
                    "dest_ip": dest_ip,
                    "dest_port": dest_port,
                    "packet_count": packet_count,
                },
                observed_at=None,
            )
        )
        historical.append(
            HistoricalFindingRecord(
                evidence_id=evidence_id,
                index=idx,
                title=title,
                severity=severity,
                category=category,
                description=description,
                source_ip=source_ip,
                dest_ip=dest_ip,
                dest_port=dest_port if isinstance(dest_port, int) else None,
                packet_count=packet_count,
            )
        )

    return capture_payload, start_time, packets, historical, evidence


async def _collect_scan_evidence(
    db: AsyncSession,
    investigation: Investigation,
    limitations: List[str],
) -> Tuple[Optional[Dict[str, Any]], List[ScanResultRecord], List[Dict[str, Any]]]:
    evidence: List[Dict[str, Any]] = []
    if not investigation.scan_id:
        limitations.append("No scanner job was selected for this investigation.")
        return None, [], evidence

    res = await db.execute(
        select(ScanJob).options(selectinload(ScanJob.results)).where(ScanJob.id == investigation.scan_id)
    )
    job = res.scalar_one_or_none()
    if job is None:
        limitations.append(
            f"Selected scanner job '{investigation.scan_id}' is no longer available; "
            "scanner evidence could not be collected."
        )
        return None, [], evidence

    scan_evidence_id = f"scan:{job.id}"
    scan_payload = {
        "scan_id": job.id,
        "target": job.target,
        "target_type": job.target_type,
        "status": job.status,
        "created_at": _iso(job.created_at),
        "completed_at": _iso(job.completed_at),
        "error_message": (job.error_message or "")[:300] or None,
    }
    evidence.append(
        _evidence_row(
            evidence_id=scan_evidence_id,
            source_type="scan",
            source_id=job.id,
            payload=scan_payload,
            observed_at=job.completed_at or job.created_at,
        )
    )

    if job.status != "completed":
        detail = f" Error: {job.error_message[:200]}" if job.error_message else ""
        limitations.append(
            f"Scanner job '{job.id}' has status '{job.status}'; no completed scanner results are available.{detail}"
        )
        return scan_payload, [], evidence

    results = sorted(job.results or [], key=lambda r: (r.ip_address, r.port, r.id))
    max_results = int(settings.INVESTIGATION_MAX_SCAN_RESULTS)
    if len(results) > max_results:
        limitations.append(
            f"Scanner job '{job.id}' has {len(results)} recorded result(s); only the first {max_results} "
            f"were analyzed (INVESTIGATION_MAX_SCAN_RESULTS={max_results})."
        )
        results = results[:max_results]
    if not results:
        limitations.append(f"Scanner job '{job.id}' completed but recorded no open ports.")

    scan_results: List[ScanResultRecord] = []
    for row in results:
        evidence_id = f"scan_result:{row.id}"
        payload = {
            "result_id": row.id,
            "job_id": row.job_id,
            "ip_address": row.ip_address,
            "port": row.port,
            "protocol": row.protocol,
            "state": row.state,
            "service": row.service,
            "banner": (row.banner or "")[:300] or None,
            "scanned_at": _iso(row.scanned_at),
        }
        evidence.append(
            _evidence_row(
                evidence_id=evidence_id,
                source_type="scan_result",
                source_id=str(row.id),
                payload=payload,
                observed_at=row.scanned_at,
            )
        )
        scan_results.append(
            ScanResultRecord(
                evidence_id=evidence_id,
                result_id=row.id,
                ip_address=row.ip_address,
                port=row.port,
                protocol=row.protocol,
                state=row.state,
                service=row.service,
                banner=row.banner,
                scanned_at=row.scanned_at,
            )
        )
    return scan_payload, scan_results, evidence


def _match_historical_candidate(
    candidates: List[RuleFinding], historical: RuleFinding
) -> Optional[RuleFinding]:
    if not candidates:
        return None
    target_rule = historical_target_rule(historical.title)
    filtered = candidates
    if target_rule == "NS-R002":
        match = re.search(r"\bPort\s+(\d+)\b", historical.title)
        if not match:
            return None
        port_pattern = re.compile(rf"\bPort\s+{match.group(1)}\b")
        filtered = [c for c in candidates if port_pattern.search(c.title)]
    return filtered[0] if filtered else None


def _merge_historical_findings(findings: List[RuleFinding]) -> List[RuleFinding]:
    """Link stored capture-summary findings to reproduced packet rules instead of duplicating them."""
    base = [f for f in findings if f.rule_id != HISTORICAL_RULE_ID]
    historical = [f for f in findings if f.rule_id == HISTORICAL_RULE_ID]
    for hf in historical:
        hist_evidence_id = hf.supporting_evidence_ids[-1] if hf.supporting_evidence_ids else None
        target_rule = historical_target_rule(hf.title)
        candidates = [f for f in base if f.rule_id == target_rule]
        matched = _match_historical_candidate(candidates, hf)
        if matched is not None and hist_evidence_id:
            rest = [ref for ref in matched.supporting_evidence_ids if ref != hist_evidence_id]
            matched.supporting_evidence_ids = ([hist_evidence_id] + rest)[:MAX_EVIDENCE_REFS_PER_FINDING]
        else:
            base.append(hf)
    return base


def _build_summary(
    *,
    findings: List[RuleFinding],
    evidence_count: int,
    packets_analyzed: int,
    packets_total: int,
    limitations: List[str],
    capture_id: Optional[str],
    scan_id: Optional[str],
) -> Dict[str, Any]:
    severity_counts = {level: 0 for level in SEVERITY_LEVELS}
    for finding in findings:
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1
    highest: Optional[str] = None
    for finding in findings:
        if highest is None or SEVERITY_RANK.get(finding.severity, -1) > SEVERITY_RANK.get(highest, -1):
            highest = finding.severity
    deduped_limitations: List[str] = []
    for item in limitations:
        if item and item not in deduped_limitations:
            deduped_limitations.append(item)
    return {
        "findings_count": len(findings),
        "severity_counts": severity_counts,
        "highest_severity": highest,
        "evidence_count": evidence_count,
        "packets_analyzed": packets_analyzed,
        "packets_total": packets_total,
        "limitations": deduped_limitations,
        "sources": {"capture_id": capture_id, "scan_id": scan_id},
    }


def _assign_finding_ids(findings: List[RuleFinding]) -> List[Tuple[str, RuleFinding]]:
    ordered = sorted(
        findings,
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, -1),
            RULE_ORDER.get(f.rule_id, 999),
            f.title,
            f.description,
        ),
    )
    return [(f"FND-{idx:03d}", finding) for idx, finding in enumerate(ordered, start=1)]


async def run_investigation(db: AsyncSession, investigation_id: str) -> None:
    """Execute the deterministic investigation lifecycle for one persisted record."""
    res = await db.execute(select(Investigation).where(Investigation.id == investigation_id))
    investigation = res.scalar_one_or_none()
    if investigation is None:
        return

    try:
        await _set_status(db, investigation, "collecting_evidence", "Collecting local evidence from stored records.")

        limitations: List[str] = []
        capture_payload, capture_start, packets, historical, capture_evidence = await _collect_capture_evidence(
            db, investigation, limitations
        )
        scan_payload, scan_results, scan_evidence = await _collect_scan_evidence(db, investigation, limitations)
        evidence_rows = capture_evidence + scan_evidence

        packets_total = _safe_int(capture_payload.get("total_packets")) if capture_payload else 0
        if capture_payload and packets_total < len(packets):
            packets_total = len(packets)
        capture_evidence_id = f"capture:{investigation.capture_id}" if capture_payload else None
        scan_evidence_id = f"scan:{investigation.scan_id}" if scan_payload else None

        await _set_status(
            db,
            investigation,
            "analyzing",
            f"Collected {len(evidence_rows)} evidence record(s); evaluating deterministic detection rules.",
        )

        ctx = RuleContext(
            investigation_id=investigation.id,
            capture_id=investigation.capture_id if capture_payload else None,
            capture_evidence_id=capture_evidence_id,
            capture_start_time=capture_start,
            packets=packets,
            scan_id=investigation.scan_id if scan_payload else None,
            scan_evidence_id=scan_evidence_id,
            scan_status=scan_payload.get("status") if scan_payload else None,
            scan_results=scan_results,
            historical_findings=historical,
            packets_analyzed=len(packets),
            packets_total=packets_total,
            limitations=limitations,
        )
        raw_findings = evaluate_rules(ctx)
        findings = _merge_historical_findings(raw_findings)
        assigned = _assign_finding_ids(findings)

        summary = _build_summary(
            findings=findings,
            evidence_count=len(evidence_rows),
            packets_analyzed=len(packets),
            packets_total=packets_total,
            limitations=limitations,
            capture_id=investigation.capture_id if capture_payload else None,
            scan_id=investigation.scan_id if scan_payload else None,
        )

        for start in range(0, len(evidence_rows), 500):
            chunk = evidence_rows[start:start + 500]
            db.add_all(
                [
                    InvestigationEvidence(
                        investigation_id=investigation.id,
                        evidence_id=row["evidence_id"],
                        source_type=row["source_type"],
                        source_id=row["source_id"],
                        payload_json=json.dumps(row["payload"], ensure_ascii=False, default=str),
                        observed_at=row["observed_at"],
                        created_at=row["created_at"],
                    )
                    for row in chunk
                ]
            )
        for finding_id, finding in assigned:
            db.add(
                InvestigationFinding(
                    investigation_id=investigation.id,
                    finding_id=finding_id,
                    rule_id=finding.rule_id,
                    title=finding.title[:255],
                    description=finding.description,
                    severity=finding.severity,
                    supporting_evidence_ids_json=json.dumps(finding.supporting_evidence_ids),
                    detection_method=finding.detection_method[:128],
                    occurred_at=finding.occurred_at,
                    confidence=finding.confidence[:120],
                    limitations=finding.limitations,
                    recommended_action=finding.recommended_action,
                    created_at=_utcnow(),
                )
            )

        investigation.summary_json = json.dumps(summary, ensure_ascii=False)
        investigation.updated_at = _utcnow()
        db.add(
            InvestigationEvent(
                investigation_id=investigation.id,
                status="findings_available",
                message=(
                    f"Findings available: {len(assigned)} finding(s) from {len(evidence_rows)} evidence record(s)."
                ),
                created_at=_utcnow(),
            )
        )
        investigation.status = "findings_available"
        await db.commit()

        investigation.status = "completed"
        investigation.completed_at = _utcnow()
        investigation.updated_at = _utcnow()
        investigation.error_message = None
        db.add(
            InvestigationEvent(
                investigation_id=investigation.id,
                status="completed",
                message="Investigation completed locally without any cloud AI provider.",
                created_at=_utcnow(),
            )
        )
        await db.commit()

    except Exception as exc:  # noqa: BLE001 - lifecycle must record failures safely
        logger.exception("Investigation %s failed", investigation_id)
        await db.rollback()
        res = await db.execute(select(Investigation).where(Investigation.id == investigation_id))
        row = res.scalar_one_or_none()
        if row is None:
            return
        message = str(exc)[:500] or exc.__class__.__name__
        row.status = "failed"
        row.error_message = message
        row.updated_at = _utcnow()
        row.completed_at = _utcnow()
        db.add(
            InvestigationEvent(
                investigation_id=row.id,
                status="failed",
                message=f"Investigation failed: {message}",
                created_at=_utcnow(),
            )
        )
        await db.commit()


# ==============================================================================
# Sanitized, bounded evidence package for future Phase 2C.2
# ==============================================================================

def _finalize_package_counts(
    package: Dict[str, Any],
    capture_sanitized: Optional[Dict[str, Any]],
    scan_sanitized: Optional[Dict[str, Any]],
) -> None:
    if capture_sanitized is not None:
        capture_sanitized["packets_included"] = len(package["evidence"]["packets"])
    if scan_sanitized is not None:
        scan_sanitized["results_included"] = len(package["evidence"]["scan_results"])


def _serialized_size(payload: Dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


def build_evidence_package(
    investigation: Investigation,
    evidence_rows: List[InvestigationEvidence],
    finding_rows: List[InvestigationFinding],
    settings_obj: Any = None,
) -> Dict[str, Any]:
    """Return a sanitized, bounded evidence package. Does not transmit anything."""
    cfg = settings_obj or settings
    sanitizer = EvidenceSanitizer(
        investigation_id=investigation.id,
        known_secrets=known_secrets_from_settings(cfg),
    )
    summary = _parse_json(investigation.summary_json, {})
    if not isinstance(summary, dict):
        summary = {}

    max_packets = int(cfg.INVESTIGATION_PACKAGE_MAX_PACKETS)
    max_scan_results = int(cfg.INVESTIGATION_PACKAGE_MAX_SCAN_RESULTS)
    max_historical = 50
    max_findings = int(cfg.INVESTIGATION_PACKAGE_MAX_FINDINGS)
    max_chars = int(cfg.INVESTIGATION_PACKAGE_MAX_CHARS)

    capture_sanitized: Optional[Dict[str, Any]] = None
    scan_sanitized: Optional[Dict[str, Any]] = None
    packets_sanitized: List[Dict[str, Any]] = []
    scan_results_sanitized: List[Dict[str, Any]] = []
    historical_sanitized: List[Dict[str, Any]] = []

    for row in evidence_rows:
        payload = _parse_json(row.payload_json, {})
        if not isinstance(payload, dict):
            payload = {}
        if row.source_type == "capture":
            capture_sanitized = {
                "filename": sanitizer.sanitize_filename(payload.get("filename", "")),
                "engine": sanitizer.sanitize_text(payload.get("engine", ""), 32),
                "total_packets": _safe_int(payload.get("total_packets")),
                "total_bytes": _safe_int(payload.get("total_bytes")),
                "duration_seconds": round(float(payload.get("duration_seconds") or 0.0), 4),
                "severity": sanitizer.sanitize_text(payload.get("severity") or "None", 16),
                "protocols": [
                    {
                        "protocol": sanitizer.sanitize_text(item.get("protocol", ""), 32),
                        "count": _safe_int(item.get("count")),
                        "percentage": round(float(item.get("percentage") or 0.0), 2),
                    }
                    for item in (payload.get("protocols") or [])[:10]
                    if isinstance(item, dict)
                ],
            }
            capture_sanitized["packets_included"] = 0
        elif row.source_type == "packet":
            if len(packets_sanitized) < max_packets:
                packet = sanitizer.sanitize_packet(payload)
                packet["evidence_id"] = row.evidence_id
                packets_sanitized.append(packet)
        elif row.source_type == "scan":
            scan_sanitized = {
                "target": sanitizer.sanitize_text(payload.get("target", ""), 80),
                "target_type": sanitizer.sanitize_text(payload.get("target_type", ""), 16),
                "status": sanitizer.sanitize_text(payload.get("status", ""), 16),
                "error_message": sanitizer.sanitize_text(payload.get("error_message") or "", 200) or None,
            }
            scan_sanitized["results_included"] = 0
        elif row.source_type == "scan_result":
            if len(scan_results_sanitized) < max_scan_results:
                result = sanitizer.sanitize_scan_result(payload)
                result["evidence_id"] = row.evidence_id
                scan_results_sanitized.append(result)
        elif row.source_type == "historical_finding":
            if len(historical_sanitized) < max_historical:
                historical_sanitized.append(
                    {
                        "evidence_id": row.evidence_id,
                        "title": sanitizer.sanitize_text(payload.get("title", ""), 160),
                        "severity": sanitizer.sanitize_text(payload.get("severity", ""), 16),
                        "category": sanitizer.sanitize_text(payload.get("category", ""), 80),
                        "description": sanitizer.sanitize_text(payload.get("description", ""), 300),
                        "source_host": (
                            sanitizer.sanitize_host(payload.get("source_ip"))
                            if payload.get("source_ip")
                            else None
                        ),
                        "dest_host": (
                            sanitizer.sanitize_host(payload.get("dest_ip")) if payload.get("dest_ip") else None
                        ),
                        "dest_port": payload.get("dest_port"),
                    }
                )

    findings_sanitized: List[Dict[str, Any]] = []
    for finding in finding_rows[:max_findings]:
        refs = _parse_json(finding.supporting_evidence_ids_json, [])
        if not isinstance(refs, list):
            refs = []
        findings_sanitized.append(
            {
                "finding_id": finding.finding_id,
                "rule_id": finding.rule_id,
                "title": sanitizer.sanitize_text(finding.title, 160),
                "description": sanitizer.sanitize_text(finding.description, 500),
                "severity": finding.severity,
                "supporting_evidence_ids": [str(r) for r in refs[:MAX_EVIDENCE_REFS_PER_FINDING]],
                "detection_method": sanitizer.sanitize_text(finding.detection_method, 100),
                "timestamp": _iso(finding.occurred_at) if finding.occurred_at else None,
                "confidence": sanitizer.sanitize_text(finding.confidence, 140),
                "limitations": sanitizer.sanitize_text(finding.limitations, 400),
                "recommended_action": sanitizer.sanitize_text(finding.recommended_action, 300),
            }
        )

    limitations_sanitized: List[str] = []
    for item in summary.get("limitations") or []:
        cleaned = sanitizer.sanitize_text(item, 300)
        if cleaned:
            limitations_sanitized.append(cleaned)

    package: Dict[str, Any] = {
        "package_version": PACKAGE_VERSION,
        "generated_at": _iso(investigation.completed_at or investigation.updated_at),
        "investigation": {
            "id": investigation.id,
            "title": sanitizer.sanitize_text(investigation.title, 160),
            "status": investigation.status,
            "created_at": _iso(investigation.created_at),
            "completed_at": _iso(investigation.completed_at) if investigation.completed_at else None,
            "capture_selected": bool(investigation.capture_id),
            "scan_selected": bool(investigation.scan_id),
            "packets_analyzed": _safe_int(summary.get("packets_analyzed")),
            "packets_total": _safe_int(summary.get("packets_total")),
        },
        "consent_required_for_cloud": True,
        "cloud_transmission_requested": False,
        "notice": (
            "Sanitized local evidence package prepared for a future Phase 2C.2 workflow. "
            "Nothing in this package has been transmitted to any AI provider. Any future "
            "cloud use requires explicit approval of an exact preview."
        ),
        "findings": findings_sanitized,
        "evidence": {
            "capture": capture_sanitized,
            "packets": packets_sanitized,
            "scan": scan_sanitized,
            "scan_results": scan_results_sanitized,
            "historical_findings": historical_sanitized,
        },
        "limitations": limitations_sanitized,
        "bounds": {
            "max_findings": max_findings,
            "max_packets": max_packets,
            "max_scan_results": max_scan_results,
            "max_historical_findings": max_historical,
            "max_findings_stored": len(finding_rows),
            "max_serialized_chars": max_chars,
            "truncated": False,
        },
        "evidence_digest": "",
    }
    _finalize_package_counts(package, capture_sanitized, scan_sanitized)

    char_budget = max(500, max_chars - 256)
    truncated = False
    while _serialized_size(package) > char_budget:
        evidence = package["evidence"]
        if evidence["packets"]:
            current = len(evidence["packets"])
            evidence["packets"] = evidence["packets"][: current // 2 if current > 1 else 0]
        elif evidence["scan_results"]:
            current = len(evidence["scan_results"])
            evidence["scan_results"] = evidence["scan_results"][: current // 2 if current > 1 else 0]
        elif evidence["historical_findings"]:
            evidence["historical_findings"] = evidence["historical_findings"][:-1]
        elif package["findings"]:
            package["findings"] = package["findings"][:-1]
        elif package["limitations"]:
            package["limitations"] = package["limitations"][:-1]
        else:
            break
        truncated = True
        _finalize_package_counts(package, capture_sanitized, scan_sanitized)

    if truncated:
        package["bounds"]["truncated"] = True

    digest_payload = {key: value for key, value in package.items() if key != "evidence_digest"}
    package["evidence_digest"] = compute_evidence_digest(digest_payload)
    return package
