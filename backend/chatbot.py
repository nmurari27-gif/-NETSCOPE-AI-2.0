import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from auth import get_current_user, limiter
from cloud_context import (
    CLOUD_PREVIEW_NOTICE,
    build_cloud_request,
    get_privacy_warning,
    get_provider_model,
)
from config import settings
from consent import cloud_consent_manager
from database import get_db
from models import CapturePacket, ChatMessage, ChatSession, PacketCapture, User
from privacy import CLOUD_CONSENT_REQUIRED, log_privacy_event
from providers import registry
from providers import (
    AIRequest,
    ProviderAuthError,
    ProviderQuotaError,
    ProviderRateLimitError,
    ProviderTimeoutError,
    ProviderUnavailableError,
    ProviderError,
    ProviderNotConfiguredError,
)
from schemas import (
    ChatHistoryResponse,
    ChatMessageResponse,
    ChatRequest,
    ChatResponse,
    ChatSessionSummaryResponse,
    CloudConsentRequest,
    CloudConsentResponse,
    CloudEvidencePreviewResponse,
    CloudPreviewMessage,
    CloudPrivacyStatusResponse,
    CloudUsageStats,
)
from usage import gemini_usage_limiter

router = APIRouter(prefix="/chat", tags=["chatbot"])
privacy_logger = logging.getLogger("netscope.privacy")

SYSTEM_PROMPT = (
    "You are Netscope AI Assistant, an elite cybersecurity and network intelligence analyst. "
    "You specialize in vulnerability analysis, network threat detection, port scanning interpretation, "
    "packet capture forensics, incident response, and security posture improvement. "
    "When packet capture context is provided, ground every answer in those exact observed metrics, IP addresses, "
    "protocols, findings, and packets. Never invent packet counts, IP addresses, or threats. "
    "If no packet capture is loaded, state that clearly."
)

IP_TOKEN_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


async def _resolve_capture_and_packets(
    db: AsyncSession,
    current_user: User,
    capture_id: Optional[str],
    selected_packet_id: Optional[int],
    user_message: str,
) -> Tuple[Optional[PacketCapture], Dict[str, Any], Optional[CapturePacket], List[CapturePacket]]:
    capture_row: Optional[PacketCapture] = None
    selected_pkt: Optional[CapturePacket] = None

    if selected_packet_id is not None:
        pkt_res = await db.execute(
            select(CapturePacket).where(CapturePacket.id == selected_packet_id)
        )
        candidate_pkt = pkt_res.scalar_one_or_none()
        if candidate_pkt:
            cap_res = await db.execute(
                select(PacketCapture).where(PacketCapture.id == candidate_pkt.capture_id)
            )
            owner_cap = cap_res.scalar_one_or_none()
            if owner_cap and (owner_cap.user_id == current_user.id or current_user.is_admin):
                selected_pkt = candidate_pkt
                if not capture_id:
                    capture_id = owner_cap.id

    if capture_id:
        res = await db.execute(select(PacketCapture).where(PacketCapture.id == capture_id))
        capture_row = res.scalar_one_or_none()
        if not capture_row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Packet capture '{capture_id}' not found",
            )
        if capture_row.user_id != current_user.id and not current_user.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access forbidden: you do not own this packet capture",
            )
        if selected_pkt and selected_pkt.capture_id != capture_row.id:
            selected_pkt = None
    else:
        latest_res = await db.execute(
            select(PacketCapture)
            .where(PacketCapture.user_id == current_user.id)
            .order_by(PacketCapture.created_at.desc())
            .limit(1)
        )
        capture_row = latest_res.scalar_one_or_none()

    if not capture_row:
        return None, {}, None, []

    try:
        summary: Dict[str, Any] = json.loads(capture_row.summary_json)
    except Exception:
        summary = {}

    # Fetch up to 10 relevant packets (matching IPs/protocols/ports in the prompt, else first 10 frames)
    msg_lower = user_message.lower()
    mentioned_ips = IP_TOKEN_RE.findall(user_message)
    clauses = []
    for ip_addr in mentioned_ips[:4]:
        clauses.append(CapturePacket.source_ip == ip_addr)
        clauses.append(CapturePacket.dest_ip == ip_addr)

    for proto in ("DNS", "HTTP", "TLS", "HTTPS", "SSH", "TCP", "UDP", "ICMP", "FTP", "TELNET"):
        if proto.lower() in msg_lower:
            clauses.append(func.upper(CapturePacket.protocol) == proto)

    if clauses:
        rel_query = (
            select(CapturePacket)
            .where(CapturePacket.capture_id == capture_row.id, or_(*clauses))
            .order_by(CapturePacket.frame_number.asc())
            .limit(10)
        )
    else:
        rel_query = (
            select(CapturePacket)
            .where(CapturePacket.capture_id == capture_row.id)
            .order_by(CapturePacket.frame_number.asc())
            .limit(10)
        )

    rel_res = await db.execute(rel_query)
    relevant_packets = list(rel_res.scalars().all())

    # Query top communicating IP pairs directly from CapturePacket records
    pairs_res = await db.execute(
        select(
            CapturePacket.source_ip,
            CapturePacket.dest_ip,
            func.count(CapturePacket.id).label("cnt"),
            func.coalesce(func.sum(CapturePacket.length), 0).label("bytes"),
        )
        .where(
            CapturePacket.capture_id == capture_row.id,
            CapturePacket.source_ip != "-",
            CapturePacket.dest_ip != "-",
        )
        .group_by(CapturePacket.source_ip, CapturePacket.dest_ip)
        .order_by(func.count(CapturePacket.id).desc())
        .limit(15)
    )
    ip_pairs = [
        {"source_ip": row[0], "dest_ip": row[1], "packet_count": int(row[2]), "bytes": int(row[3])}
        for row in pairs_res.all()
    ]
    summary["_db_ip_pairs"] = ip_pairs

    unique_ips = sorted(
        {
            *(p["ip"] for p in summary.get("source_ips", []) if p.get("ip") and p["ip"] != "-"),
            *(p["ip"] for p in summary.get("dest_ips", []) if p.get("ip") and p["ip"] != "-"),
            *(pair["source_ip"] for pair in ip_pairs),
            *(pair["dest_ip"] for pair in ip_pairs),
        }
    )
    summary["_db_unique_ips"] = unique_ips

    return capture_row, summary, selected_pkt, relevant_packets


def _format_packet_line(pkt: CapturePacket) -> str:
    src = f"{pkt.source_ip}:{pkt.source_port}" if pkt.source_port is not None else pkt.source_ip
    dst = f"{pkt.dest_ip}:{pkt.dest_port}" if pkt.dest_port is not None else pkt.dest_ip
    return f"Frame #{pkt.frame_number} (t={pkt.timestamp:.4f}s) [{pkt.protocol}] {src} -> {dst} ({pkt.length}B) | {pkt.info}"


def _generate_grounded_fallback_reply(
    user_message: str,
    capture_row: Optional[PacketCapture],
    summary: Dict[str, Any],
    selected_pkt: Optional[CapturePacket],
    relevant_packets: List[CapturePacket],
) -> str:
    if not capture_row:
        return (
            "No packet capture is currently stored or loaded. "
            "Upload a `.pcap`/`.pcapng`/`.cap` file or click **Load Sample Capture** in the Upload Capture section, "
            "and I can analyze top talkers, protocols, DNS/HTTP telemetry, and suspicious findings."
        )

    q = user_message.lower()
    source_ips: List[Dict[str, Any]] = summary.get("source_ips", [])
    dest_ips: List[Dict[str, Any]] = summary.get("dest_ips", [])
    protocols: List[Dict[str, Any]] = summary.get("protocols", [])
    findings: List[Dict[str, Any]] = summary.get("suspicious_activity", [])
    dns_stats: Dict[str, Any] = summary.get("dns_stats", {})
    http_stats: Dict[str, Any] = summary.get("http_stats", {})
    tcp_stats: Dict[str, Any] = summary.get("tcp_stats", {})
    udp_stats: Dict[str, Any] = summary.get("udp_stats", {})
    ip_pairs: List[Dict[str, Any]] = summary.get("_db_ip_pairs", [])
    unique_ips: List[str] = summary.get("_db_unique_ips", [])

    if capture_row.total_packets == 0:
        return (
            f"Capture **`{capture_row.filename}`** currently contains **0 packets**. "
            "Start a live capture or upload a capture file to inspect traffic."
        )

    wants_selected_packet = bool(selected_pkt) and (
        any(k in q for k in ("selected packet", "this packet", "this network packet", "this frame", "selected frame"))
        or ("explain" in q and ("packet" in q or "frame" in q))
    )
    if wants_selected_packet and selected_pkt:
        return (
            f"**Selected Packet Analysis (`{capture_row.filename}`)**\n"
            f"- {_format_packet_line(selected_pkt)}\n"
            f"- Capture context: {capture_row.total_packets} total packets, overall severity `{capture_row.severity or 'LOW'}`."
        )

    if "tcp" in q or "udp" in q:
        tcp_total = int(tcp_stats.get("total_packets", 0))
        udp_total = int(udp_stats.get("total_packets", 0))
        return (
            f"**TCP & UDP Breakdown for `{capture_row.filename}`** ({capture_row.total_packets} total packets):\n"
            f"- **TCP Packets:** {tcp_total} (SYN={tcp_stats.get('syn_count', 0)}, SYN-ACK={tcp_stats.get('syn_ack_count', 0)}, "
            f"RST={tcp_stats.get('rst_count', 0)}, FIN={tcp_stats.get('fin_count', 0)}, dest ports={tcp_stats.get('unique_dst_ports', [])[:15]})\n"
            f"- **UDP Packets:** {udp_total} (dest ports={udp_stats.get('unique_dst_ports', [])[:15]})"
        )

    if any(k in q for k in ("device", "connected", "hosts")):
        if not unique_ips:
            return f"Capture `{capture_row.filename}` has {capture_row.total_packets} packets, with no IPv4/IPv6 host addresses recorded."
        return (
            f"**Connected Devices / Observed IP Endpoints in `{capture_row.filename}`** ({len(unique_ips)} unique IPs across {capture_row.total_packets} packets):\n"
            + "\n".join(f"- `{ip}`" for ip in unique_ips[:20])
        )

    if any(k in q for k in ("communicat", "conversation", "pair", "talking")):
        if not ip_pairs:
            return f"No IP-to-IP communication pairs were recorded in `{capture_row.filename}`."
        pair_lines = "\n".join(
            f"- `{p['source_ip']}` → `{p['dest_ip']}`: **{p['packet_count']} packets** ({p['bytes']} bytes)"
            for p in ip_pairs[:10]
        )
        return f"**Communicating IP Addresses in `{capture_row.filename}`** ({capture_row.total_packets} total packets):\n{pair_lines}"

    if any(k in q for k in ("most traffic", "top talker", "top source", "which ip", "highest traffic", "sent the most")):
        if not source_ips:
            return f"Capture `{capture_row.filename}` has {capture_row.total_packets} packets, but no IPv4/IPv6 source addresses were recorded."
        by_packets = max(source_ips, key=lambda x: x.get("packet_count", 0))
        by_bytes = max(source_ips, key=lambda x: x.get("bytes", 0))
        top_src_list = ", ".join(
            f"{ip['ip']} ({ip['packet_count']} pkts / {ip['bytes']} bytes)" for ip in source_ips[:5]
        )
        top_dst_list = ", ".join(
            f"{ip['ip']} ({ip['packet_count']} pkts / {ip['bytes']} bytes)" for ip in dest_ips[:5]
        )
        return (
            f"Based on stored capture **`{capture_row.filename}`** ({capture_row.total_packets} packets, {capture_row.total_bytes} bytes):\n"
            f"- **Top Source by Packets:** `{by_packets['ip']}` — **{by_packets['packet_count']} packets** ({by_packets['bytes']} bytes)\n"
            f"- **Top Source by Bytes:** `{by_bytes['ip']}` — **{by_bytes['bytes']} bytes** ({by_bytes['packet_count']} packets)\n"
            f"- **Top Source IPs:** {top_src_list}\n"
            + (f"- **Top Destination IPs:** {top_dst_list}" if top_dst_list else "")
        )

    if any(k in q for k in ("suspicious", "threat", "anomal", "attack", "scan", "severity", "finding", "alert", "pattern")):
        if not findings:
            return (
                f"No suspicious activity was flagged in **`{capture_row.filename}`** "
                f"({capture_row.total_packets} packets, severity `{capture_row.severity or 'LOW'}`)."
            )
        finding_lines = "\n".join(
            f"- **[{f.get('severity')}] {f.get('title')}**: {f.get('description')}"
            for f in findings[:6]
        )
        return (
            f"**Suspicious Findings in `{capture_row.filename}`** (Overall Severity: **{capture_row.severity}**):\n"
            f"{finding_lines}"
        )

    if "dns" in q or "domain" in q:
        domains = dns_stats.get("unique_domains", [])
        if not domains:
            return f"No DNS queries were observed in `{capture_row.filename}`."
        return (
            f"**DNS Activity in `{capture_row.filename}`**: {dns_stats.get('total_queries', 0)} total queries across "
            f"{len(domains)} domain(s): {', '.join(domains[:15])}."
        )

    if "http" in q or "web" in q or "uri" in q:
        if http_stats.get("total_requests", 0) == 0:
            return f"No HTTP requests were observed in `{capture_row.filename}`."
        return (
            f"**HTTP Activity in `{capture_row.filename}`**: {http_stats.get('total_requests', 0)} request(s), "
            f"methods={http_stats.get('methods', {})}, hosts={http_stats.get('hosts', [])}, URIs={http_stats.get('uris', [])[:10]}."
        )

    if "protocol" in q:
        proto_str = ", ".join(f"{p['protocol']} ({p['count']} pkts, {p['percentage']}%)" for p in protocols)
        return f"**Protocol Distribution for `{capture_row.filename}`**: {proto_str or 'None recorded.'}"

    # Default capture summary grounded in real stored metrics
    top_src = f"{source_ips[0]['ip']} ({source_ips[0]['packet_count']} pkts, {source_ips[0]['bytes']} bytes)" if source_ips else "N/A"
    proto_str = ", ".join(f"{p['protocol']}: {p['count']} ({p['percentage']}%)" for p in protocols[:5]) or "None"
    sample_pkt_line = f"\n- **Sample Frame:** {_format_packet_line(relevant_packets[0])}" if relevant_packets else ""
    return (
        f"**Capture Summary — `{capture_row.filename}`**\n"
        f"- **Packets / Bytes / Duration:** {capture_row.total_packets} packets · {capture_row.total_bytes} bytes · {capture_row.duration_seconds:.2f}s\n"
        f"- **Severity / Findings:** {capture_row.severity or 'LOW'} ({len(findings)} finding(s))\n"
        f"- **Top Source IP:** {top_src}\n"
        f"- **Protocols:** {proto_str}\n"
        f"- **TCP Handshake Counters:** SYN={tcp_stats.get('syn_count', 0)}, SYN-ACK={tcp_stats.get('syn_ack_count', 0)}, RST={tcp_stats.get('rst_count', 0)}"
        f"{sample_pkt_line}"
    )


@router.post("", response_model=ChatResponse)
@limiter.limit(settings.CHAT_RATE_LIMIT)
async def send_chat_message(
    request: Request,
    body: ChatRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    session: Optional[ChatSession] = None

    # 1. Resolve or create ChatSession
    if body.session_id:
        result = await db.execute(
            select(ChatSession).where(ChatSession.id == body.session_id)
        )
        session = result.scalar_one_or_none()
        if not session:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Chat session '{body.session_id}' not found",
            )
        if session.user_id != current_user.id and not current_user.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access forbidden: you do not own this chat session",
            )
    else:
        # Generate descriptive title from first prompt
        title = body.message[:50].strip()
        if len(body.message) > 50:
            title += "..."

        session = ChatSession(
            id=uuid4().hex,
            user_id=current_user.id,
            title=title or "Network Investigation",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db.add(session)
        await db.flush()

    # 2. Persist User Message
    user_msg = ChatMessage(
        session_id=session.id,
        role="user",
        content=body.message.strip(),
        created_at=datetime.now(timezone.utc),
    )
    db.add(user_msg)
    await db.flush()

    # 3. Retrieve conversation history for LLM context
    history_query = (
        select(ChatMessage)
        .where(ChatMessage.session_id == session.id)
        .order_by(ChatMessage.created_at.asc(), ChatMessage.id.asc())
    )
    history_res = await db.execute(history_query)
    all_messages = history_res.scalars().all()

    # Build Anthropic message payload capped to most recent CHAT_HISTORY_MAX_MESSAGES
    max_msgs = settings.CHAT_HISTORY_MAX_MESSAGES
    recent_messages = all_messages[-max_msgs:] if (max_msgs and len(all_messages) > max_msgs) else all_messages
    anthropic_payload = [
        {"role": m.role, "content": m.content}
        for m in recent_messages
    ]

    # 4. Resolve stored capture context (originals stay on the local machine)
    capture_row, capture_summary, selected_pkt, relevant_packets = await _resolve_capture_and_packets(
        db=db,
        current_user=current_user,
        capture_id=body.capture_id,
        selected_packet_id=body.selected_packet_id,
        user_message=body.message,
    )

    # 5. Apply provider selection, evidence sanitization, and cloud consent safeguards
    try:
        provider = registry.get_active_provider(settings)
    except ProviderNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Cloud AI configuration error: {exc.message}",
        )

    def _local_fallback() -> str:
        return _generate_grounded_fallback_reply(
            user_message=body.message.strip(),
            capture_row=capture_row,
            summary=capture_summary,
            selected_pkt=selected_pkt,
            relevant_packets=relevant_packets,
        )

    reply_text = ""
    is_noop = provider.provider_id() == "noop"

    if is_noop:
        reply_text = _local_fallback()
    else:
        provider_id = provider.provider_id()
        cloud_request = build_cloud_request(
            provider_id=provider_id,
            settings=settings,
            investigation_id=session.id,
            system_instructions=SYSTEM_PROMPT,
            raw_messages=anthropic_payload,
            capture_row=capture_row,
            summary=capture_summary,
            selected_pkt=selected_pkt,
            relevant_packets=relevant_packets,
        )
        # Consent must match the exact sanitized preview digest, investigation and provider.
        consent_granted = cloud_consent_manager.is_granted(
            session.id,
            provider_id,
            cloud_request.preview_digest,
        )

        if not consent_granted:
            log_privacy_event(
                privacy_logger,
                "cloud_evidence_blocked",
                provider=provider_id,
                reason="consent_required",
                item_count=len(cloud_request.messages),
            )
            reply_text = _append_cloud_consent_note(_local_fallback())
        else:
            # Approval is single-use for this exact preview digest.
            cloud_consent_manager.revoke(session.id)
            log_privacy_event(
                privacy_logger,
                "cloud_evidence_authorized",
                provider=provider_id,
                reason="consent_granted",
                item_count=len(cloud_request.messages),
            )
            provider_error_label = (
                "Anthropic API Error" if provider_id == "anthropic" else "Gemini API Error"
            )
            try:
                request = AIRequest(
                    provider=provider_id,
                    model=cloud_request.model,
                    system_prompt=cloud_request.system_prompt,
                    messages=cloud_request.messages,
                    max_output_tokens=cloud_request.max_output_tokens,
                )
                response = await provider.send_request(
                    request, _provider_timeout_seconds(provider_id)
                )
                reply_text = response.text
                if not reply_text:
                    reply_text = _local_fallback()
            except ProviderAuthError as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Cloud AI authentication error: {exc.message}",
                )
            except ProviderRateLimitError as exc:
                retry_hint = ""
                if exc.retry_after_seconds:
                    seconds = int(exc.retry_after_seconds)
                    if seconds < 1:
                        seconds = 1
                    retry_hint = f" Retry-after suggests waiting about {seconds} second(s) before retrying."
                fallback = _local_fallback()
                reply_text = (
                    f"Cloud AI rate limit reached.{retry_hint} "
                    f"Local network analysis is still available.\n\n{fallback}"
                )
            except ProviderQuotaError as exc:
                retry_hint = ""
                if exc.retry_after_seconds:
                    seconds = int(exc.retry_after_seconds)
                    if seconds < 1:
                        seconds = 1
                    retry_hint = f" Retry-after suggests waiting about {seconds} second(s) before retrying."
                fallback = _local_fallback()
                reply_text = (
                    f"Cloud AI quota exhausted or blocked.{retry_hint} "
                    f"This installation is not making paid calls or switching providers automatically. "
                    f"Local network analysis is still available.\n\n{fallback}"
                )
            except (ProviderTimeoutError, ProviderUnavailableError, ProviderError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Cloud AI provider error: {provider_error_label}: {exc.message}",
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail=f"Unexpected error communicating with AI assistant: {exc}",
                )

    if is_noop:
        reply_text = _append_cloud_not_configured_note(reply_text)

    # 5. Persist Assistant Reply
    assistant_msg = ChatMessage(
        session_id=session.id,
        role="assistant",
        content=reply_text,
        created_at=datetime.now(timezone.utc),
    )
    db.add(assistant_msg)
    session.updated_at = datetime.now(timezone.utc)

    await db.commit()
    await db.refresh(assistant_msg)

    return ChatResponse(
        session_id=session.id,
        reply=reply_text,
        message=ChatMessageResponse.model_validate(assistant_msg),
    )


def _append_cloud_not_configured_note(reply_text: str) -> str:
    from providers.noop_provider import NO_CLOUD_SIGNAL

    note = (
        f"\n\nCloud AI is not configured for this installation ({NO_CLOUD_SIGNAL}). "
        "Local deterministic network analysis continues to work."
    )
    if not reply_text:
        return note
    return f"{reply_text}{note}"


def _append_cloud_consent_note(reply_text: str) -> str:
    note = (
        f"\n\nCloud AI evidence transmission is disabled by default ({CLOUD_CONSENT_REQUIRED}). "
        "No network evidence was sent to a cloud provider. "
        "Explicit consent to a sanitized evidence preview is required before cloud AI can receive network evidence. "
        "Local deterministic network analysis was used instead."
    )
    if not reply_text:
        return note
    return f"{reply_text}{note}"


def _provider_timeout_seconds(provider_id: str) -> float:
    if provider_id == "gemini":
        return float(settings.GEMINI_TIMEOUT_SECONDS)
    return float(settings.ANTHROPIC_TIMEOUT_SECONDS)


@router.get("/cloud/status", response_model=CloudPrivacyStatusResponse)
async def get_cloud_privacy_status(current_user: User = Depends(get_current_user)):
    try:
        provider = registry.get_active_provider(settings)
    except ProviderNotConfiguredError as exc:
        return CloudPrivacyStatusResponse(
            cloud_configured=False,
            approval_required=True,
            configuration_error=exc.message,
        )
    provider_id = provider.provider_id()
    if provider_id == "noop":
        return CloudPrivacyStatusResponse(cloud_configured=False, approval_required=True)

    status_response = CloudPrivacyStatusResponse(
        cloud_configured=True,
        provider=provider_id,
        model=get_provider_model(settings, provider_id),
        approval_required=True,
        privacy_warning=get_privacy_warning(provider_id),
    )
    if provider_id == "gemini":
        snapshot = gemini_usage_limiter.snapshot(
            settings.GEMINI_REQUESTS_PER_MINUTE,
            settings.GEMINI_REQUESTS_PER_DAY,
        )
        status_response.usage = CloudUsageStats(**snapshot)
    return status_response


@router.post("/cloud/preview", response_model=CloudEvidencePreviewResponse)
async def preview_cloud_evidence(
    body: ChatRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    try:
        provider = registry.get_active_provider(settings)
    except ProviderNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Cloud AI configuration error: {exc.message}",
        )
    provider_id = provider.provider_id()
    if provider_id == "noop":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No cloud AI provider is configured for this installation.",
        )

    session: Optional[ChatSession] = None
    if body.session_id:
        result = await db.execute(select(ChatSession).where(ChatSession.id == body.session_id))
        session = result.scalar_one_or_none()
        if not session:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Chat session '{body.session_id}' not found",
            )
        if session.user_id != current_user.id and not current_user.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access forbidden: you do not own this chat session",
            )

    capture_row, capture_summary, selected_pkt, relevant_packets = await _resolve_capture_and_packets(
        db=db,
        current_user=current_user,
        capture_id=body.capture_id,
        selected_packet_id=body.selected_packet_id,
        user_message=body.message,
    )

    if session is None:
        title = body.message[:50].strip()
        if len(body.message) > 50:
            title += "..."
        session = ChatSession(
            id=uuid4().hex,
            user_id=current_user.id,
            title=title or "Network Investigation",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db.add(session)
    session_id = session.id
    await db.commit()

    history_res = await db.execute(
        select(ChatMessage)
        .where(ChatMessage.session_id == session_id)
        .order_by(ChatMessage.created_at.asc(), ChatMessage.id.asc())
    )
    stored_messages = list(history_res.scalars().all())
    raw_messages = [{"role": m.role, "content": m.content} for m in stored_messages]
    raw_messages.append({"role": "user", "content": body.message.strip()})
    max_msgs = settings.CHAT_HISTORY_MAX_MESSAGES
    if max_msgs and len(raw_messages) > max_msgs:
        raw_messages = raw_messages[-max_msgs:]

    cloud_request = build_cloud_request(
        provider_id=provider_id,
        settings=settings,
        investigation_id=session_id,
        system_instructions=SYSTEM_PROMPT,
        raw_messages=raw_messages,
        capture_row=capture_row,
        summary=capture_summary,
        selected_pkt=selected_pkt,
        relevant_packets=relevant_packets,
    )
    return CloudEvidencePreviewResponse(
        session_id=session_id,
        provider=cloud_request.provider,
        model=cloud_request.model,
        privacy_warning=cloud_request.privacy_warning,
        preview_digest=cloud_request.preview_digest,
        sanitized_messages=[
            CloudPreviewMessage(role=m["role"], content=m["content"])
            for m in cloud_request.messages
        ],
        sanitized_context=cloud_request.rendered_evidence,
        max_output_tokens=cloud_request.max_output_tokens,
        notice=CLOUD_PREVIEW_NOTICE,
    )


@router.post("/cloud/consent", response_model=CloudConsentResponse)
async def decide_cloud_consent(
    body: CloudConsentRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ChatSession).where(ChatSession.id == body.session_id))
    session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Chat session '{body.session_id}' not found",
        )
    if session.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this chat session",
        )

    try:
        provider = registry.get_active_provider(settings)
    except ProviderNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Cloud AI configuration error: {exc.message}",
        )
    provider_id = provider.provider_id()
    if provider_id == "noop":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No cloud AI provider is configured for this installation.",
        )
    if body.provider and body.provider.strip().lower() != provider_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cloud provider changed. Generate a new preview for '{provider_id}'.",
        )

    if body.approve:
        cloud_consent_manager.grant(session.id, provider_id, preview_digest=body.preview_digest)
        return CloudConsentResponse(
            session_id=session.id,
            provider=provider_id,
            status="approved",
            message="Transmission approved for this exact sanitized preview.",
        )
    cloud_consent_manager.revoke(session.id)
    return CloudConsentResponse(
        session_id=session.id,
        provider=provider_id,
        status="rejected",
        message="Transmission rejected. Local network analysis remains available.",
    )


@router.get("/sessions", response_model=List[ChatSessionSummaryResponse])
async def list_chat_sessions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = (
        select(
            ChatSession,
            func.count(ChatMessage.id).label("message_count"),
        )
        .outerjoin(ChatMessage, ChatSession.id == ChatMessage.session_id)
        .where(ChatSession.user_id == current_user.id)
        .group_by(ChatSession.id)
        .order_by(ChatSession.updated_at.desc())
    )
    result = await db.execute(query)
    rows = result.all()

    summaries = []
    for s, count in rows:
        summaries.append(
            ChatSessionSummaryResponse(
                id=s.id,
                title=s.title,
                created_at=s.created_at,
                updated_at=s.updated_at,
                message_count=count,
            )
        )
    return summaries


@router.get("/{session_id}/history", response_model=ChatHistoryResponse)
async def get_chat_history(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = (
        select(ChatSession)
        .options(selectinload(ChatSession.messages))
        .where(ChatSession.id == session_id)
    )
    result = await db.execute(query)
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Chat session '{session_id}' not found",
        )

    if session.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this chat session",
        )

    return ChatHistoryResponse(
        session_id=session.id,
        title=session.title,
        created_at=session.created_at,
        messages=[ChatMessageResponse.model_validate(m) for m in session.messages],
    )
