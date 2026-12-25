import re
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


# ==============================================================================
# Authentication Schemas
# ==============================================================================

class UserSignupRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    invite_code: str = Field(min_length=4, max_length=64)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if not EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email address format")
        return clean

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not any(c.isalpha() for c in v) or not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one letter and one number")
        return v


class UserLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if not EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email address format")
        return clean


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    id: int
    email: str
    is_active: bool
    is_admin: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InviteCodeCreateRequest(BaseModel):
    is_admin: bool = False
    expires_in_days: Optional[int] = Field(default=7, ge=1, le=365)


class InviteCodeResponse(BaseModel):
    id: int
    code: str
    is_used: bool
    is_admin: bool
    created_at: datetime
    expires_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


# ==============================================================================
# Scanner Schemas
# ==============================================================================

class ScanCreateRequest(BaseModel):
    target: str = Field(
        min_length=1,
        max_length=255,
        description="Target IP, hostname, or CIDR network block (e.g. 192.168.1.1, scanme.org, 10.0.0.0/28)",
    )
    ports: Optional[List[int]] = Field(
        default=None,
        description="Optional list of specific ports to scan (1-65535, max 100 ports). If omitted, scans common service ports.",
    )
    timeout: Optional[float] = Field(
        default=None,
        ge=0.2,
        le=5.0,
        description="Connection timeout per port in seconds.",
    )


class ScanResultResponse(BaseModel):
    id: int
    ip_address: str
    port: int
    protocol: str
    state: str
    service: str
    banner: Optional[str] = None
    scanned_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ScanJobResponse(BaseModel):
    id: str
    target: str
    target_type: str
    status: str
    created_at: datetime
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    results: List[ScanResultResponse] = []

    model_config = ConfigDict(from_attributes=True)


class ScanSummaryResponse(BaseModel):
    id: str
    target: str
    target_type: str
    status: str
    created_at: datetime
    completed_at: Optional[datetime] = None
    open_ports_count: int = 0

    model_config = ConfigDict(from_attributes=True)


# ==============================================================================
# Chatbot Schemas
# ==============================================================================

class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    session_id: Optional[str] = Field(
        default=None,
        max_length=36,
        description="Optional UUID of an existing chat session. If omitted, a new session is created.",
    )
    capture_id: Optional[str] = Field(
        default=None,
        max_length=36,
        description="Optional ID of an analyzed packet capture to provide context.",
    )
    selected_packet_id: Optional[int] = Field(
        default=None,
        ge=1,
        description="Optional ID of a specific packet row clicked by the user.",
    )


class ChatMessageResponse(BaseModel):
    id: int
    role: str
    content: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ChatResponse(BaseModel):
    session_id: str
    reply: str
    message: ChatMessageResponse


class ChatHistoryResponse(BaseModel):
    session_id: str
    title: str
    created_at: datetime
    messages: List[ChatMessageResponse]


class ChatSessionSummaryResponse(BaseModel):
    id: str
    title: str
    created_at: datetime
    updated_at: datetime
    message_count: int = 0

    model_config = ConfigDict(from_attributes=True)


# ==============================================================================
# Cloud AI Preview and Consent Schemas (Phase 2B.3)
# ==============================================================================

class CloudUsageStats(BaseModel):
    requests_last_minute: int = 0
    requests_today: int = 0
    requests_per_minute: Optional[int] = None
    requests_per_day: Optional[int] = None


class CloudPrivacyStatusResponse(BaseModel):
    cloud_configured: bool
    provider: Optional[str] = None
    model: Optional[str] = None
    approval_required: bool = True
    privacy_warning: Optional[str] = None
    configuration_error: Optional[str] = None
    usage: Optional[CloudUsageStats] = None


class CloudPreviewMessage(BaseModel):
    role: str
    content: str


class CloudEvidencePreviewResponse(BaseModel):
    session_id: str
    provider: str
    model: str
    privacy_warning: str
    preview_digest: str
    sanitized_messages: List[CloudPreviewMessage] = []
    sanitized_context: str
    max_output_tokens: int
    notice: str


class CloudConsentRequest(BaseModel):
    session_id: str = Field(min_length=1, max_length=64)
    provider: Optional[str] = Field(default=None, max_length=32)
    preview_digest: str = Field(min_length=16, max_length=128)
    approve: bool


class CloudConsentResponse(BaseModel):
    session_id: str
    provider: str
    status: Literal["approved", "rejected"]
    message: str


# ==============================================================================
# Packet Capture Analysis Schemas
# ==============================================================================

CaptureSeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class ProtocolCount(BaseModel):
    protocol: str
    count: int
    percentage: float


class IpCount(BaseModel):
    ip: str
    packet_count: int
    bytes: int


class DomainCount(BaseModel):
    domain: str
    count: int


class TcpStats(BaseModel):
    total_packets: int = 0
    syn_count: int = 0
    syn_ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    unique_dst_ports: List[int] = []


class UdpStats(BaseModel):
    total_packets: int = 0
    unique_dst_ports: List[int] = []


class DnsStats(BaseModel):
    total_queries: int = 0
    unique_domains: List[str] = []
    top_domains: List[DomainCount] = []


class HttpStats(BaseModel):
    total_requests: int = 0
    methods: Dict[str, int] = {}
    hosts: List[str] = []
    uris: List[str] = []


class CaptureFinding(BaseModel):
    title: str
    severity: CaptureSeverityLevel
    category: str
    description: str
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    packet_count: int = 0


class CapturePacketPreview(BaseModel):
    id: Optional[int] = None
    frame_number: int
    timestamp: float
    protocol: str
    source_ip: str
    source_port: Optional[int] = None
    dest_ip: str
    dest_port: Optional[int] = None
    length: int
    tcp_flags: Optional[str] = None
    info: str


class CaptureEngineStatus(BaseModel):
    tshark_available: bool
    tshark_version: Optional[str] = None
    active_engine: Literal["tshark", "binary"]
    sample_available: bool
    sample_filename: Optional[str] = None
    max_file_size_mb: int


class CaptureListItem(BaseModel):
    capture_id: str
    filename: str
    file_size_bytes: int
    engine: Literal["tshark", "binary"]
    total_packets: int
    total_bytes: int
    duration_seconds: float
    severity: Optional[CaptureSeverityLevel] = None
    findings_count: int = 0
    created_at: datetime


class CapturePacketsPageResponse(BaseModel):
    capture_id: str
    total_packets: int
    filtered_total: int
    page: int
    page_size: int
    total_pages: int
    packets: List[CapturePacketPreview] = []


class CaptureAnalysisResponse(BaseModel):
    capture_id: Optional[str] = None
    filename: str
    file_size_bytes: int
    engine: Literal["tshark", "binary"]
    tshark_available: bool
    analyzed_at: datetime
    total_packets: int
    total_bytes: int
    duration_seconds: float
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    severity: Optional[CaptureSeverityLevel] = None
    source_ips: List[IpCount] = []
    dest_ips: List[IpCount] = []
    protocols: List[ProtocolCount] = []
    tcp_stats: TcpStats
    udp_stats: UdpStats
    dns_stats: DnsStats
    http_stats: HttpStats
    suspicious_activity: List[CaptureFinding] = []
    packets_preview: List[CapturePacketPreview] = []


class NetworkInterfaceInfo(BaseModel):
    id: str
    device: str
    name: str
    is_loopback: bool = False


class LiveCaptureStartRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=255)
    target_filter: Optional[str] = Field(
        default=None,
        max_length=255,
        description="Optional authorized IP address or CIDR subnet filter (e.g. 192.168.1.0/24 or 127.0.0.1).",
    )
    max_packets: int = Field(default=2000, ge=10, le=20000)


class LiveCaptureStatusResponse(BaseModel):
    active: bool
    capture_id: Optional[str] = None
    interface_id: Optional[str] = None
    interface_name: Optional[str] = None
    target_filter: Optional[str] = None
    packets_captured: int = 0
    bytes_captured: int = 0
    duration_seconds: float = 0.0
    started_at: Optional[datetime] = None
    error: Optional[str] = None


class ClearCapturesResponse(BaseModel):
    deleted_captures: int
    deleted_packets: int
    message: str


# ==============================================================================
# Deterministic Investigation Engine Schemas (Phase 2C.1)
# ==============================================================================

InvestigationStatus = Literal[
    "created",
    "collecting_evidence",
    "analyzing",
    "findings_available",
    "completed",
    "failed",
]

InvestigationSeverity = Literal["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class InvestigationCreateRequest(BaseModel):
    title: Optional[str] = Field(default=None, max_length=255)
    capture_id: Optional[str] = Field(default=None, max_length=36)
    scan_id: Optional[str] = Field(default=None, max_length=36)

    @field_validator("title")
    @classmethod
    def normalize_title(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = " ".join(v.split()).strip()
        return clean[:255] if clean else None

    @field_validator("capture_id", "scan_id")
    @classmethod
    def normalize_reference(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean or None


class InvestigationFindingResponse(BaseModel):
    finding_id: str
    rule_id: str
    title: str
    description: str
    severity: InvestigationSeverity
    supporting_evidence_ids: List[str] = []
    detection_method: str
    occurred_at: Optional[datetime] = None
    confidence: str
    limitations: str
    recommended_action: str


class InvestigationEventResponse(BaseModel):
    status: str
    message: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationEvidenceMeta(BaseModel):
    evidence_id: str
    source_type: str
    source_id: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationEvidenceDetail(InvestigationEvidenceMeta):
    payload: Dict[str, Any] = {}


class InvestigationSummaryResponse(BaseModel):
    id: str
    title: str
    status: InvestigationStatus
    capture_id: Optional[str] = None
    scan_id: Optional[str] = None
    error_message: Optional[str] = None
    findings_count: int = 0
    severity_counts: Dict[str, int] = {}
    highest_severity: Optional[InvestigationSeverity] = None
    evidence_count: int = 0
    packets_analyzed: int = 0
    packets_total: int = 0
    limitations: List[str] = []
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime] = None


class InvestigationDetailResponse(InvestigationSummaryResponse):
    findings: List[InvestigationFindingResponse] = []
    events: List[InvestigationEventResponse] = []
    evidence: List[InvestigationEvidenceMeta] = []


# =============================================================================
# AI-Powered Investigation (Phase 2C.2)
# =============================================================================

AiInvestigationStatus = Literal["pending", "running", "completed", "failed", "unavailable"]

class AiFindingResponse(BaseModel):
    finding_id: str
    title: str
    description: str
    severity: InvestigationSeverity
    confidence: str
    supporting_finding_ids: List[str] = []
    supporting_evidence_ids: List[str] = []
    reasoning: str
    limitations: str
    recommendations: str

    model_config = ConfigDict(from_attributes=True)


class AiInvestigationSummaryResponse(BaseModel):
    id: str
    investigation_id: str
    status: AiInvestigationStatus
    provider: str
    model: Optional[str] = None
    preview_digest: Optional[str] = None
    evidence_digest: Optional[str] = None
    error_message: Optional[str] = None
    summary: Optional[str] = None
    findings_count: int = 0
    created_at: datetime
    completed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class AiInvestigationDetailResponse(AiInvestigationSummaryResponse):
    findings: List[AiFindingResponse] = []


class AiPreviewResponse(BaseModel):
    investigation_id: str
    provider: str
    model: str
    privacy_warning: str
    preview_digest: str
    evidence_digest: str
    sanitized_context: str
    max_output_tokens: int
    notice: str


class AiConsentRequest(BaseModel):
    approve: bool
    preview_digest: Optional[str] = Field(default=None, max_length=128)
    provider: Optional[str] = Field(default=None, max_length=32)


class AiConsentResponse(BaseModel):
    investigation_id: str
    provider: str
    status: Literal["approved", "rejected"]
    message: str


class AiAnalyzeResponse(BaseModel):
    status: str
    message: Optional[str] = None
    run: Optional[AiInvestigationDetailResponse] = None
    preview_digest: Optional[str] = None
