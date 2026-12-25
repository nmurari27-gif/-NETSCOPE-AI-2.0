// ==============================================================================
// NETSCOPE AI 2.0 - Core TypeScript Type Definitions
// ==============================================================================

export type NavPage =
  | 'dashboard'
  | 'network-monitor'
  | 'upload-capture'
  | 'reports'
  | 'settings'
  | 'about';

export interface HealthResponse {
  status: string;
  platform: string;
  version: string;
  docs_url?: string;
}

// Authentication Models
export interface UserResponse {
  id: number;
  email: string;
  is_active: boolean;
  is_admin: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

export interface UserLoginRequest {
  email: string;
  password: string;
}

export interface UserSignupRequest {
  email: string;
  password: string;
  invite_code: string;
}

// Scanner Models
export interface ScanCreateRequest {
  target: string;
  ports?: number[];
  timeout?: number;
}

export interface ScanResultResponse {
  id: number;
  ip_address: string;
  port: number;
  protocol: string;
  state: string;
  service: string;
  banner?: string | null;
  scanned_at: string;
}

export interface ScanJobResponse {
  id: string;
  target: string;
  target_type: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  created_at: string;
  completed_at?: string | null;
  error_message?: string | null;
  results: ScanResultResponse[];
}

export interface ScanSummaryResponse {
  id: string;
  target: string;
  target_type: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  created_at: string;
  completed_at?: string | null;
  open_ports_count: number;
}

// Chatbot Models
export interface ChatRequest {
  message: string;
  session_id?: string;
  capture_id?: string;
  selected_packet_id?: number;
}

export interface ChatMessageResponse {
  id: number;
  role: 'user' | 'assistant';
  content: string;
  created_at: string;
}

export interface ChatResponse {
  session_id: string;
  reply: string;
  message: ChatMessageResponse;
}

export interface ChatSessionSummaryResponse {
  id: string;
  title: string;
  created_at: string;
  updated_at: string;
  message_count: number;
}

export interface ChatHistoryResponse {
  session_id: string;
  title: string;
  created_at: string;
  messages: ChatMessageResponse[];
}

// Cloud AI Preview & Consent Models
export interface CloudUsageStats {
  requests_last_minute: number;
  requests_today: number;
  requests_per_minute?: number | null;
  requests_per_day?: number | null;
}

export interface CloudPrivacyStatusResponse {
  cloud_configured: boolean;
  provider?: string | null;
  model?: string | null;
  approval_required: boolean;
  privacy_warning?: string | null;
  configuration_error?: string | null;
  usage?: CloudUsageStats | null;
}

export interface CloudPreviewMessage {
  role: string;
  content: string;
}

export interface CloudEvidencePreviewResponse {
  session_id: string;
  provider: string;
  model: string;
  privacy_warning: string;
  preview_digest: string;
  sanitized_messages: CloudPreviewMessage[];
  sanitized_context: string;
  max_output_tokens: number;
  notice: string;
}

export interface CloudConsentRequest {
  session_id: string;
  provider?: string;
  preview_digest: string;
  approve: boolean;
}

export interface CloudConsentResponse {
  session_id: string;
  provider: string;
  status: 'approved' | 'rejected';
  message: string;
}

// Network Monitor & Packet Models
export type PacketProtocol =
  | 'TCP'
  | 'UDP'
  | 'ICMP'
  | 'HTTP'
  | 'HTTPS'
  | 'DNS'
  | 'SSH'
  | 'FTP'
  | 'ARP'
  | 'OTHER';

export type PacketStatus = 'NORMAL' | 'OPEN' | 'FLAGGED' | 'SUSPICIOUS' | 'FILTERED';

export interface NetworkPacket {
  id: string;
  capturePacketId?: number;
  frameNumber?: number;
  timestamp: string;
  protocol: PacketProtocol;
  sourceIp: string;
  sourcePort: number;
  destIp: string;
  destPort: number;
  packetLength: number;
  packetInfo: string;
  status: PacketStatus;
  tcpFlags?: string;
  service?: string;
  banner?: string;
  threatIntel?: string;
}

// Reports Model
export type ReportCategory =
  | 'Network Activity'
  | 'Security Events'
  | 'Packet Analysis'
  | 'Investigation Summary'
  | 'System Logs';

export type ReportSeverity = 'Low' | 'Medium' | 'High' | 'Critical';

export interface SecurityReport {
  id: string;
  title: string;
  category: ReportCategory;
  generatedAt: string;
  author: string;
  severity: ReportSeverity;
  findingsCount: number;
  targetOrScope: string;
  summary: string;
  details: string;
}

// Application Settings
export interface AppSettings {
  apiBaseUrl: string;
  autoRefreshInterval: number;
  defaultScanTimeout: number;
  tableDensity: 'compact' | 'comfortable';
  desktopNotifications: boolean;
  soundAlerts: boolean;
  highContrastBadges: boolean;
}

export interface SystemNotification {
  id: string;
  title: string;
  message: string;
  timestamp: string;
  type: 'info' | 'success' | 'warning' | 'error';
  read: boolean;
}

// Packet Capture Analysis Models
export type CaptureSeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface ProtocolCount {
  protocol: string;
  count: number;
  percentage: number;
}

export interface IpCount {
  ip: string;
  packet_count: number;
  bytes: number;
}

export interface DomainCount {
  domain: string;
  count: number;
}

export interface TcpStats {
  total_packets: number;
  syn_count: number;
  syn_ack_count: number;
  rst_count: number;
  fin_count: number;
  unique_dst_ports: number[];
}

export interface UdpStats {
  total_packets: number;
  unique_dst_ports: number[];
}

export interface DnsStats {
  total_queries: number;
  unique_domains: string[];
  top_domains: DomainCount[];
}

export interface HttpStats {
  total_requests: number;
  methods: Record<string, number>;
  hosts: string[];
  uris: string[];
}

export interface CaptureFinding {
  title: string;
  severity: CaptureSeverityLevel;
  category: string;
  description: string;
  source_ip?: string | null;
  dest_ip?: string | null;
  dest_port?: number | null;
  packet_count: number;
}

export interface CapturePacketPreview {
  id?: number;
  frame_number: number;
  timestamp: number;
  protocol: string;
  source_ip: string;
  source_port?: number | null;
  dest_ip: string;
  dest_port?: number | null;
  length: number;
  tcp_flags?: string | null;
  info: string;
}

export interface CaptureEngineStatus {
  tshark_available: boolean;
  tshark_version?: string | null;
  active_engine: 'tshark' | 'binary';
  sample_available: boolean;
  sample_filename?: string | null;
  max_file_size_mb: number;
}

export interface CaptureListItem {
  capture_id: string;
  filename: string;
  file_size_bytes: number;
  engine: 'tshark' | 'binary';
  total_packets: number;
  total_bytes: number;
  duration_seconds: number;
  severity?: CaptureSeverityLevel | null;
  findings_count: number;
  created_at: string;
}

export interface CapturePacketsPageResponse {
  capture_id: string;
  total_packets: number;
  filtered_total: number;
  page: number;
  page_size: number;
  total_pages: number;
  packets: CapturePacketPreview[];
}

export interface CaptureAnalysisResponse {
  capture_id?: string | null;
  filename: string;
  file_size_bytes: number;
  engine: 'tshark' | 'binary';
  tshark_available: boolean;
  analyzed_at: string;
  total_packets: number;
  total_bytes: number;
  duration_seconds: number;
  start_time?: string | null;
  end_time?: string | null;
  severity?: CaptureSeverityLevel | null;
  source_ips: IpCount[];
  dest_ips: IpCount[];
  protocols: ProtocolCount[];
  tcp_stats: TcpStats;
  udp_stats: UdpStats;
  dns_stats: DnsStats;
  http_stats: HttpStats;
  suspicious_activity: CaptureFinding[];
  packets_preview: CapturePacketPreview[];
}

export interface NetworkInterfaceInfo {
  id: string;
  device: string;
  name: string;
  is_loopback: boolean;
}

export interface LiveCaptureStartRequest {
  interface: string;
  target_filter?: string;
  max_packets?: number;
}

export interface LiveCaptureStatusResponse {
  active: boolean;
  capture_id?: string | null;
  interface_id?: string | null;
  interface_name?: string | null;
  target_filter?: string | null;
  packets_captured: number;
  bytes_captured: number;
  duration_seconds: number;
  started_at?: string | null;
  error?: string | null;
}

export interface ClearCapturesResponse {
  deleted_captures: number;
  deleted_packets: number;
  message: string;
}

// Deterministic Investigation Engine Models (Phase 2C.1)
export type InvestigationStatus =
  | 'created'
  | 'collecting_evidence'
  | 'analyzing'
  | 'findings_available'
  | 'completed'
  | 'failed';

export type InvestigationSeverity = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface InvestigationCreateRequest {
  title?: string;
  capture_id?: string;
  scan_id?: string;
}

export interface InvestigationFinding {
  finding_id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: InvestigationSeverity;
  supporting_evidence_ids: string[];
  detection_method: string;
  occurred_at?: string | null;
  confidence: string;
  limitations: string;
  recommended_action: string;
}

export interface InvestigationEvent {
  status: string;
  message?: string | null;
  created_at: string;
}

export interface InvestigationEvidenceMeta {
  evidence_id: string;
  source_type: string;
  source_id: string;
  created_at: string;
}

export interface InvestigationEvidenceDetail extends InvestigationEvidenceMeta {
  payload: Record<string, unknown>;
}

export interface InvestigationSummary {
  id: string;
  title: string;
  status: InvestigationStatus;
  capture_id?: string | null;
  scan_id?: string | null;
  error_message?: string | null;
  findings_count: number;
  severity_counts: Record<string, number>;
  highest_severity?: InvestigationSeverity | null;
  evidence_count: number;
  packets_analyzed: number;
  packets_total: number;
  limitations: string[];
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export interface InvestigationDetail extends InvestigationSummary {
  findings: InvestigationFinding[];
  events: InvestigationEvent[];
  evidence: InvestigationEvidenceMeta[];
}

// Helper utilities shared across modules
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function getSeverityBadgeClass(severity?: CaptureSeverityLevel | null): string {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'badge-critical';
    case 'MEDIUM':
      return 'badge-warning';
    case 'LOW':
      return 'badge-success';
    default:
      return 'badge-neutral';
  }
}

export function mapCaptureSeverity(sev?: string | null): ReportSeverity {
  if (sev === 'CRITICAL') return 'Critical';
  if (sev === 'HIGH') return 'High';
  if (sev === 'MEDIUM') return 'Medium';
  return 'Low';
}


// AI-Powered Investigation (Phase 2C.2)
export type AiInvestigationStatus = 'pending' | 'running' | 'completed' | 'failed' | 'unavailable';

export interface AiFindingResponse {
  finding_id: string;
  title: string;
  description: string;
  severity: InvestigationSeverity;
  confidence: string;
  supporting_finding_ids: string[];
  supporting_evidence_ids: string[];
  reasoning: string;
  limitations: string;
  recommendations: string;
}

export interface AiInvestigationSummaryResponse {
  id: string;
  investigation_id: string;
  status: AiInvestigationStatus;
  provider: string;
  model?: string | null;
  preview_digest?: string | null;
  evidence_digest?: string | null;
  error_message?: string | null;
  summary?: string | null;
  findings_count: number;
  created_at: string;
  completed_at?: string | null;
}

export interface AiInvestigationDetailResponse extends AiInvestigationSummaryResponse {
  findings: AiFindingResponse[];
}

export interface AiPreviewResponse {
  investigation_id: string;
  provider: string;
  model: string;
  privacy_warning: string;
  preview_digest: string;
  evidence_digest: string;
  sanitized_context: string;
  max_output_tokens: number;
  notice: string;
}

export interface AiConsentRequest {
  approve: boolean;
  preview_digest?: string | null;
  provider?: string | null;
}

export interface AiConsentResponse {
  investigation_id: string;
  provider: string;
  status: 'approved' | 'rejected';
  message: string;
}

export interface AiAnalyzeResponse {
  status: string;
  message?: string | null;
  run?: AiInvestigationDetailResponse | null;
  preview_digest?: string | null;
}
