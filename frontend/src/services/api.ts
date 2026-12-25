import {
  HealthResponse,
  UserResponse,
  TokenResponse,
  UserLoginRequest,
  UserSignupRequest,
  ScanCreateRequest,
  ScanJobResponse,
  ScanSummaryResponse,
  ChatRequest,
  ChatResponse,
  ChatSessionSummaryResponse,
  ChatHistoryResponse,
  CloudPrivacyStatusResponse,
  CloudEvidencePreviewResponse,
  CloudConsentRequest,
  CloudConsentResponse,
  NetworkPacket,
  CaptureEngineStatus,
  CaptureAnalysisResponse,
  CaptureListItem,
  CapturePacketsPageResponse,
  CapturePacketPreview,
  NetworkInterfaceInfo,
  LiveCaptureStartRequest,
  LiveCaptureStatusResponse,
  ClearCapturesResponse,
  InvestigationCreateRequest,
  InvestigationDetail,
  AiAnalyzeResponse,
  AiConsentRequest,
  AiConsentResponse,
  AiInvestigationDetailResponse,
  AiInvestigationSummaryResponse,
  AiPreviewResponse,
  InvestigationEvidenceDetail,
  InvestigationSummary,
} from '../types';

export class ApiError extends Error {
  public readonly status: number;
  public readonly isNetworkOffline: boolean;
  public readonly isUnauthorized: boolean;

  constructor(status: number, message: string, isNetworkOffline: boolean = false) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.isNetworkOffline = isNetworkOffline;
    this.isUnauthorized = status === 401;
  }
}

export const SETTINGS_STORAGE_KEY = 'netscope_app_settings';
export const TOKEN_STORAGE_KEY = 'netscope_access_token';

function getAllowedApiHosts(): Set<string> {
  const hosts = new Set<string>(['localhost', '127.0.0.1', '[::1]', '::1']);
  if (typeof window !== 'undefined' && window.location?.hostname) {
    hosts.add(window.location.hostname.toLowerCase());
  }
  const envUrl = import.meta.env.VITE_API_BASE_URL as string | undefined;
  if (envUrl && envUrl.trim()) {
    try {
      const parsed = new URL(envUrl.trim());
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        hosts.add(parsed.hostname.toLowerCase());
      }
    } catch {
      // ignore invalid env URL
    }
  }
  return hosts;
}

export function validateApiBaseUrl(rawUrl: string): string {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    throw new Error('Backend API URL cannot be empty.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid Backend API URL format. Use http://127.0.0.1:8000 or an authorized HTTPS origin.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// backend API URLs are permitted.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials are not permitted in the backend API URL.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Query parameters and fragments are not permitted in the backend API URL.');
  }
  const allowedHosts = getAllowedApiHosts();
  if (!allowedHosts.has(parsed.hostname.toLowerCase())) {
    throw new Error(
      `Untrusted API host '${parsed.hostname}'. Only localhost/127.0.0.1, the current host, or VITE_API_BASE_URL are allowed.`
    );
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${cleanPath}`;
}

function resolveDefaultBaseUrl(): string {
  const envUrl = import.meta.env.VITE_API_BASE_URL as string | undefined;
  if (envUrl && envUrl.trim()) {
    try {
      return validateApiBaseUrl(envUrl);
    } catch {
      // fallback to loopback default
    }
  }
  return 'http://127.0.0.1:8000';
}

function resolveInitialBaseUrl(): string {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as { apiBaseUrl?: unknown };
      if (typeof parsed.apiBaseUrl === 'string' && parsed.apiBaseUrl.trim()) {
        return validateApiBaseUrl(parsed.apiBaseUrl);
      }
    }
  } catch {
    // ignore invalid localStorage data
  }
  return resolveDefaultBaseUrl();
}

export interface UploadHandle<T> {
  promise: Promise<T>;
  abort: () => void;
}

type UnauthorizedListener = () => void;

class ApiClient {
  private baseUrl: string;
  private unauthorizedListeners = new Set<UnauthorizedListener>();

  constructor() {
    this.baseUrl = resolveInitialBaseUrl().replace(/\/+$/, '');
  }

  public onUnauthorized(listener: UnauthorizedListener): () => void {
    this.unauthorizedListeners.add(listener);
    return () => {
      this.unauthorizedListeners.delete(listener);
    };
  }

  private emitUnauthorized(): void {
    this.unauthorizedListeners.forEach((listener) => {
      try {
        listener();
      } catch {
        // isolate listener errors
      }
    });
  }

  public getDefaultBaseUrl(): string {
    return resolveDefaultBaseUrl();
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  public getBaseHostLabel(): string {
    try {
      const parsed = new URL(this.baseUrl);
      return parsed.host;
    } catch {
      return '127.0.0.1:8000';
    }
  }

  public setBaseUrl(url: string): string {
    const validated = validateApiBaseUrl(url);
    this.baseUrl = validated;
    return validated;
  }

  public getSafeDocsUrl(): string | null {
    try {
      const validated = validateApiBaseUrl(this.baseUrl);
      return `${validated}/docs`;
    } catch {
      return null;
    }
  }

  // The session JWT is stored in an httpOnly cookie by the backend.
  // JavaScript cannot read it, so these helpers are intentionally inert.
  public getToken(): string | null {
    return null;
  }

  public setToken(_token: string): void {
    // No-op: the backend sets the httpOnly session cookie.
  }

  public clearToken(): void {
    // No-op: call logout() to clear the httpOnly session cookie.
  }

  public async logout(): Promise<void> {
    try {
      await this.request<void>('/auth/logout', { method: 'POST' });
    } catch {
      // Ignore logout transport errors; local state is cleared by the caller.
    }
  }

  private async request<T>(
    endpoint: string,
    options: RequestInit = {},
    timeoutMs: number = 10000
  ): Promise<T> {
    let safeBase: string;
    try {
      safeBase = validateApiBaseUrl(this.baseUrl);
    } catch (e: unknown) {
      throw new ApiError(0, e instanceof Error ? e.message : 'Untrusted backend API URL');
    }

    const url = `${safeBase}${endpoint.startsWith('/') ? endpoint : `/${endpoint}`}`;
    const token = this.getToken();

    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(options.headers as Record<string, string> | undefined),
    };

    if (options.body && typeof options.body === 'string' && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }

    if (token && !headers['Authorization']) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const controller = new AbortController();
    const externalSignal = options.signal;
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        throw new ApiError(0, 'Request aborted.');
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(url, {
        ...options,
        headers,
        credentials: 'include',
        redirect: 'manual',
        signal: controller.signal,
      });

      if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
        throw new ApiError(response.status || 302, 'Unexpected API redirect blocked for security.');
      }

      if (response.status === 429) {
        const errDetail = await this.readErrorMessage(response);
        const defaultMsg = endpoint.startsWith('/auth/login')
          ? 'Too many login attempts, try again in a few minutes.'
          : 'Rate limit exceeded. Please wait a moment and try again.';
        throw new ApiError(429, errDetail || defaultMsg);
      }

      if (!response.ok) {
        const errDetail = await this.readErrorMessage(response);
        if (response.status === 401 && !endpoint.startsWith('/auth/login')) {
          this.emitUnauthorized();
        }
        throw new ApiError(
          response.status,
          errDetail ||
            (response.status === 401
              ? 'Invalid credentials or session expired.'
              : response.status === 400
              ? 'Invalid request.'
              : `HTTP ${response.status} ${response.statusText}`)
        );
      }

      if (response.status === 204) {
        return {} as T;
      }

      return (await response.json()) as T;
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        throw err;
      }
      if (externalSignal?.aborted) {
        throw new ApiError(0, 'Request aborted.');
      }
      throw new ApiError(0, 'Backend Offline', true);
    } finally {
      clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  private async readErrorMessage(response: Response): Promise<string> {
    try {
      const data = await response.json();
      if (!data) return '';
      if (typeof data.detail === 'string') return data.detail;
      if (typeof data.error === 'string') return data.error;
      if (data.detail) return JSON.stringify(data.detail);
      return '';
    } catch {
      return '';
    }
  }

  // Health
  public getHealth(signal?: AbortSignal): Promise<HealthResponse> {
    return this.request<HealthResponse>('/', { method: 'GET', signal }, 4000);
  }

  // Auth
  public async login(body: UserLoginRequest): Promise<TokenResponse> {
    const data = await this.request<TokenResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    // The backend stores the session in an httpOnly cookie.
    return data;
  }

  public signup(body: UserSignupRequest): Promise<UserResponse> {
    return this.request<UserResponse>('/auth/signup', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  public getMe(signal?: AbortSignal): Promise<UserResponse> {
    return this.request<UserResponse>('/auth/me', { method: 'GET', signal });
  }

  // Scanner
  public createScan(body: ScanCreateRequest): Promise<ScanJobResponse> {
    return this.request<ScanJobResponse>('/scan', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  public getScanHistory(signal?: AbortSignal): Promise<ScanSummaryResponse[]> {
    return this.request<ScanSummaryResponse[]>('/scan/history', { method: 'GET', signal });
  }

  public getScanById(scanId: string, signal?: AbortSignal): Promise<ScanJobResponse> {
    return this.request<ScanJobResponse>(`/scan/${encodeURIComponent(scanId)}`, {
      method: 'GET',
      signal,
    });
  }

  // Chatbot
  public sendChatMessage(body: ChatRequest): Promise<ChatResponse> {
    return this.request<ChatResponse>(
      '/chat',
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
      45000
    );
  }

  public getChatSessions(signal?: AbortSignal): Promise<ChatSessionSummaryResponse[]> {
    return this.request<ChatSessionSummaryResponse[]>('/chat/sessions', {
      method: 'GET',
      signal,
    });
  }

  public getChatHistory(sessionId: string, signal?: AbortSignal): Promise<ChatHistoryResponse> {
    return this.request<ChatHistoryResponse>(
      `/chat/${encodeURIComponent(sessionId)}/history`,
      { method: 'GET', signal }
    );
  }

  public getCloudStatus(signal?: AbortSignal): Promise<CloudPrivacyStatusResponse> {
    return this.request<CloudPrivacyStatusResponse>('/chat/cloud/status', {
      method: 'GET',
      signal,
    });
  }

  public previewCloudEvidence(body: ChatRequest): Promise<CloudEvidencePreviewResponse> {
    return this.request<CloudEvidencePreviewResponse>(
      '/chat/cloud/preview',
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
      30000
    );
  }

  public submitCloudConsent(body: CloudConsentRequest): Promise<CloudConsentResponse> {
    return this.request<CloudConsentResponse>('/chat/cloud/consent', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  // Packet Capture Analysis
  public getCaptureStatus(signal?: AbortSignal): Promise<CaptureEngineStatus> {
    return this.request<CaptureEngineStatus>('/captures/status', { method: 'GET', signal }, 5000);
  }

  public analyzeSampleCapture(): Promise<CaptureAnalysisResponse> {
    return this.request<CaptureAnalysisResponse>('/captures/sample', { method: 'POST' }, 35000);
  }

  public listCaptures(signal?: AbortSignal): Promise<CaptureListItem[]> {
    return this.request<CaptureListItem[]>('/captures', { method: 'GET', signal });
  }

  public getCaptureSummary(captureId: string, signal?: AbortSignal): Promise<CaptureAnalysisResponse> {
    return this.request<CaptureAnalysisResponse>(
      `/captures/${encodeURIComponent(captureId)}`,
      { method: 'GET', signal }
    );
  }

  public getCapturePackets(
    captureId: string,
    params: {
      page?: number;
      page_size?: number;
      protocol?: string;
      ip?: string;
      search?: string;
      order?: 'asc' | 'desc';
    } = {},
    signal?: AbortSignal
  ): Promise<CapturePacketsPageResponse> {
    const query = new URLSearchParams();
    if (params.page) query.set('page', String(params.page));
    if (params.page_size) query.set('page_size', String(params.page_size));
    if (params.protocol && params.protocol !== 'ALL') query.set('protocol', params.protocol);
    if (params.ip && params.ip.trim()) query.set('ip', params.ip.trim());
    if (params.search && params.search.trim()) query.set('search', params.search.trim());
    if (params.order) query.set('order', params.order);
    const qs = query.toString();
    return this.request<CapturePacketsPageResponse>(
      `/captures/${encodeURIComponent(captureId)}/packets${qs ? `?${qs}` : ''}`,
      { method: 'GET', signal }
    );
  }

  public getCaptureInterfaces(signal?: AbortSignal): Promise<NetworkInterfaceInfo[]> {
    return this.request<NetworkInterfaceInfo[]>(
      '/captures/interfaces',
      { method: 'GET', signal },
      10000
    );
  }

  public getLiveCaptureStatus(signal?: AbortSignal): Promise<LiveCaptureStatusResponse> {
    return this.request<LiveCaptureStatusResponse>(
      '/captures/live/status',
      { method: 'GET', signal },
      5000
    );
  }

  public startLiveCapture(body: LiveCaptureStartRequest): Promise<LiveCaptureStatusResponse> {
    return this.request<LiveCaptureStatusResponse>(
      '/captures/live/start',
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
      15000
    );
  }

  public stopLiveCapture(): Promise<CaptureAnalysisResponse> {
    return this.request<CaptureAnalysisResponse>('/captures/live/stop', { method: 'POST' }, 15000);
  }

  public clearAllCaptures(): Promise<ClearCapturesResponse> {
    return this.request<ClearCapturesResponse>('/captures', { method: 'DELETE' }, 15000);
  }

  public deleteCapture(captureId: string): Promise<ClearCapturesResponse> {
    return this.request<ClearCapturesResponse>(
      `/captures/${encodeURIComponent(captureId)}`,
      { method: 'DELETE' },
      15000
    );
  }

  // Deterministic Investigation Engine (Phase 2C.1)
  public listInvestigations(signal?: AbortSignal): Promise<InvestigationSummary[]> {
    return this.request<InvestigationSummary[]>('/investigations', { method: 'GET', signal });
  }

  public createInvestigation(body: InvestigationCreateRequest): Promise<InvestigationDetail> {
    return this.request<InvestigationDetail>(
      '/investigations',
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
      30000
    );
  }

  public getInvestigation(
    investigationId: string,
    signal?: AbortSignal
  ): Promise<InvestigationDetail> {
    return this.request<InvestigationDetail>(
      `/investigations/${encodeURIComponent(investigationId)}`,
      { method: 'GET', signal }
    );
  }

  public getInvestigationEvidence(
    investigationId: string,
    signal?: AbortSignal
  ): Promise<InvestigationEvidenceDetail[]> {
    return this.request<InvestigationEvidenceDetail[]>(
      `/investigations/${encodeURIComponent(investigationId)}/evidence`,
      { method: 'GET', signal }
    );
  }

  public getInvestigationPackage(
    investigationId: string,
    signal?: AbortSignal
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/investigations/${encodeURIComponent(investigationId)}/package`,
      { method: 'GET', signal }
    );
  }

  // AI Investigation (Phase 2C.2)
  public aiPreviewInvestigation(
    investigationId: string,
    signal?: AbortSignal
  ): Promise<AiPreviewResponse> {
    return this.request<AiPreviewResponse>(
      "/investigations/" + encodeURIComponent(investigationId) + "/ai/preview",
      { method: 'POST', signal },
      30000
    );
  }

  public aiConsentInvestigation(
    investigationId: string,
    body: AiConsentRequest,
    signal?: AbortSignal
  ): Promise<AiConsentResponse> {
    return this.request<AiConsentResponse>(
      "/investigations/" + encodeURIComponent(investigationId) + "/ai/consent",
      { method: 'POST', body: JSON.stringify(body), signal },
      30000
    );
  }

  public listAiRuns(
    investigationId: string,
    signal?: AbortSignal
  ): Promise<AiInvestigationSummaryResponse[]> {
    return this.request<AiInvestigationSummaryResponse[]>(
      "/investigations/" + encodeURIComponent(investigationId) + "/ai/runs",
      { method: 'GET', signal },
      30000
    );
  }

  public getAiRun(
    investigationId: string,
    runId: string,
    signal?: AbortSignal
  ): Promise<AiInvestigationDetailResponse> {
    return this.request<AiInvestigationDetailResponse>(
      "/investigations/" + encodeURIComponent(investigationId) + "/ai/runs/" + encodeURIComponent(runId),
      { method: 'GET', signal },
      30000
    );
  }

  public aiAnalyzeInvestigation(
    investigationId: string,
    body?: { request_digest?: string; provider_override?: string },
    signal?: AbortSignal
  ): Promise<AiAnalyzeResponse> {
    return this.request<AiAnalyzeResponse>(
      "/investigations/" + encodeURIComponent(investigationId) + "/ai/analyze",
      { method: 'POST', body: JSON.stringify(body ?? {}), signal },
      30000
    );
  }

  public transformCapturePacketToNetworkPacket(
    pkt: CapturePacketPreview,
    suspiciousPorts?: Set<number>
  ): NetworkPacket {
    const upperProto = (pkt.protocol || 'TCP').toUpperCase();
    const knownProtos = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'SSH', 'FTP', 'ARP'] as const;
    const mappedProto: NetworkPacket['protocol'] =
      upperProto === 'TLS'
        ? 'HTTPS'
        : (knownProtos as readonly string[]).includes(upperProto)
        ? (upperProto as NetworkPacket['protocol'])
        : 'OTHER';

    const dport = pkt.dest_port ?? 0;
    const isSuspicious = Boolean(
      (suspiciousPorts && dport && suspiciousPorts.has(dport)) ||
        [23, 4444].includes(dport) ||
        (pkt.tcp_flags && pkt.tcp_flags.includes('RST'))
    );

    return {
      id: `cap-${pkt.id ?? pkt.frame_number}`,
      capturePacketId: pkt.id,
      frameNumber: pkt.frame_number,
      timestamp: `${pkt.timestamp.toFixed(4)}s`,
      protocol: mappedProto,
      sourceIp: pkt.source_ip || '-',
      sourcePort: pkt.source_port ?? 0,
      destIp: pkt.dest_ip || '-',
      destPort: pkt.dest_port ?? 0,
      packetLength: pkt.length,
      packetInfo: pkt.info || `${pkt.protocol} frame #${pkt.frame_number}`,
      status: isSuspicious ? 'SUSPICIOUS' : 'NORMAL',
      tcpFlags: pkt.tcp_flags || undefined,
    };
  }

  public uploadCaptureWithHandle(
    file: File,
    onProgress?: (percent: number, loaded: number, total: number) => void
  ): UploadHandle<CaptureAnalysisResponse> {
    let xhr: XMLHttpRequest | null = null;

    const promise = new Promise<CaptureAnalysisResponse>((resolve, reject) => {
      let safeBase: string;
      try {
        safeBase = validateApiBaseUrl(this.baseUrl);
      } catch (e: unknown) {
        reject(new ApiError(0, e instanceof Error ? e.message : 'Untrusted backend API URL'));
        return;
      }

      const url = `${safeBase}/captures/upload`;
      xhr = new XMLHttpRequest();
      xhr.open('POST', url, true);
      xhr.withCredentials = true;
      xhr.timeout = 60000;

      const token = this.getToken();
      if (token) {
        xhr.setRequestHeader('Authorization', `Bearer ${token}`);
      }
      xhr.setRequestHeader('Accept', 'application/json');

      xhr.upload.onprogress = (event: ProgressEvent) => {
        if (event.lengthComputable && onProgress) {
          const percent = Math.min(100, Math.round((event.loaded / event.total) * 100));
          onProgress(percent, event.loaded, event.total);
        }
      };

      xhr.onload = () => {
        if (!xhr) return;
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            const parsed = JSON.parse(xhr.responseText) as CaptureAnalysisResponse;
            resolve(parsed);
          } catch {
            reject(new ApiError(xhr.status, 'Invalid JSON response returned from capture engine.'));
          }
          return;
        }

        if (xhr.status === 401) {
          this.emitUnauthorized();
        }

        if (xhr.status === 429) {
          reject(new ApiError(429, 'Too many capture upload attempts, try again in a few minutes.'));
          return;
        }

        let errDetail = '';
        try {
          const errJson = JSON.parse(xhr.responseText);
          if (errJson) {
            errDetail =
              typeof errJson.detail === 'string'
                ? errJson.detail
                : typeof errJson.error === 'string'
                ? errJson.error
                : errJson.detail
                ? JSON.stringify(errJson.detail)
                : '';
          }
        } catch {
          // non-JSON
        }

        reject(
          new ApiError(
            xhr.status,
            errDetail ||
              (xhr.status === 401
                ? 'Authentication required or session expired. Please sign in.'
                : xhr.status === 413
                ? 'Capture file exceeds the maximum allowed limit.'
                : `HTTP ${xhr.status} ${xhr.statusText || 'Upload Error'}`)
          )
        );
      };

      xhr.onerror = () => {
        reject(new ApiError(0, 'Backend Offline', true));
      };

      xhr.onabort = () => {
        reject(new ApiError(0, 'Upload cancelled.'));
      };

      xhr.ontimeout = () => {
        reject(new ApiError(504, 'Capture upload and analysis timed out.'));
      };

      const formData = new FormData();
      formData.append('file', file, file.name);
      xhr.send(formData);
    });

    return {
      promise,
      abort: () => {
        xhr?.abort();
      },
    };
  }
}

export const api = new ApiClient();
