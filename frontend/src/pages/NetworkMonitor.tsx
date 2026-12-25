import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Activity,
  Radio,
  RefreshCw,
  Play,
  Square,
  Pause,
  Bot,
  Send,
  Layers,
  ChevronLeft,
  ChevronRight,
  Globe,
  AlertCircle,
  FileSearch,
  X,
  Sparkles,
  Trash2,
  Network,
  ShieldAlert,
} from 'lucide-react';
import { MetricCard } from '../components/MetricCard';
import {
  NetworkPacket,
  ScanJobResponse,
  ChatMessageResponse,
  CloudPrivacyStatusResponse,
  CloudEvidencePreviewResponse,
  formatBytes,
} from '../types';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useCapture } from '../context/CaptureContext';
import { useSettings } from '../context/SettingsContext';
import { useNotifications } from '../context/NotificationContext';

interface NetworkMonitorProps {
  apiOnline: boolean;
  globalSearchQuery: string;
  initialScanId?: string | null;
  onClearInitialScanId?: () => void;
}

let nextLocalMsgId = -1;
const CHAT_SESSION_STORAGE_KEY = 'netscope_chat_session_id';
const CHAT_GREETING: ChatMessageResponse = {
  id: 0,
  role: 'assistant',
  content:
    'Hello Investigator. I am Netscope AI Assistant. Ask me about connected devices, communicating IPs, TCP/UDP counts, protocols, suspicious patterns, or click any packet row to analyze it.',
  created_at: new Date().toISOString(),
};

export const NetworkMonitor: React.FC<NetworkMonitorProps> = ({
  apiOnline,
  globalSearchQuery,
  initialScanId,
  onClearInitialScanId,
}) => {
  const { currentUser } = useAuth();
  const { settings } = useSettings();
  const { addNotification } = useNotifications();
  const {
    activeCaptureId,
    captures,
    activeSummary,
    interfaces,
    loadingInterfaces,
    interfacesError,
    liveStatus,
    isLiveCapturing,
    liveActionLoading,
    captureError,
    setActiveCaptureId,
    refreshInterfaces,
    startLiveCapture,
    stopLiveCapture,
    clearAllPackets,
  } = useCapture();

  const [selectedInterface, setSelectedInterface] = useState<string>('');
  const [captureTargetFilter, setCaptureTargetFilter] = useState<string>('');
  const [captureActionError, setCaptureActionError] = useState<string | null>(null);
  const [captureStatusBanner, setCaptureStatusBanner] = useState<string | null>(null);
  const [clearModalOpen, setClearModalOpen] = useState<boolean>(false);

  const [packets, setPackets] = useState<NetworkPacket[]>([]);
  const [selectedPacket, setSelectedPacket] = useState<NetworkPacket | null>(null);
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const [loadingPackets, setLoadingPackets] = useState<boolean>(false);
  const [packetsError, setPacketsError] = useState<string | null>(null);

  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [localSearch, setLocalSearch] = useState<string>('');
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [totalPages, setTotalPages] = useState<number>(1);
  const [filteredTotal, setFilteredTotal] = useState<number>(0);
  const pageSize = 25;

  // Store suspicious ports in a ref so 1.5s summary polling never forces packet table flicker
  const suspiciousPortsRef = useRef<Set<number>>(new Set());
  useEffect(() => {
    suspiciousPortsRef.current = new Set<number>(
      (activeSummary?.suspicious_activity || [])
        .map((f) => f.dest_port)
        .filter((p): p is number => typeof p === 'number' && p > 0)
    );
  }, [activeSummary?.suspicious_activity]);

  const [scanTargetInput, setScanTargetInput] = useState<string>('127.0.0.1');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanMessage, setScanMessage] = useState<string | null>(null);
  const [scanIsError, setScanIsError] = useState<boolean>(false);
  const [latestScanJob, setLatestScanJob] = useState<ScanJobResponse | null>(null);
  const [showHostScanPanel, setShowHostScanPanel] = useState<boolean>(false);
  const scanPollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const mountedRef = useRef<boolean>(true);

  const [chatSessionId, setChatSessionId] = useState<string | null>(null);
  const [chatMessages, setChatMessages] = useState<ChatMessageResponse[]>([CHAT_GREETING]);
  const [chatInput, setChatInput] = useState<string>('');
  const [chatLoading, setChatLoading] = useState<boolean>(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [cloudStatus, setCloudStatus] = useState<CloudPrivacyStatusResponse | null>(null);
  const [cloudPreview, setCloudPreview] = useState<CloudEvidencePreviewResponse | null>(null);
  const [pendingCloudRequest, setPendingCloudRequest] = useState<{
    message: string;
    tempId: number;
    captureId?: string;
    selectedPacketId?: number;
  } | null>(null);
  const chatMessagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (scanPollRef.current) {
        clearInterval(scanPollRef.current);
        scanPollRef.current = null;
      }
    };
  }, []);

  // Cloud AI is optional: any status failure keeps chat in local-only mode.
  useEffect(() => {
    let cancelled = false;
    if (!currentUser || !apiOnline) {
      setCloudStatus(null);
      return () => {
        cancelled = true;
      };
    }
    api
      .getCloudStatus()
      .then((status) => {
        if (!cancelled) setCloudStatus(status);
      })
      .catch(() => {
        if (!cancelled) setCloudStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, [currentUser, apiOnline]);

  // Keep selectedInterface valid whenever interfaces list updates
  useEffect(() => {
    if (interfaces.length === 0) {
      if (selectedInterface) setSelectedInterface('');
      return;
    }
    const stillExists = interfaces.some((i) => i.id === selectedInterface);
    if (!selectedInterface || !stillExists) {
      const preferred =
        interfaces.find((i) => !i.is_loopback && /wi-fi|ethernet/i.test(i.name)) || interfaces[0];
      setSelectedInterface(preferred.id);
    }
  }, [interfaces, selectedInterface]);

  useEffect(() => {
    chatMessagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [chatMessages, chatLoading]);

  // Restore the signed-in operator's persisted chat session after navigation or refresh
  useEffect(() => {
    let cancelled = false;

    if (!currentUser) {
      setChatSessionId(null);
      setChatMessages([CHAT_GREETING]);
      try {
        localStorage.removeItem(CHAT_SESSION_STORAGE_KEY);
      } catch {
        // ignore storage errors
      }
      return () => {
        cancelled = true;
      };
    }

    if (!apiOnline) {
      return () => {
        cancelled = true;
      };
    }

    void (async () => {
      try {
        const sessions = await api.getChatSessions();
        if (cancelled || sessions.length === 0) return;
        let storedId: string | null = null;
        try {
          storedId = localStorage.getItem(CHAT_SESSION_STORAGE_KEY);
        } catch {
          storedId = null;
        }
        const chosen = sessions.find((s) => s.id === storedId) || sessions[0];
        const history = await api.getChatHistory(chosen.id);
        if (cancelled || history.messages.length === 0) return;
        setChatSessionId(chosen.id);
        setChatMessages([CHAT_GREETING, ...history.messages]);
        try {
          localStorage.setItem(CHAT_SESSION_STORAGE_KEY, chosen.id);
        } catch {
          // ignore storage errors
        }
      } catch {
        // Keep the local greeting when chat history is unavailable
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [currentUser, apiOnline]);

  const effectiveSearch = (localSearch || globalSearchQuery).trim();

  useEffect(() => {
    setCurrentPage(1);
  }, [activeCaptureId, protocolFilter, effectiveSearch]);

  const fetchPacketsPage = useCallback(
    async (silent: boolean = false, signal?: AbortSignal) => {
      if (!currentUser || !apiOnline || !activeCaptureId) {
        setPackets([]);
        setFilteredTotal(0);
        setTotalPages(1);
        setPacketsError(null);
        return;
      }

      if (!silent) {
        setLoadingPackets(true);
      }
      setPacketsError(null);

      try {
        const pageData = await api.getCapturePackets(
          activeCaptureId,
          {
            page: currentPage,
            page_size: pageSize,
            protocol: protocolFilter,
            search: effectiveSearch || undefined,
            order: isLiveCapturing ? 'desc' : 'asc',
          },
          signal
        );

        if (signal?.aborted || !mountedRef.current) return;
        const suspPorts = suspiciousPortsRef.current;
        setPackets(
          pageData.packets.map((pkt) => api.transformCapturePacketToNetworkPacket(pkt, suspPorts))
        );
        setFilteredTotal(pageData.filtered_total);
        setTotalPages(pageData.total_pages);
      } catch (err: unknown) {
        if (signal?.aborted || !mountedRef.current) return;
        setPacketsError(err instanceof Error ? err.message : 'Failed to load captured packets.');
      } finally {
        if (!silent && !signal?.aborted && mountedRef.current) {
          setLoadingPackets(false);
        }
      }
    },
    [currentUser, apiOnline, activeCaptureId, currentPage, protocolFilter, effectiveSearch, isLiveCapturing]
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchPacketsPage(false, controller.signal);
    return () => controller.abort();
  }, [fetchPacketsPage]);

  useEffect(() => {
    if (!currentUser || !apiOnline || !activeCaptureId || !isLiveCapturing || isPaused) {
      return;
    }
    const timer = setInterval(() => {
      void fetchPacketsPage(true);
    }, 1500);
    return () => clearInterval(timer);
  }, [currentUser, apiOnline, activeCaptureId, isLiveCapturing, isPaused, fetchPacketsPage]);

  const startScanPolling = useCallback((jobId: string) => {
    if (scanPollRef.current) {
      clearInterval(scanPollRef.current);
      scanPollRef.current = null;
    }
    let attempts = 0;
    const maxAttempts = 120;
    scanPollRef.current = setInterval(() => {
      attempts++;
      void (async () => {
        try {
          const updated = await api.getScanById(jobId);
          if (!mountedRef.current) return;
          if (
            updated.status === 'completed' ||
            updated.status === 'failed' ||
            attempts > maxAttempts
          ) {
            if (scanPollRef.current) {
              clearInterval(scanPollRef.current);
              scanPollRef.current = null;
            }
            setIsScanning(false);
            setLatestScanJob(updated);
            if (updated.status === 'failed') {
              setScanIsError(true);
              setScanMessage(`Host scan failed: ${updated.error_message || 'Unknown error'}`);
            } else if (updated.status === 'completed') {
              setScanIsError(false);
              setScanMessage(
                `Host scan completed on ${updated.target}: ${updated.results.length} open port(s) discovered.`
              );
            } else {
              setScanIsError(false);
              setScanMessage(
                `Scan ${updated.id.slice(0, 8)} is still running. Click Refresh Results to check again.`
              );
            }
          }
        } catch {
          if (scanPollRef.current) {
            clearInterval(scanPollRef.current);
            scanPollRef.current = null;
          }
          if (mountedRef.current) setIsScanning(false);
        }
      })();
    }, 1000);
  }, []);

  const fetchLatestScan = useCallback(
    async (targetScanId?: string | null) => {
      if (!currentUser || !apiOnline) {
        setLatestScanJob(null);
        return;
      }
      try {
        if (targetScanId) {
          const specific = await api.getScanById(targetScanId);
          if (mountedRef.current) {
            setLatestScanJob(specific);
            setShowHostScanPanel(true);
            if (specific.status === 'pending' || specific.status === 'running') {
              setIsScanning(true);
              setScanIsError(false);
              setScanMessage(
                `Host scan ${specific.id.slice(0, 8)} in progress for ${specific.target}...`
              );
              startScanPolling(specific.id);
            }
          }
          return;
        }
        const history = await api.getScanHistory();
        if (!mountedRef.current) return;
        if (history.length > 0) {
          const fullScan = await api.getScanById(history[0].id);
          if (mountedRef.current) setLatestScanJob(fullScan);
        } else {
          setLatestScanJob(null);
        }
      } catch {
        // leave existing scan panel state intact
      }
    },
    [currentUser, apiOnline, startScanPolling]
  );

  useEffect(() => {
    if (initialScanId) {
      void fetchLatestScan(initialScanId).finally(() => {
        onClearInitialScanId?.();
      });
    } else {
      void fetchLatestScan(null);
    }
  }, [initialScanId, fetchLatestScan, onClearInitialScanId]);

  useEffect(() => {
    if (!clearModalOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setClearModalOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [clearModalOpen]);

  const handleStartLiveCapture = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isLiveCapturing || liveActionLoading) return;
    if (!currentUser) {
      setCaptureActionError('Please sign in to start live packet capture.');
      return;
    }
    if (!currentUser.is_admin) {
      setCaptureActionError('Administrator privileges are required to start live packet capture.');
      return;
    }
    if (!selectedInterface) {
      setCaptureActionError('Select a network interface before starting capture.');
      return;
    }

    setCaptureActionError(null);
    setCaptureStatusBanner(null);
    setIsPaused(false);
    setCurrentPage(1);

    try {
      const status = await startLiveCapture({
        interface: selectedInterface,
        target_filter: captureTargetFilter.trim() || undefined,
      });
      setCaptureStatusBanner(
        `Live capture started on ${status.interface_name || selectedInterface}${
          status.target_filter ? ` (filter: ${status.target_filter})` : ''
        }.`
      );
      addNotification('Live Capture Started', `Capturing on ${status.interface_name || selectedInterface}`, 'success');
    } catch (err: unknown) {
      setCaptureActionError(err instanceof Error ? err.message : 'Failed to start live capture.');
    }
  };

  const handleStopLiveCapture = async () => {
    setCaptureActionError(null);
    try {
      const summary = await stopLiveCapture();
      setCaptureStatusBanner(
        `Capture stopped: ${summary.total_packets} packets (${formatBytes(summary.total_bytes)}) persisted to SQLite.`
      );
      await fetchPacketsPage(false);
    } catch (err: unknown) {
      setCaptureActionError(err instanceof Error ? err.message : 'Failed to stop live capture.');
    }
  };

  const handleConfirmClearAllPackets = async () => {
    setCaptureActionError(null);
    try {
      const res = await clearAllPackets();
      setClearModalOpen(false);
      setPackets([]);
      setSelectedPacket(null);
      setFilteredTotal(0);
      setTotalPages(1);
      setCurrentPage(1);
      setCaptureStatusBanner(res.message);
      addNotification('Packets Cleared', res.message, 'info');
    } catch (err: unknown) {
      setClearModalOpen(false);
      setCaptureActionError(err instanceof Error ? err.message : 'Failed to clear packets.');
    }
  };

  const handleLaunchTargetScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isScanning) return;
    if (!currentUser) {
      setScanIsError(true);
      setScanMessage('Please sign in to launch host discovery scans.');
      return;
    }
    const target = scanTargetInput.trim();
    if (!target) {
      setScanIsError(true);
      setScanMessage('Please enter a valid target IP, hostname, or CIDR range.');
      return;
    }

    if (scanPollRef.current) {
      clearInterval(scanPollRef.current);
      scanPollRef.current = null;
    }

    setIsScanning(true);
    setScanIsError(false);
    setScanMessage(null);
    setShowHostScanPanel(true);

    try {
      const job = await api.createScan({ target, timeout: settings.defaultScanTimeout });
      setScanMessage(`Host discovery scan ${job.id.slice(0, 8)} started for ${job.target}...`);
      startScanPolling(job.id);
    } catch (err: unknown) {
      setIsScanning(false);
      setScanIsError(true);
      setScanMessage(`Scan error: ${err instanceof Error ? err.message : 'Unknown error'}`);
    }
  };

  const handleSendMessage = async (textToSend?: string, overridePacketId?: number) => {
    const message = (textToSend || chatInput).trim();
    if (!message || chatLoading || cloudPreview) return;

    if (!currentUser) {
      setChatError('Authentication required. Sign in via Topbar to interact with Netscope AI.');
      return;
    }

    setChatError(null);
    if (!textToSend) {
      setChatInput('');
    }

    const tempId = nextLocalMsgId--;
    const userMsg: ChatMessageResponse = {
      id: tempId,
      role: 'user',
      content: message,
      created_at: new Date().toISOString(),
    };
    setChatMessages((prev) => [...prev, userMsg]);
    setChatLoading(true);

    const effectivePacketId = overridePacketId ?? selectedPacket?.capturePacketId;
    const captureId = activeCaptureId || undefined;

    try {
      if (cloudStatus?.cloud_configured) {
        // Show the exact sanitized request before anything is sent to the cloud provider.
        const preview = await api.previewCloudEvidence({
          message,
          session_id: chatSessionId || undefined,
          capture_id: captureId,
          selected_packet_id: effectivePacketId,
        });
        if (!mountedRef.current) return;
        setChatSessionId(preview.session_id);
        try {
          localStorage.setItem(CHAT_SESSION_STORAGE_KEY, preview.session_id);
        } catch {
          // ignore storage errors
        }
        setPendingCloudRequest({
          message,
          tempId,
          captureId,
          selectedPacketId: effectivePacketId,
        });
        setCloudPreview(preview);
        return;
      }

      const response = await api.sendChatMessage({
        message,
        session_id: chatSessionId || undefined,
        capture_id: captureId,
        selected_packet_id: effectivePacketId,
      });

      if (!mountedRef.current) return;
      setChatSessionId(response.session_id);
      try {
        localStorage.setItem(CHAT_SESSION_STORAGE_KEY, response.session_id);
      } catch {
        // ignore storage errors
      }
      setChatMessages((prev) => [...prev, response.message]);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setChatMessages((prev) => prev.filter((m) => m.id !== tempId));
      setChatError(err instanceof Error ? err.message : 'Error communicating with AI assistant.');
    } finally {
      if (mountedRef.current) setChatLoading(false);
    }
  };

  const completePendingChat = async (
    pending: { message: string; tempId: number; captureId?: string; selectedPacketId?: number },
    sessionId: string
  ) => {
    const response = await api.sendChatMessage({
      message: pending.message,
      session_id: sessionId,
      capture_id: pending.captureId,
      selected_packet_id: pending.selectedPacketId,
    });
    if (!mountedRef.current) return;
    setChatSessionId(response.session_id);
    try {
      localStorage.setItem(CHAT_SESSION_STORAGE_KEY, response.session_id);
    } catch {
      // ignore storage errors
    }
    setChatMessages((prev) => [...prev, response.message]);
  };

  const handleApproveCloudTransmission = async () => {
    if (!cloudPreview || !pendingCloudRequest || chatLoading) return;
    const preview = cloudPreview;
    const pending = pendingCloudRequest;
    setChatLoading(true);
    setChatError(null);
    try {
      await api.submitCloudConsent({
        session_id: preview.session_id,
        provider: preview.provider,
        preview_digest: preview.preview_digest,
        approve: true,
      });
      await completePendingChat(pending, preview.session_id);
      if (!mountedRef.current) return;
      setCloudPreview(null);
      setPendingCloudRequest(null);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setChatMessages((prev) => prev.filter((m) => m.id !== pending.tempId));
      setCloudPreview(null);
      setPendingCloudRequest(null);
      setChatError(
        err instanceof Error ? err.message : 'Unable to send approved evidence to the cloud provider.'
      );
    } finally {
      if (mountedRef.current) setChatLoading(false);
    }
  };

  const handleRejectCloudTransmission = async () => {
    if (!cloudPreview || !pendingCloudRequest || chatLoading) return;
    const preview = cloudPreview;
    const pending = pendingCloudRequest;
    setChatLoading(true);
    setChatError(null);
    try {
      try {
        await api.submitCloudConsent({
          session_id: preview.session_id,
          provider: preview.provider,
          preview_digest: preview.preview_digest,
          approve: false,
        });
      } catch {
        // Rejection is local; continue with local analysis even if the revoke call fails.
      }
      await completePendingChat(pending, preview.session_id);
      if (!mountedRef.current) return;
      setCloudPreview(null);
      setPendingCloudRequest(null);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setChatMessages((prev) => prev.filter((m) => m.id !== pending.tempId));
      setCloudPreview(null);
      setPendingCloudRequest(null);
      setChatError(err instanceof Error ? err.message : 'Error communicating with AI assistant.');
    } finally {
      if (mountedRef.current) setChatLoading(false);
    }
  };

  const handleExplainPacket = (packet: NetworkPacket) => {
    const prompt = `Please inspect and explain this network packet:
• Protocol: ${packet.protocol}
• Source Socket: ${packet.sourceIp}:${packet.sourcePort}
• Destination Socket: ${packet.destIp}:${packet.destPort}
• Length: ${packet.packetLength} bytes
• Details: ${packet.packetInfo}
• Status: ${packet.status}

Is this normal traffic or does it indicate potential suspicious activity?`;

    void handleSendMessage(prompt, packet.capturePacketId);
  };

  const totalCapturedPackets = activeSummary?.total_packets ?? 0;
  const totalCapturedBytes = activeSummary?.total_bytes ?? 0;
  const durationSec = activeSummary?.duration_seconds ?? 0;
  const throughputRate =
    durationSec > 0 && totalCapturedBytes > 0
      ? `${formatBytes(totalCapturedBytes / durationSec)}/s`
      : formatBytes(totalCapturedBytes);

  const uniqueEndpoints = activeSummary
    ? new Set([
        ...activeSummary.source_ips.map((i) => i.ip),
        ...activeSummary.dest_ips.map((i) => i.ip),
      ]).size
    : 0;

  const tcpCount = activeSummary?.tcp_stats.total_packets ?? 0;
  const udpCount = activeSummary?.udp_stats.total_packets ?? 0;
  const chatDisabled = !currentUser || !apiOnline || chatLoading || Boolean(cloudPreview);

  return (
    <>
      <div className="netscope-hero-banner">
        <div className="hero-banner-left">
          <div className="hero-icon-container">
            <Activity size={30} />
          </div>
          <div className="hero-titles">
            <h1 className="hero-title">Network Monitor</h1>
            <p className="hero-subtitle">
              Authorized Live Packet Capture &amp; Deep Packet Inspection —{' '}
              <strong>TShark · Npcap · SQLite</strong>
            </p>
          </div>
        </div>
        <div
          className="hero-badge-container"
          style={{ display: 'flex', gap: '8px', alignItems: 'center' }}
        >
          <span className={`hero-pill-badge ${isLiveCapturing ? 'red-accent' : ''}`}>
            <Radio size={12} className="status-dot" style={{ width: '8px', height: '8px' }} />
            {isLiveCapturing
              ? isPaused
                ? `Capturing (Stream Paused · ${liveStatus?.packets_captured ?? totalCapturedPackets} pkts)`
                : `Live Capturing · ${liveStatus?.packets_captured ?? totalCapturedPackets} pkts`
              : activeSummary
              ? `Loaded: ${activeSummary.filename}`
              : 'Capture Idle'}
          </span>
        </div>
      </div>

      <div className="metrics-grid-4">
        <MetricCard
          label="Real-Time Traffic"
          value={apiOnline ? (totalCapturedBytes > 0 ? throughputRate : '0 B') : '--'}
          icon={Activity}
          subtitle={
            activeSummary
              ? `${formatBytes(totalCapturedBytes)} total (${activeSummary.duration_seconds.toFixed(1)}s)`
              : 'No capture data loaded'
          }
        />

        <MetricCard
          label="Active Connections"
          value={apiOnline ? uniqueEndpoints : '--'}
          icon={Globe}
          subtitle={
            activeSummary
              ? `${activeSummary.source_ips.length} src · ${activeSummary.dest_ips.length} dst observed IPs`
              : '0 observed endpoints'
          }
        />

        <MetricCard
          label="Packets Captured"
          value={apiOnline ? totalCapturedPackets.toLocaleString() : '--'}
          icon={Layers}
          subtitle={
            activeSummary
              ? `TCP: ${tcpCount} · UDP: ${udpCount} · ${activeSummary.engine.toUpperCase()}`
              : '0 stored frames'
          }
        />

        <MetricCard
          label="Capture Status"
          value={
            !apiOnline
              ? 'Offline'
              : isLiveCapturing
              ? 'Capturing'
              : activeSummary
              ? activeSummary.severity || 'LOW'
              : 'Idle'
          }
          icon={ShieldAlert}
          subtitle={
            isLiveCapturing
              ? `Interface: ${liveStatus?.interface_name || 'Active'}`
              : activeSummary
              ? `${activeSummary.suspicious_activity.length} suspicious finding(s)`
              : 'Ready for authorized capture'
          }
        />
      </div>

      <div className="panel-card" style={{ padding: '16px 20px' }}>
        <form
          onSubmit={handleStartLiveCapture}
          style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: '175px' }}>
            <Network size={18} color="var(--accent-red)" />
            <span style={{ fontWeight: 700, fontSize: '13.5px' }}>Live Packet Capture:</span>
          </div>

          <select
            className="form-input"
            style={{ minWidth: '240px', maxWidth: '320px' }}
            value={selectedInterface}
            onChange={(e) => setSelectedInterface(e.target.value)}
            disabled={!currentUser?.is_admin || isLiveCapturing || loadingInterfaces}
            aria-label="Network Interface"
          >
            {!currentUser?.is_admin ? (
              <option value="">Admin role required for live capture</option>
            ) : interfaces.length === 0 ? (
              <option value="">
                {loadingInterfaces ? 'Detecting interfaces...' : 'No interfaces detected'}
              </option>
            ) : (
              interfaces.map((iface) => (
                <option key={iface.id} value={iface.id}>
                  {iface.id}. {iface.name} {iface.is_loopback ? '(Loopback)' : ''}
                </option>
              ))
            )}
          </select>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void refreshInterfaces()}
            disabled={!currentUser?.is_admin || isLiveCapturing || loadingInterfaces}
            title="Refresh Network Interfaces"
            aria-label="Refresh Network Interfaces"
          >
            <RefreshCw size={13} className={loadingInterfaces ? 'spin' : ''} />
          </button>

          <input
            type="text"
            className="form-input mono"
            style={{ width: '230px' }}
            aria-label="Optional IP or CIDR capture filter"
            placeholder="Optional IP/CIDR filter (e.g. 127.0.0.1)"
            value={captureTargetFilter}
            onChange={(e) => setCaptureTargetFilter(e.target.value)}
            disabled={!currentUser?.is_admin || isLiveCapturing}
          />

          {!isLiveCapturing ? (
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={liveActionLoading || !currentUser?.is_admin || !apiOnline || !selectedInterface}
            >
              <Play size={13} />
              <span>{liveActionLoading ? 'Starting...' : 'Start Capture'}</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => void handleStopLiveCapture()}
              disabled={liveActionLoading}
            >
              <Square size={13} />
              <span>{liveActionLoading ? 'Stopping...' : 'Stop Capture'}</span>
            </button>
          )}

          {isLiveCapturing && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setIsPaused((p) => !p)}
            >
              {isPaused ? <Play size={13} /> : <Pause size={13} />}
              <span>{isPaused ? 'Resume Stream' : 'Pause Stream'}</span>
            </button>
          )}

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void fetchPacketsPage(false)}
            disabled={loadingPackets}
          >
            <RefreshCw size={13} className={loadingPackets ? 'spin' : ''} />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            className="btn btn-sm"
            style={{
              marginLeft: 'auto',
              backgroundColor: '#FEF2F2',
              color: '#B91C1C',
              border: '1px solid #FECACA',
              fontWeight: 700,
            }}
            onClick={() => setClearModalOpen(true)}
            disabled={liveActionLoading || !currentUser || !apiOnline}
          >
            <Trash2 size={13} />
            <span>CLEAR ALL PACKETS</span>
          </button>
        </form>

        {captures.length > 0 && (
          <div
            style={{
              marginTop: '12px',
              paddingTop: '10px',
              borderTop: '1px solid var(--border-subtle)',
              display: 'flex',
              alignItems: 'center',
              gap: '10px',
              flexWrap: 'wrap',
              fontSize: '12px',
            }}
          >
            <span style={{ fontWeight: 600, color: 'var(--text-secondary)' }}>Active Capture:</span>
            <select
              className="form-input"
              aria-label="Active Capture"
              style={{ height: '30px', fontSize: '12px', padding: '0 8px', maxWidth: '300px' }}
              value={activeCaptureId || ''}
              onChange={(e) => setActiveCaptureId(e.target.value || null)}
            >
              {captures.map((c) => (
                <option key={c.capture_id} value={c.capture_id}>
                  {c.filename} ({c.total_packets} pkts · {formatBytes(c.total_bytes)})
                </option>
              ))}
            </select>

            {activeSummary?.protocols.slice(0, 6).map((p) => (
              <span key={p.protocol} className="badge badge-neutral" style={{ fontSize: '11px' }}>
                {p.protocol}: {p.count} ({p.percentage}%)
              </span>
            ))}
          </div>
        )}

        {currentUser && !currentUser.is_admin && (
          <div
            style={{
              marginTop: '10px',
              padding: '8px 12px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'var(--color-warning-bg)',
              color: '#92400E',
              fontSize: '12px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <AlertCircle size={15} />
            <span>
              Live packet capture and interface enumeration require an Administrator account. You are
              signed in as a standard user ({currentUser.email}).
            </span>
          </div>
        )}

        {(captureActionError || interfacesError || captureError || liveStatus?.error) && (
          <div
            role="alert"
            style={{
              marginTop: '10px',
              padding: '8px 12px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'var(--color-critical-bg)',
              color: 'var(--color-critical)',
              fontSize: '12px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <AlertCircle size={15} />
            <span>{captureActionError || liveStatus?.error || interfacesError || captureError}</span>
          </div>
        )}

        {captureStatusBanner && (
          <div
            style={{
              marginTop: '10px',
              padding: '8px 12px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: '#F3F4F6',
              color: 'var(--text-primary)',
              fontSize: '12px',
            }}
          >
            {captureStatusBanner}
          </div>
        )}
      </div>

      <div className="panel-card" style={{ padding: '14px 20px' }}>
        <form
          onSubmit={handleLaunchTargetScan}
          style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: '175px' }}>
            <FileSearch size={17} color="var(--accent-red)" />
            <span style={{ fontWeight: 700, fontSize: '13px' }}>Host Port Discovery:</span>
          </div>

          <input
            type="text"
            className="form-input mono"
            style={{ width: '260px' }}
            placeholder="Target IP, Hostname, or CIDR (/24)"
            aria-label="Host Port Discovery Target"
            value={scanTargetInput}
            onChange={(e) => setScanTargetInput(e.target.value)}
          />

          <button
            type="submit"
            className="btn btn-secondary btn-sm"
            disabled={isScanning || !currentUser || !apiOnline}
          >
            <Play size={13} />
            <span>{isScanning ? 'Scanning Host...' : 'Scan Host Ports'}</span>
          </button>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            style={{ marginLeft: 'auto' }}
            onClick={() => {
              setShowHostScanPanel((v) => {
                const next = !v;
                if (next) void fetchLatestScan(null);
                return next;
              });
            }}
          >
            <span>
              {showHostScanPanel ? 'Hide' : 'Show'} Port Scan Results (
              {latestScanJob?.results.length ?? 0})
            </span>
          </button>
        </form>

        {scanMessage && (
          <div
            role={scanIsError ? 'alert' : undefined}
            style={{
              marginTop: '8px',
              padding: '6px 10px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: scanIsError ? 'var(--color-critical-bg)' : '#F3F4F6',
              color: scanIsError ? 'var(--color-critical)' : 'var(--text-primary)',
              fontSize: '12px',
            }}
          >
            {scanMessage}
          </div>
        )}

        {showHostScanPanel && (
          <div
            style={{
              marginTop: '12px',
              borderTop: '1px solid var(--border-subtle)',
              paddingTop: '10px',
            }}
          >
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: '8px',
              }}
            >
              <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                {latestScanJob
                  ? `Latest Scan: ${latestScanJob.target} (${latestScanJob.status.toUpperCase()})`
                  : 'Port Scan Results'}
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void fetchLatestScan(null)}
                disabled={!currentUser || !apiOnline}
                aria-label="Refresh port scan results"
              >
                <RefreshCw size={12} />
                <span>Refresh Results</span>
              </button>
            </div>
            {!latestScanJob || latestScanJob.results.length === 0 ? (
              <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                {latestScanJob
                  ? `Latest scan (${latestScanJob.target} · ${latestScanJob.status}): 0 open ports detected.`
                  : 'No host port scans recorded yet.'}
              </div>
            ) : (
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Host IP</th>
                      <th>Port</th>
                      <th>Proto</th>
                      <th>State</th>
                      <th>Service</th>
                      <th>Banner</th>
                    </tr>
                  </thead>
                  <tbody>
                    {latestScanJob.results.map((r) => (
                      <tr key={r.id}>
                        <td className="mono">{r.ip_address}</td>
                        <td className="mono" style={{ fontWeight: 700 }}>
                          {r.port}
                        </td>
                        <td>
                          <span className="badge badge-neutral">{r.protocol.toUpperCase()}</span>
                        </td>
                        <td>
                          <span className="badge badge-warning">{r.state.toUpperCase()}</span>
                        </td>
                        <td>{r.service}</td>
                        <td
                          className="mono"
                          style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}
                        >
                          {r.banner || '-'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: '1.6fr 1.1fr',
          gap: '20px',
          alignItems: 'start',
        }}
      >
        <div className="panel-card">
          <div className="panel-header">
            <div className="panel-title-group">
              <Activity size={16} color="var(--accent-red)" />
              <h2 className="panel-title">Live Network Packets</h2>
              <span className="badge badge-neutral">
                {filteredTotal.toLocaleString()} Packets
              </span>
            </div>

            <div className="panel-controls" style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <input
                type="text"
                className="form-input mono"
                style={{ height: '32px', fontSize: '12px', width: '160px' }}
                placeholder="Filter IP, port, info..."
                aria-label="Filter packets by IP, port, or info"
                value={localSearch}
                onChange={(e) => setLocalSearch(e.target.value)}
              />

              <select
                className="form-input"
                style={{ height: '32px', fontSize: '12px', padding: '0 8px' }}
                aria-label="Filter packets by protocol"
                value={protocolFilter}
                onChange={(e) => setProtocolFilter(e.target.value)}
              >
                <option value="ALL">All Protocols</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="ICMP">ICMP</option>
                <option value="HTTP">HTTP</option>
                <option value="TLS">TLS / HTTPS</option>
                <option value="DNS">DNS</option>
                <option value="SSH">SSH</option>
                <option value="ARP">ARP</option>
              </select>
            </div>
          </div>

          {packetsError && (
            <div
              role="alert"
              style={{
                padding: '10px 18px',
                background: 'var(--color-critical-bg)',
                color: 'var(--color-critical)',
                fontSize: '12px',
              }}
            >
              {packetsError}
            </div>
          )}

          <div className="table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Frame</th>
                  <th>Time</th>
                  <th>Proto</th>
                  <th>Source IP : Port</th>
                  <th>Dest IP : Port</th>
                  <th>Len</th>
                  <th>Packet Info</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {packets.length === 0 ? (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: '32px' }}>
                      <div className="empty-state-box">
                        <AlertCircle size={24} color="var(--text-muted)" />
                        <span>
                          {!currentUser
                            ? 'Sign in to inspect or capture network packets.'
                            : isLiveCapturing
                            ? 'Listening on interface — waiting for packets...'
                            : 'No captured packets stored. Start a live capture or upload a PCAP file.'}
                        </span>
                      </div>
                    </td>
                  </tr>
                ) : (
                  packets.map((pkt) => {
                    const isSelected = selectedPacket?.id === pkt.id;
                    return (
                      <tr
                        key={pkt.id}
                        className={`clickable ${isSelected ? 'selected' : ''}`}
                        tabIndex={0}
                        aria-selected={isSelected}
                        onClick={() => setSelectedPacket(pkt)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedPacket(pkt);
                          }
                        }}
                      >
                        <td
                          className="mono"
                          style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}
                        >
                          #{pkt.frameNumber ?? '-'}
                        </td>
                        <td
                          className="mono"
                          style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}
                        >
                          {pkt.timestamp}
                        </td>
                        <td>
                          <span className="badge badge-neutral" style={{ fontWeight: 700 }}>
                            {pkt.protocol}
                          </span>
                        </td>
                        <td className="mono" style={{ fontSize: '12px' }}>
                          {pkt.sourcePort ? `${pkt.sourceIp}:${pkt.sourcePort}` : pkt.sourceIp}
                        </td>
                        <td className="mono" style={{ fontSize: '12px', fontWeight: 600 }}>
                          {pkt.destPort ? `${pkt.destIp}:${pkt.destPort}` : pkt.destIp}
                        </td>
                        <td
                          className="mono"
                          style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}
                        >
                          {pkt.packetLength}B
                        </td>
                        <td
                          style={{
                            maxWidth: '180px',
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            fontSize: '12px',
                          }}
                          title={pkt.packetInfo}
                        >
                          {pkt.packetInfo}
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              pkt.status === 'SUSPICIOUS' || pkt.status === 'FLAGGED'
                                ? 'badge-critical'
                                : 'badge-success'
                            }`}
                          >
                            {pkt.status}
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div
            style={{
              padding: '12px 18px',
              borderTop: '1px solid var(--border-subtle)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              fontSize: '12.5px',
              color: 'var(--text-secondary)',
            }}
          >
            <span>
              Page {currentPage} of {totalPages} · Showing {packets.length} of{' '}
              {filteredTotal.toLocaleString()} packets
            </span>
            <div style={{ display: 'flex', gap: '6px' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                aria-label="Previous packet page"
                disabled={currentPage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              >
                <ChevronLeft size={14} />
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                aria-label="Next packet page"
                disabled={currentPage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
              >
                <ChevronRight size={14} />
              </button>
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {selectedPacket ? (
            <div className="panel-card">
              <div className="panel-header">
                <div className="panel-title-group">
                  <FileSearch size={16} color="var(--accent-red)" />
                  <h3 className="panel-title">Packet Inspection Details</h3>
                </div>
                <button
                  type="button"
                  className="modal-close-btn"
                  onClick={() => setSelectedPacket(null)}
                  title="Close inspection"
                  aria-label="Close packet inspection"
                >
                  <X size={16} />
                </button>
              </div>
              <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div className="meta-box-grid">
                  <div className="inspector-meta-row">
                    <span className="inspector-meta-label">Protocol</span>
                    <span className="inspector-meta-value mono">{selectedPacket.protocol}</span>
                  </div>
                  <div className="inspector-meta-row">
                    <span className="inspector-meta-label">Length</span>
                    <span className="inspector-meta-value mono">
                      {selectedPacket.packetLength} bytes
                    </span>
                  </div>
                  <div className="inspector-meta-row">
                    <span className="inspector-meta-label">Source Socket</span>
                    <span className="inspector-meta-value mono" style={{ fontSize: '12px' }}>
                      {selectedPacket.sourceIp}:{selectedPacket.sourcePort}
                    </span>
                  </div>
                  <div className="inspector-meta-row">
                    <span className="inspector-meta-label">Destination Socket</span>
                    <span className="inspector-meta-value mono" style={{ fontSize: '12px' }}>
                      {selectedPacket.destIp}:{selectedPacket.destPort}
                    </span>
                  </div>
                </div>

                <div className="inspector-meta-row">
                  <span className="inspector-meta-label">Information / Payload Summary</span>
                  <span
                    className="mono"
                    style={{
                      fontSize: '12px',
                      background: '#F8F9FA',
                      padding: '8px',
                      borderRadius: '4px',
                      border: '1px solid var(--border-subtle)',
                    }}
                  >
                    {selectedPacket.packetInfo}
                  </span>
                </div>

                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={chatDisabled}
                  onClick={() => handleExplainPacket(selectedPacket)}
                >
                  <Sparkles size={14} />
                  <span>Explain with AI Network Assistant</span>
                </button>
              </div>
            </div>
          ) : (
            <div
              className="panel-card"
              style={{
                padding: '20px',
                textAlign: 'center',
                color: 'var(--text-muted)',
                backgroundColor: '#FAFAFC',
              }}
            >
              <FileSearch size={24} style={{ margin: '0 auto 6px', opacity: 0.5 }} />
              <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--text-secondary)' }}>
                Select a captured packet
              </div>
              <p style={{ fontSize: '12px', marginTop: '4px' }}>
                Click any row in the Live Network Packets table to inspect it or ask the AI
                Assistant.
              </p>
            </div>
          )}

          <div className="ai-chat-panel">
            <div className="chat-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Bot size={18} color="var(--accent-red)" />
                <span style={{ fontWeight: 700, fontSize: '13.5px' }}>AI Network Assistant</span>
                {activeSummary && (
                  <span className="badge badge-info" style={{ textTransform: 'none' }}>
                    {activeSummary.filename}
                  </span>
                )}
                {currentUser && apiOnline && cloudStatus && (
                  <span
                    className={`badge ${
                      cloudStatus.cloud_configured ? 'badge-info' : 'badge-neutral'
                    }`}
                    style={{ textTransform: 'none' }}
                    title={
                      cloudStatus.cloud_configured
                        ? cloudStatus.privacy_warning ?? 'Cloud AI requires explicit preview approval.'
                        : cloudStatus.configuration_error ??
                          'Cloud AI is not configured. Local analysis is available.'
                    }
                  >
                    {cloudStatus.cloud_configured
                      ? `Cloud: ${cloudStatus.provider ?? 'AI'}${
                          cloudStatus.model ? ` · ${cloudStatus.model}` : ''
                        }`
                      : cloudStatus.configuration_error
                        ? 'Cloud: configuration error'
                        : 'Local analysis'}
                  </span>
                )}
              </div>
              <span
                className={`badge ${currentUser && apiOnline ? 'badge-success' : 'badge-neutral'}`}
              >
                {currentUser && apiOnline ? 'Online' : 'Requires Sign In'}
              </span>
            </div>

            <div className="chat-messages-container">
              {chatMessages.map((msg) => (
                <div
                  key={msg.id}
                  className={`chat-bubble ${msg.role === 'user' ? 'user' : 'assistant'}`}
                >
                  {msg.content}
                </div>
              ))}
              {chatLoading && (
                <div
                  className="chat-bubble assistant"
                  style={{ fontStyle: 'italic', color: 'var(--text-muted)' }}
                >
                  Querying captured packet records...
                </div>
              )}
              {chatError && (
                <div
                  role="alert"
                  style={{
                    padding: '8px 12px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'var(--color-critical-bg)',
                    color: 'var(--color-critical)',
                    fontSize: '12px',
                  }}
                >
                  {chatError}
                </div>
              )}
              <div ref={chatMessagesEndRef} />
            </div>

            {cloudPreview && (
              <section
                className="cloud-preview-panel"
                aria-label="Cloud evidence preview and consent"
              >
                <div className="cloud-preview-header">
                  <strong
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      fontSize: '12.5px',
                      color: 'var(--text-primary)',
                    }}
                  >
                    <ShieldAlert size={14} />
                    Review before sending to cloud AI
                  </strong>
                  <span className="badge badge-neutral">
                    {cloudPreview.provider} · {cloudPreview.model}
                  </span>
                </div>

                <div className="cloud-preview-warning">{cloudPreview.privacy_warning}</div>

                <div>
                  <div className="cloud-preview-label">Sanitized prompt and history</div>
                  <div className="cloud-preview-content">
                    {cloudPreview.sanitized_messages.map((msg, idx) => (
                      <div key={idx} style={{ marginBottom: '4px' }}>
                        <strong>{msg.role}:</strong> {msg.content}
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <div className="cloud-preview-label">Sanitized investigation context</div>
                  <pre className="cloud-preview-context">{cloudPreview.sanitized_context}</pre>
                </div>

                <p className="cloud-preview-notice">
                  {cloudPreview.notice} No raw PCAP files or credentials are sent.
                </p>

                <div className="cloud-preview-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void handleRejectCloudTransmission()}
                    disabled={chatLoading}
                  >
                    Reject · Use Local Analysis
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => void handleApproveCloudTransmission()}
                    disabled={chatLoading}
                  >
                    Approve &amp; Send
                  </button>
                </div>
              </section>
            )}

            <div className="chat-chips-row">
              {[
                { label: 'Connected Devices', prompt: 'What devices are connected?' },
                { label: 'Communicating IPs', prompt: 'Which IP addresses are communicating?' },
                {
                  label: 'TCP & UDP Counts',
                  prompt: 'How many TCP and UDP packets were captured?',
                },
                {
                  label: 'Suspicious Patterns',
                  prompt: 'Show suspicious connection patterns.',
                },
                { label: 'Summarize Traffic', prompt: 'Summarize the latest captured traffic.' },
              ].map((chip) => (
                <button
                  key={chip.label}
                  className="chat-chip-btn"
                  type="button"
                  disabled={chatDisabled}
                  onClick={() => void handleSendMessage(chip.prompt)}
                >
                  {chip.label}
                </button>
              ))}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleSendMessage();
              }}
              className="chat-input-row"
            >
              <input
                type="text"
                className="chat-input-field"
                aria-label="Ask AI Network Assistant"
                placeholder={
                  currentUser ? 'Ask about captured packets...' : 'Sign in to chat with AI...'
                }
                value={chatInput}
                disabled={chatDisabled}
                onChange={(e) => setChatInput(e.target.value)}
              />
              <button
                type="submit"
                className="chat-send-btn"
                aria-label="Send message to AI Network Assistant"
                disabled={chatDisabled || !chatInput.trim()}
              >
                <Send size={15} />
              </button>
            </form>
          </div>
        </div>
      </div>

      {clearModalOpen && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setClearModalOpen(false);
          }}
        >
          <div
            className="modal-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="clear-modal-title"
            style={{ maxWidth: '460px' }}
          >
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Trash2 size={18} color="var(--accent-red)" />
                <h3 id="clear-modal-title" className="modal-title">
                  Clear All Captured Packets
                </h3>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                aria-label="Close dialog"
                onClick={() => setClearModalOpen(false)}
              >
                <X size={18} />
              </button>
            </div>
            <div className="modal-body">
              <p style={{ fontSize: '13.5px', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                This will stop any active live packet capture, permanently delete all stored packet
                records from the SQLite database, and reset all packet counters to zero.
              </p>
              <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', marginTop: '8px' }}>
                Your user account, login credentials, settings, and host scan configuration will be
                preserved.
              </p>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setClearModalOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handleConfirmClearAllPackets()}
                disabled={liveActionLoading}
              >
                <Trash2 size={14} />
                <span>{liveActionLoading ? 'Clearing...' : 'Confirm Clear All Packets'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
