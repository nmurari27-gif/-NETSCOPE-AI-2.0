import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  Activity,
  Server,
  AlertTriangle,
  Radio,
  FileText,
  Play,
  CheckCircle2,
  Clock,
  Layers,
  ExternalLink,
  RefreshCw,
  AlertCircle,
  X,
} from 'lucide-react';
import { MetricCard } from '../components/MetricCard';
import {
  NavPage,
  ScanSummaryResponse,
  HealthResponse,
  formatBytes,
} from '../types';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useCapture } from '../context/CaptureContext';
import { useSettings } from '../context/SettingsContext';
import { useNotifications } from '../context/NotificationContext';

interface DashboardProps {
  onNavigate: (page: NavPage) => void;
  onInspectScan: (scanId: string) => void;
  apiOnline: boolean;
  healthData: HealthResponse | null;
  searchQuery: string;
}

export const Dashboard: React.FC<DashboardProps> = ({
  onNavigate,
  onInspectScan,
  apiOnline,
  healthData,
  searchQuery,
}) => {
  const { currentUser } = useAuth();
  const { activeSummary, liveStatus, isLiveCapturing, refreshCaptures } = useCapture();
  const { settings } = useSettings();
  const { addNotification } = useNotifications();

  const [scanHistory, setScanHistory] = useState<ScanSummaryResponse[]>([]);
  const [loadingScans, setLoadingScans] = useState<boolean>(false);
  const [scanLoadError, setScanLoadError] = useState<string | null>(null);
  const [scanModalOpen, setScanModalOpen] = useState<boolean>(false);
  const [scanTarget, setScanTarget] = useState<string>('127.0.0.1');
  const [scanPorts, setScanPorts] = useState<string>('80, 443, 8000, 8080, 22, 3306');
  const [scanStarting, setScanStarting] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const fetchScans = useCallback(
    async (signal?: AbortSignal, silent: boolean = false) => {
      if (!currentUser || !apiOnline) {
        if (!currentUser) setScanHistory([]);
        setScanLoadError(null);
        return;
      }

      if (!silent) {
        setLoadingScans(true);
      }
      setScanLoadError(null);
      try {
        const scans = await api.getScanHistory(signal);
        if (!signal?.aborted) {
          setScanHistory(scans);
        }
      } catch (err: unknown) {
        if (!signal?.aborted) {
          setScanLoadError(err instanceof Error ? err.message : 'Failed to load scan history.');
        }
      } finally {
        if (!signal?.aborted && !silent) {
          setLoadingScans(false);
        }
      }
    },
    [currentUser, apiOnline]
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchScans(controller.signal);
    return () => controller.abort();
  }, [fetchScans]);

  useEffect(() => {
    const seconds = settings.autoRefreshInterval;
    if (!currentUser || !apiOnline || !seconds || seconds <= 0) return;
    const interval = setInterval(() => {
      void fetchScans(undefined, true);
      void refreshCaptures();
    }, Math.max(5, seconds) * 1000);
    return () => clearInterval(interval);
  }, [currentUser, apiOnline, settings.autoRefreshInterval, fetchScans, refreshCaptures]);

  useEffect(() => {
    if (!scanModalOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !scanStarting) {
        setScanModalOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [scanModalOpen, scanStarting]);

  const handleRefreshAll = async () => {
    await Promise.all([fetchScans(), refreshCaptures()]);
  };

  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (scanStarting) return;
    if (!currentUser) {
      setScanError('Authentication required. Please sign in to launch network scans.');
      return;
    }

    const cleanTarget = scanTarget.trim();
    if (!cleanTarget) {
      setScanError('Target IP, CIDR, or hostname is required.');
      return;
    }

    // Strict port list validation (never silently drop invalid tokens)
    let portList: number[] | undefined;
    const rawPorts = scanPorts.trim();
    if (rawPorts) {
      const tokens = rawPorts.split(',').map((t) => t.trim()).filter(Boolean);
      const parsed: number[] = [];
      for (const tok of tokens) {
        if (!/^\d+$/.test(tok)) {
          setScanError(`Invalid port '${tok}'. Enter comma-separated numbers between 1 and 65535.`);
          return;
        }
        const num = Number(tok);
        if (num < 1 || num > 65535) {
          setScanError(`Port ${num} is out of range. Valid ports are 1–65535.`);
          return;
        }
        parsed.push(num);
      }
      if (parsed.length > 100) {
        setScanError('Maximum 100 ports allowed per scan.');
        return;
      }
      portList = Array.from(new Set(parsed));
    }

    setScanError(null);
    setScanStarting(true);

    try {
      const job = await api.createScan({
        target: cleanTarget,
        ports: portList,
        timeout: settings.defaultScanTimeout,
      });

      setScanModalOpen(false);
      addNotification('Scan Started', `Reconnaissance job started for ${job.target}`, 'success');
      await fetchScans();
      onInspectScan(job.id);
    } catch (err: unknown) {
      setScanError(err instanceof Error ? err.message : 'Failed to initiate network scan.');
    } finally {
      setScanStarting(false);
    }
  };

  const totalScannedHosts = scanHistory.length;
  const totalOpenPorts = scanHistory.reduce((acc, curr) => acc + (curr.open_ports_count || 0), 0);
  const captureFindingsCount = activeSummary?.suspicious_activity.length || 0;
  const totalPacketsCaptured = activeSummary?.total_packets ?? 0;
  const totalBytesCaptured = activeSummary?.total_bytes ?? 0;
  const captureDuration = activeSummary?.duration_seconds ?? 0;

  const trafficRateLabel =
    captureDuration > 0 && totalBytesCaptured > 0
      ? `${formatBytes(totalBytesCaptured / captureDuration)}/s`
      : formatBytes(totalBytesCaptured);

  const uniqueCaptureHosts = activeSummary
    ? new Set([
        ...activeSummary.source_ips.map((i) => i.ip),
        ...activeSummary.dest_ips.map((i) => i.ip),
      ]).size
    : 0;

  const filteredScans = scanHistory.filter((s) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return s.target.toLowerCase().includes(q) || s.status.toLowerCase().includes(q);
  });

  return (
    <>
      {/* 1. HERO BANNER */}
      <div className="netscope-hero-banner">
        <div className="hero-banner-left">
          <div className="hero-icon-container">
            <Shield size={30} />
          </div>
          <div className="hero-titles">
            <h1 className="hero-title">Welcome back, Investigator</h1>
            <p className="hero-subtitle">
              Your AI-Powered Network Investigator — <strong>Monitor. Detect. Defend.</strong>
            </p>
          </div>
        </div>
        <div className="hero-badge-container">
          <span className="hero-pill-badge red-accent">
            <Radio size={12} className="status-dot" style={{ width: '8px', height: '8px' }} />
            {isLiveCapturing
              ? `Live Capture Active (${liveStatus?.packets_captured ?? 0} pkts)`
              : 'SQLite Telemetry Sync'}
          </span>
        </div>
      </div>

      {/* 2. KPI METRICS */}
      <div className="metrics-grid-4">
        <MetricCard
          label="Real-Time Traffic"
          value={apiOnline ? (currentUser ? trafficRateLabel : '0 B') : '--'}
          icon={Activity}
          subtitle={
            activeSummary
              ? `${formatBytes(totalBytesCaptured)} across ${activeSummary.duration_seconds.toFixed(1)}s`
              : currentUser
              ? 'No packet capture stored'
              : 'Sign in to inspect'
          }
        />

        <MetricCard
          label="Active Connections"
          value={apiOnline ? (currentUser ? uniqueCaptureHosts : '0') : '--'}
          icon={Layers}
          subtitle={
            activeSummary
              ? `${activeSummary.source_ips.length} source · ${activeSummary.dest_ips.length} dest observed IPs`
              : `${totalScannedHosts} scanned host target(s)`
          }
        />

        <MetricCard
          label="Packets Captured"
          value={apiOnline ? (currentUser ? totalPacketsCaptured.toLocaleString() : '0') : '--'}
          icon={AlertTriangle}
          subtitle={
            activeSummary
              ? `${captureFindingsCount} capture finding(s) · ${totalOpenPorts} open port(s)`
              : `${totalOpenPorts} open port(s) from scans`
          }
        />

        <MetricCard
          label="Network Health"
          value={apiOnline ? (isLiveCapturing ? 'Capturing' : 'Operational') : 'Offline'}
          icon={Server}
          trend={
            apiOnline
              ? { direction: 'up', text: 'API Online' }
              : { direction: 'down', text: 'Backend down' }
          }
          subtitle={
            apiOnline
              ? `FastAPI v${healthData?.version || '2.0.0'}`
              : `Cannot reach ${api.getBaseHostLabel()}`
          }
        />
      </div>

      {/* 3. QUICK ACTIONS & PROTOCOL DISTRIBUTION */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '20px' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <div className="panel-card">
            <div className="panel-header">
              <div className="panel-title-group">
                <Shield size={16} color="var(--accent-red)" />
                <h2 className="panel-title">Investigation Quick Actions</h2>
              </div>
            </div>
            <div className="panel-body" style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
              <button
                className="btn btn-primary"
                onClick={() => {
                  setScanError(null);
                  setScanModalOpen(true);
                }}
                type="button"
              >
                <Play size={14} />
                <span>Scan Network</span>
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => onNavigate('network-monitor')}
                type="button"
              >
                <Activity size={14} />
                <span>Analyze Traffic</span>
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => onNavigate('upload-capture')}
                type="button"
              >
                <Layers size={14} />
                <span>
                  {activeSummary ? `Capture (${activeSummary.total_packets} pkts)` : 'Upload Capture'}
                </span>
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => onNavigate('reports')}
                type="button"
              >
                <FileText size={14} />
                <span>Generate Report</span>
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => void handleRefreshAll()}
                type="button"
                style={{ marginLeft: 'auto' }}
              >
                <RefreshCw size={14} className={loadingScans ? 'spin' : ''} />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          <div className="panel-card">
            <div className="panel-header">
              <div className="panel-title-group">
                <Activity size={16} color="var(--accent-red)" />
                <h2 className="panel-title">Protocol Distribution</h2>
              </div>
              <span className="badge badge-neutral">
                {activeSummary ? `${activeSummary.total_packets.toLocaleString()} Packets` : '0 Packets'}
              </span>
            </div>
            <div className="panel-body">
              {!apiOnline ? (
                <div className="empty-state-box">
                  <AlertTriangle size={32} color="var(--color-critical)" />
                  <div className="empty-state-title">Backend Disconnected</div>
                  <div className="empty-state-desc">
                    Unable to connect to Python FastAPI backend at <code>{api.getBaseUrl()}</code>.
                    Start the backend server to activate real-time intelligence.
                  </div>
                </div>
              ) : !activeSummary || activeSummary.protocols.length === 0 ? (
                <div className="empty-state-box">
                  <Activity size={28} color="var(--text-muted)" />
                  <div className="empty-state-title">No Captured Traffic Yet</div>
                  <div className="empty-state-desc">
                    Start an authorized live packet capture in <strong>Network Monitor</strong> or
                    upload a PCAP file to see real protocol distribution.
                  </div>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {activeSummary.protocols.slice(0, 8).map((proto) => (
                    <div
                      key={proto.protocol}
                      style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          fontSize: '12.5px',
                        }}
                      >
                        <span className="mono" style={{ fontWeight: 700 }}>
                          {proto.protocol}
                        </span>
                        <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                          {proto.count.toLocaleString()} pkts ({proto.percentage}%)
                        </span>
                      </div>
                      <div
                        style={{
                          height: '8px',
                          backgroundColor: '#F1F2F5',
                          borderRadius: '4px',
                          overflow: 'hidden',
                        }}
                      >
                        <div
                          style={{
                            width: `${Math.min(100, Math.max(2, proto.percentage))}%`,
                            height: '100%',
                            backgroundColor: 'var(--accent-red)',
                            borderRadius: '4px',
                            transition: 'width 0.3s ease',
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <div className="panel-card">
            <div className="panel-header">
              <div className="panel-title-group">
                <Server size={16} color="var(--accent-red)" />
                <h2 className="panel-title">System Status</h2>
              </div>
            </div>
            <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  borderBottom: '1px solid var(--border-subtle)',
                  paddingBottom: '8px',
                }}
              >
                <span style={{ color: 'var(--text-secondary)' }}>Backend Platform</span>
                <span style={{ fontWeight: 600 }}>{healthData?.platform || 'Netscope AI'}</span>
              </div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  borderBottom: '1px solid var(--border-subtle)',
                  paddingBottom: '8px',
                }}
              >
                <span style={{ color: 'var(--text-secondary)' }}>API Version</span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {healthData?.version || '2.0.0'}
                </span>
              </div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  borderBottom: '1px solid var(--border-subtle)',
                  paddingBottom: '8px',
                }}
              >
                <span style={{ color: 'var(--text-secondary)' }}>Database Engine</span>
                <span style={{ fontWeight: 600 }}>SQLite (aiosqlite)</span>
              </div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  borderBottom: '1px solid var(--border-subtle)',
                  paddingBottom: '8px',
                }}
              >
                <span style={{ color: 'var(--text-secondary)' }}>Auth Status</span>
                <span style={{ fontWeight: 600 }}>
                  {currentUser ? (
                    <span className="badge badge-success">Authenticated</span>
                  ) : (
                    <span className="badge badge-neutral">Guest Mode</span>
                  )}
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ color: 'var(--text-secondary)' }}>API Documentation</span>
                {api.getSafeDocsUrl() ? (
                  <a
                    href={api.getSafeDocsUrl()!}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '4px',
                      color: 'var(--accent-red)',
                      textDecoration: 'none',
                      fontSize: '12px',
                      fontWeight: 600,
                    }}
                  >
                    <span>Open Swagger</span>
                    <ExternalLink size={12} />
                  </a>
                ) : (
                  <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Unavailable</span>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 4. SOURCE & DESTINATION IP ADDRESSES */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px' }}>
        <div className="panel-card">
          <div className="panel-header">
            <div className="panel-title-group">
              <Activity size={16} color="var(--accent-red)" />
              <h2 className="panel-title">Source IP Addresses</h2>
            </div>
            <span className="badge badge-neutral">
              {activeSummary?.source_ips.length ?? 0} Unique
            </span>
          </div>
          <div className="table-container">
            {!activeSummary || activeSummary.source_ips.length === 0 ? (
              <div className="empty-state-box" style={{ padding: '24px' }}>
                <span style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
                  No source IP records in active capture.
                </span>
              </div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Source IP</th>
                    <th>Packets</th>
                    <th>Bytes</th>
                  </tr>
                </thead>
                <tbody>
                  {activeSummary.source_ips.slice(0, 8).map((ip) => (
                    <tr key={`src-${ip.ip}`}>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {ip.ip}
                      </td>
                      <td className="mono">{ip.packet_count.toLocaleString()}</td>
                      <td className="mono">{formatBytes(ip.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        <div className="panel-card">
          <div className="panel-header">
            <div className="panel-title-group">
              <Server size={16} color="var(--accent-red)" />
              <h2 className="panel-title">Destination IP Addresses</h2>
            </div>
            <span className="badge badge-neutral">
              {activeSummary?.dest_ips.length ?? 0} Unique
            </span>
          </div>
          <div className="table-container">
            {!activeSummary || activeSummary.dest_ips.length === 0 ? (
              <div className="empty-state-box" style={{ padding: '24px' }}>
                <span style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
                  No destination IP records in active capture.
                </span>
              </div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Destination IP</th>
                    <th>Packets</th>
                    <th>Bytes</th>
                  </tr>
                </thead>
                <tbody>
                  {activeSummary.dest_ips.slice(0, 8).map((ip) => (
                    <tr key={`dst-${ip.ip}`}>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {ip.ip}
                      </td>
                      <td className="mono">{ip.packet_count.toLocaleString()}</td>
                      <td className="mono">{formatBytes(ip.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      {/* 5. RECENT INVESTIGATIONS & SCANS */}
      <div className="panel-card">
        <div className="panel-header">
          <div className="panel-title-group">
            <Clock size={16} color="var(--accent-red)" />
            <h2 className="panel-title">Recent Scans &amp; Investigations</h2>
          </div>
          <button
            className="btn btn-secondary btn-sm"
            onClick={() => onNavigate('network-monitor')}
            type="button"
          >
            <span>View Network Monitor</span>
          </button>
        </div>

        {scanLoadError && (
          <div
            role="alert"
            style={{
              padding: '10px 18px',
              backgroundColor: 'var(--color-critical-bg)',
              color: 'var(--color-critical)',
              fontSize: '12.5px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <AlertCircle size={15} />
            <span>{scanLoadError}</span>
          </div>
        )}

        <div className="table-container">
          {loadingScans ? (
            <div className="empty-state-box">
              <RefreshCw size={24} className="spin" />
              <span>Loading scan history...</span>
            </div>
          ) : !currentUser ? (
            <div className="empty-state-box">
              <Shield size={32} color="var(--text-muted)" />
              <div className="empty-state-title">Authentication Required for Scan Records</div>
              <div className="empty-state-desc">
                Log in to inspect recorded scan jobs and run new port reconnaissance against
                authorized targets.
              </div>
            </div>
          ) : filteredScans.length === 0 ? (
            <div className="empty-state-box">
              <CheckCircle2 size={32} color="var(--color-success)" />
              <div className="empty-state-title">No Scans Recorded Yet</div>
              <div className="empty-state-desc">
                Launch your first network scan using the <strong>Scan Network</strong> action above.
              </div>
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Job ID</th>
                  <th>Target Host / CIDR</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Open Ports</th>
                  <th>Recorded At</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filteredScans.map((scan) => (
                  <tr
                    key={scan.id}
                    className="clickable"
                    tabIndex={0}
                    onClick={() => onInspectScan(scan.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onInspectScan(scan.id);
                      }
                    }}
                  >
                    <td className="mono" style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                      {scan.id.slice(0, 8)}...
                    </td>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {scan.target}
                    </td>
                    <td>
                      <span className="badge badge-neutral">{scan.target_type}</span>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          scan.status === 'completed'
                            ? 'badge-success'
                            : scan.status === 'running'
                            ? 'badge-warning'
                            : scan.status === 'failed'
                            ? 'badge-critical'
                            : 'badge-neutral'
                        }`}
                      >
                        {scan.status}
                      </span>
                    </td>
                    <td style={{ fontWeight: 700 }}>{scan.open_ports_count}</td>
                    <td style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                      {new Date(scan.created_at).toLocaleString()}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={(e) => {
                          e.stopPropagation();
                          onInspectScan(scan.id);
                        }}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {scanModalOpen && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget && !scanStarting) setScanModalOpen(false);
          }}
        >
          <div
            className="modal-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="scan-modal-title"
          >
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Shield size={18} color="var(--accent-red)" />
                <h3 id="scan-modal-title" className="modal-title">
                  Initiate Network Reconnaissance Scan
                </h3>
              </div>
              <button
                className="modal-close-btn"
                aria-label="Close scan dialog"
                onClick={() => setScanModalOpen(false)}
                disabled={scanStarting}
                type="button"
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleStartScan}>
              <div className="modal-body">
                {scanError && (
                  <div
                    role="alert"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px',
                      padding: '10px 12px',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: 'var(--color-critical-bg)',
                      color: 'var(--color-critical)',
                      fontSize: '12.5px',
                    }}
                  >
                    <AlertCircle size={16} style={{ flexShrink: 0 }} />
                    <span>{scanError}</span>
                  </div>
                )}

                <div className="form-group">
                  <label className="form-label" htmlFor="dashboard-scan-target">
                    Target IP / CIDR / Hostname
                  </label>
                  <input
                    id="dashboard-scan-target"
                    type="text"
                    required
                    className="form-input mono"
                    placeholder="127.0.0.1, localhost, or 192.168.1.0/24"
                    value={scanTarget}
                    onChange={(e) => setScanTarget(e.target.value)}
                  />
                  <span className="form-hint">
                    Authorized scanning only. Minimum CIDR prefix is /24 (max 256 hosts). Timeout:{' '}
                    {settings.defaultScanTimeout}s.
                  </span>
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="dashboard-scan-ports">
                    Ports to Probe (comma-separated, or leave blank for defaults)
                  </label>
                  <input
                    id="dashboard-scan-ports"
                    type="text"
                    className="form-input mono"
                    placeholder="80, 443, 8000, 8080, 22, 3306"
                    value={scanPorts}
                    onChange={(e) => setScanPorts(e.target.value)}
                  />
                  <span className="form-hint">
                    Maximum 100 ports per scan (1–65535). Invalid entries will be rejected.
                  </span>
                </div>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={scanStarting}
                  onClick={() => setScanModalOpen(false)}
                >
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={scanStarting}>
                  {scanStarting ? 'Starting Scan...' : 'Start Port Scan'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
};
