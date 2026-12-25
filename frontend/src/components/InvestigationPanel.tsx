import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Download, Play, RefreshCw, Shield, Sparkles } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useNotifications } from '../context/NotificationContext';
import {
  AiInvestigationDetailResponse,
  AiInvestigationStatus,
  AiInvestigationSummaryResponse,
  AiPreviewResponse,
  CaptureListItem,
  InvestigationDetail,
  InvestigationSeverity,
  InvestigationStatus,
  InvestigationSummary,
  ScanSummaryResponse,
} from '../types';

interface InvestigationPanelProps {
  apiOnline: boolean;
  captures: CaptureListItem[];
}

const STATUS_LABELS: Record<InvestigationStatus, string> = {
  created: 'Created',
  collecting_evidence: 'Collecting evidence',
  analyzing: 'Analyzing',
  findings_available: 'Findings available',
  completed: 'Completed',
  failed: 'Failed',
};

function statusBadgeClass(status: InvestigationStatus): string {
  if (status === 'completed') return 'badge-success';
  if (status === 'failed') return 'badge-critical';
  if (status === 'findings_available') return 'badge-warning';
  return 'badge-info';
}

function severityBadgeClass(severity?: InvestigationSeverity | string | null): string {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'badge-critical';
  if (severity === 'MEDIUM') return 'badge-warning';
  if (severity === 'LOW') return 'badge-success';
  return 'badge-neutral';
}

function aiStatusBadgeClass(status: AiInvestigationStatus): string {
  if (status === 'completed') return 'badge-success';
  if (status === 'failed') return 'badge-critical';
  if (status === 'unavailable') return 'badge-warning';
  return 'badge-info';
}

export const InvestigationPanel: React.FC<InvestigationPanelProps> = ({ apiOnline, captures }) => {
  const { currentUser } = useAuth();
  const { addNotification } = useNotifications();

  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [scans, setScans] = useState<ScanSummaryResponse[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<InvestigationDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [title, setTitle] = useState('');
  const [captureId, setCaptureId] = useState('');
  const [scanId, setScanId] = useState('');

  // Optional AI investigation state (Phase 2C.2)
  const [aiRuns, setAiRuns] = useState<AiInvestigationSummaryResponse[]>([]);
  const [aiRunsLoading, setAiRunsLoading] = useState(false);
  const [aiPreview, setAiPreview] = useState<AiPreviewResponse | null>(null);
  const [aiPreviewLoading, setAiPreviewLoading] = useState(false);
  const [aiApprovedDigest, setAiApprovedDigest] = useState<string | null>(null);
  const [aiConsentBusy, setAiConsentBusy] = useState(false);
  const [aiAnalyzing, setAiAnalyzing] = useState(false);
  const [selectedAiRun, setSelectedAiRun] = useState<AiInvestigationDetailResponse | null>(null);
  const [selectedAiRunLoading, setSelectedAiRunLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiNotice, setAiNotice] = useState<string | null>(null);

  const resetAiState = useCallback(() => {
    setAiRuns([]);
    setAiPreview(null);
    setAiApprovedDigest(null);
    setSelectedAiRun(null);
    setAiError(null);
    setAiNotice(null);
  }, []);

  const loadAiRuns = useCallback(async (investigationId: string) => {
    setAiRunsLoading(true);
    try {
      const runs = await api.listAiRuns(investigationId);
      setAiRuns(runs);
    } catch (err: unknown) {
      setAiError(err instanceof Error ? err.message : 'Failed to load AI investigation history.');
    } finally {
      setAiRunsLoading(false);
    }
  }, []);

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      if (!currentUser || !apiOnline) return;
      setLoading(true);
      setError(null);
      try {
        const [invList, scanList] = await Promise.all([
          api.listInvestigations(signal),
          api.getScanHistory(signal).catch(() => [] as ScanSummaryResponse[]),
        ]);
        if (signal?.aborted) return;
        setInvestigations(invList);
        setScans(scanList);
      } catch (err: unknown) {
        if (!signal?.aborted) {
          setError(err instanceof Error ? err.message : 'Failed to load investigations.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [currentUser, apiOnline]
  );

  useEffect(() => {
    if (!currentUser || !apiOnline) return;
    const controller = new AbortController();
    void loadList(controller.signal);
    return () => controller.abort();
  }, [currentUser, apiOnline, loadList]);

  const handleView = async (investigationId: string) => {
    setSelectedId(investigationId);
    setDetail(null);
    setDetailLoading(true);
    setError(null);
    resetAiState();
    try {
      const data = await api.getInvestigation(investigationId);
      setDetail(data);
      if (data.status === 'completed') {
        void loadAiRuns(investigationId);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load investigation details.');
    } finally {
      setDetailLoading(false);
    }
  };

  const handleRefresh = async () => {
    await loadList();
    if (selectedId) {
      await handleView(selectedId);
    }
  };

  const handleRun = async () => {
    if (!currentUser || !apiOnline || running) return;
    setRunning(true);
    setError(null);
    try {
      const created = await api.createInvestigation({
        title: title.trim() || undefined,
        capture_id: captureId || undefined,
        scan_id: scanId || undefined,
      });
      setInvestigations((prev) => [created, ...prev.filter((item) => item.id !== created.id)]);
      setSelectedId(created.id);
      setDetail(created);
      resetAiState();
      if (created.status === 'completed') {
        void loadAiRuns(created.id);
      }
      setTitle('');
      addNotification(
        created.status === 'failed' ? 'Investigation Failed' : 'Investigation Completed',
        `${created.title}: ${created.findings_count} finding(s) from local evidence.`,
        created.status === 'failed' ? 'error' : 'success'
      );
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to run investigation.');
    } finally {
      setRunning(false);
    }
  };

  const handleDownloadPackage = async (investigation: InvestigationSummary) => {
    if (downloadingId) return;
    setDownloadingId(investigation.id);
    setError(null);
    try {
      const pkg = await api.getInvestigationPackage(investigation.id);
      const blob = new Blob([JSON.stringify(pkg, null, 2)], {
        type: 'application/json;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `NETSCOPE-investigation-${investigation.id}-evidence-package.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
      addNotification(
        'Evidence Package Exported',
        `Downloaded sanitized local package for ${investigation.title}.`,
        'success'
      );
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to export evidence package.');
    } finally {
      setDownloadingId(null);
    }
  };

  const handleAiPreview = async () => {
    if (!detail || detail.status !== 'completed' || aiPreviewLoading) return;
    setAiPreviewLoading(true);
    setAiError(null);
    setAiNotice(null);
    setAiApprovedDigest(null);
    try {
      const preview = await api.aiPreviewInvestigation(detail.id);
      setAiPreview(preview);
    } catch (err: unknown) {
      setAiPreview(null);
      setAiError(
        err instanceof Error
          ? err.message
          : 'Unable to build AI evidence preview. Local deterministic findings remain available.'
      );
    } finally {
      setAiPreviewLoading(false);
    }
  };

  const handleAiConsent = async (approve: boolean) => {
    if (!detail || !aiPreview || aiConsentBusy) return;
    setAiConsentBusy(true);
    setAiError(null);
    setAiNotice(null);
    try {
      const response = await api.aiConsentInvestigation(detail.id, {
        approve,
        preview_digest: aiPreview.preview_digest,
        provider: aiPreview.provider,
      });
      if (approve && response.status === 'approved') {
        setAiApprovedDigest(aiPreview.preview_digest);
        setAiNotice(response.message);
      } else {
        setAiApprovedDigest(null);
        setAiPreview(null);
        setAiNotice(response.message || 'Transmission rejected. Local network analysis remains available.');
      }
    } catch (err: unknown) {
      setAiApprovedDigest(null);
      setAiError(err instanceof Error ? err.message : 'Failed to record cloud transmission consent.');
    } finally {
      setAiConsentBusy(false);
    }
  };

  const handleAiAnalyze = async () => {
    if (!detail || !aiApprovedDigest || aiAnalyzing) return;
    const approvedDigest = aiApprovedDigest;
    setAiAnalyzing(true);
    setAiError(null);
    setAiNotice(null);
    try {
      const result = await api.aiAnalyzeInvestigation(detail.id, {
        request_digest: approvedDigest,
      });
      // Consent is single-use; clear local approval after request completes.
      setAiApprovedDigest(null);
      setAiPreview(null);
      if (result.status === 'completed' && result.run) {
        setSelectedAiRun(result.run);
        setAiNotice(
          `AI analysis completed (${result.run.findings_count} AI finding(s)). Review supporting evidence below.`
        );
        addNotification(
          'AI Analysis Completed',
          `${detail.title}: ${result.run.findings_count} AI finding(s) recorded.`,
          'success'
        );
      } else {
        setAiError(result.message || `AI analysis finished with status: ${result.status}`);
      }
      await loadAiRuns(detail.id);
    } catch (err: unknown) {
      setAiApprovedDigest(null);
      setAiError(err instanceof Error ? err.message : 'AI analysis failed.');
      await loadAiRuns(detail.id);
    } finally {
      setAiAnalyzing(false);
    }
  };

  const handleViewAiRun = async (runId: string) => {
    if (!detail || selectedAiRunLoading) return;
    setSelectedAiRunLoading(true);
    setAiError(null);
    try {
      const run = await api.getAiRun(detail.id, runId);
      setSelectedAiRun(run);
    } catch (err: unknown) {
      setAiError(err instanceof Error ? err.message : 'Failed to load AI investigation run.');
    } finally {
      setSelectedAiRunLoading(false);
    }
  };

  const canUseEngine = Boolean(currentUser) && apiOnline;

  return (
    <div className="panel-card" style={{ marginTop: '20px' }}>
      <div className="panel-header">
        <div className="panel-title-group">
          <Shield size={16} color="var(--accent-red)" />
          <h2 className="panel-title">Local Investigation Engine</h2>
          <span className="badge badge-neutral">No Cloud Required</span>
        </div>
        <button
          className="btn btn-secondary btn-sm"
          onClick={() => void handleRefresh()}
          disabled={!canUseEngine || loading}
          type="button"
        >
          <RefreshCw size={13} className={loading ? 'spin' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)' }}>
          Runs deterministic detection on stored packet captures and scanner results. No AI provider
          or cloud request is used. Every finding references local evidence records.
        </div>

        {!currentUser ? (
          <div className="empty-state-box" style={{ padding: '20px' }}>
            <span style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
              Sign in to run local investigations.
            </span>
          </div>
        ) : !apiOnline ? (
          <div className="empty-state-box" style={{ padding: '20px' }}>
            <span style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
              Backend offline. The local investigation engine is unavailable.
            </span>
          </div>
        ) : (
          <>
            {error && (
              <div
                role="alert"
                style={{
                  padding: '10px 14px',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--color-critical-bg)',
                  color: 'var(--color-critical)',
                  fontSize: '12.5px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                }}
              >
                <AlertCircle size={15} />
                <span>{error}</span>
              </div>
            )}

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
                gap: '12px',
                alignItems: 'end',
              }}
            >
              <label style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '11.5px' }}>
                <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
                  Investigation title (optional)
                </span>
                <input
                  className="input-field"
                  value={title}
                  maxLength={255}
                  onChange={(event) => setTitle(event.target.value)}
                  placeholder="e.g. Evening traffic review"
                  disabled={running}
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '11.5px' }}>
                <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>Packet capture</span>
                <select
                  className="input-field"
                  value={captureId}
                  onChange={(event) => setCaptureId(event.target.value)}
                  disabled={running}
                >
                  <option value="">None (skip capture evidence)</option>
                  {captures.map((capture) => (
                    <option key={capture.capture_id} value={capture.capture_id}>
                      {capture.filename} ({capture.total_packets} packets)
                    </option>
                  ))}
                </select>
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '11.5px' }}>
                <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>Scanner job</span>
                <select
                  className="input-field"
                  value={scanId}
                  onChange={(event) => setScanId(event.target.value)}
                  disabled={running}
                >
                  <option value="">None (skip scanner evidence)</option>
                  {scans.map((scan) => (
                    <option key={scan.id} value={scan.id}>
                      {scan.target} ({STATUS_LABELS[scan.status as InvestigationStatus] || scan.status})
                    </option>
                  ))}
                </select>
              </label>
              <button
                className="btn btn-primary btn-sm"
                onClick={() => void handleRun()}
                disabled={running || !canUseEngine}
                type="button"
              >
                <Play size={14} />
                <span>{running ? 'Running Investigation...' : 'Run Investigation'}</span>
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {investigations.length === 0 ? (
                <div className="empty-state-box" style={{ padding: '20px' }}>
                  <span style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
                    {loading
                      ? 'Loading investigations...'
                      : 'No local investigations yet. Select a capture or scanner job and run one.'}
                  </span>
                </div>
              ) : (
                investigations.map((investigation) => (
                  <div
                    key={investigation.id}
                    style={{
                      padding: '12px 16px',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                      backgroundColor: selectedId === investigation.id ? '#FAFAFB' : '#FFFFFF',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '12px',
                      flexWrap: 'wrap',
                    }}
                  >
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        <span style={{ fontWeight: 700, fontSize: '13px' }}>{investigation.title}</span>
                        <span className={`badge ${statusBadgeClass(investigation.status)}`}>
                          {STATUS_LABELS[investigation.status] || investigation.status}
                        </span>
                        {investigation.highest_severity && (
                          <span className={`badge ${severityBadgeClass(investigation.highest_severity)}`}>
                            {investigation.highest_severity}
                          </span>
                        )}
                      </div>
                      <span style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>
                        {investigation.findings_count} finding(s) · {investigation.evidence_count} evidence
                        record(s) · packets {investigation.packets_analyzed}/
                        {investigation.packets_total} ·{' '}
                        {new Date(investigation.created_at).toLocaleString()}
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: '8px' }}>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleView(investigation.id)}
                        aria-label={`View details for ${investigation.title}`}
                        type="button"
                      >
                        View
                      </button>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleDownloadPackage(investigation)}
                        aria-label={`Download evidence package for ${investigation.title}`}
                        disabled={downloadingId === investigation.id}
                        type="button"
                      >
                        <Download size={13} />
                        <span>{downloadingId === investigation.id ? 'Exporting...' : 'Package'}</span>
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>

            {detailLoading && (
              <div style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
                Loading investigation details...
              </div>
            )}

            {detail && !detailLoading && (
              <div
                style={{
                  borderTop: '1px solid var(--border-subtle)',
                  paddingTop: '14px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '12px',
                }}
              >
                <div>
                  <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 700 }}>{detail.title}</h3>
                  <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '4px' }}>
                    Status: {STATUS_LABELS[detail.status] || detail.status} · Findings:{' '}
                    {detail.findings_count} · Evidence records: {detail.evidence_count}
                  </div>
                  {detail.error_message && (
                    <div style={{ fontSize: '12px', color: 'var(--color-critical)', marginTop: '4px' }}>
                      Error: {detail.error_message}
                    </div>
                  )}
                </div>

                {detail.limitations.length > 0 && (
                  <div>
                    <div style={{ fontSize: '12px', fontWeight: 700, marginBottom: '4px' }}>
                      Limitations
                    </div>
                    <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '12px', color: 'var(--text-secondary)' }}>
                      {detail.limitations.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '12px', fontWeight: 700 }}>Deterministic Findings</span>
                    <span className="badge badge-neutral">Local Rule Engine</span>
                  </div>
                  {detail.findings.length === 0 ? (
                    <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                      No findings were produced for this investigation.
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      {detail.findings.map((finding) => (
                        <div
                          key={finding.finding_id}
                          style={{
                            padding: '12px 14px',
                            borderRadius: 'var(--radius-md)',
                            border: '1px solid var(--border-color)',
                            backgroundColor: '#FFFFFF',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '5px',
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                            <span style={{ fontWeight: 700, fontSize: '13px' }}>{finding.title}</span>
                            <span className={`badge ${severityBadgeClass(finding.severity)}`}>
                              {finding.severity}
                            </span>
                            <span className="mono" style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>
                              {finding.finding_id} · {finding.rule_id}
                            </span>
                          </div>
                          <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                            {finding.description}
                          </span>
                          <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                            <strong>Detection method:</strong> {finding.detection_method}
                          </span>
                          <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                            <strong>Confidence:</strong> {finding.confidence}
                          </span>
                          <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                            <strong>Limitations:</strong> {finding.limitations}
                          </span>
                          <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                            <strong>Recommended action:</strong> {finding.recommended_action}
                          </span>
                          <details style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                            <summary>
                              Supporting evidence ({finding.supporting_evidence_ids.length})
                            </summary>
                            <span className="mono" style={{ wordBreak: 'break-all' }}>
                              {finding.supporting_evidence_ids.join(', ')}
                            </span>
                          </details>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <details style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                  <summary>Lifecycle history ({detail.events.length})</summary>
                  <ul style={{ margin: '6px 0 0', paddingLeft: '18px' }}>
                    {detail.events.map((event, idx) => (
                      <li key={idx}>
                        {STATUS_LABELS[event.status as InvestigationStatus] || event.status}
                        {event.message ? ` — ${event.message}` : ''} (
                        {new Date(event.created_at).toLocaleString()})
                      </li>
                    ))}
                  </ul>
                </details>

                <details style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                  <summary>Evidence references ({detail.evidence.length})</summary>
                  <span className="mono" style={{ wordBreak: 'break-all', fontSize: '11px' }}>
                    {detail.evidence.map((item) => item.evidence_id).join(', ') || 'None'}
                  </span>
                </details>

                <div
                  style={{
                    borderTop: '1px solid var(--border-subtle)',
                    paddingTop: '14px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '12px',
                  }}
                  aria-label="AI investigation analysis"
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '12px',
                      flexWrap: 'wrap',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <Sparkles size={15} color="var(--accent-red)" />
                      <span style={{ fontSize: '13px', fontWeight: 700 }}>AI Investigation Analysis</span>
                      <span className="badge badge-neutral">Optional Cloud AI</span>
                    </div>
                    <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                      <button
                        className="btn btn-primary btn-sm"
                        onClick={() => void handleAiPreview()}
                        disabled={detail.status !== 'completed' || aiPreviewLoading || aiAnalyzing}
                        type="button"
                      >
                        <Sparkles size={13} />
                        <span>{aiPreviewLoading ? 'Generating Preview...' : 'Preview AI Evidence'}</span>
                      </button>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => void loadAiRuns(detail.id)}
                        disabled={aiRunsLoading}
                        type="button"
                      >
                        <RefreshCw size={13} className={aiRunsLoading ? 'spin' : ''} />
                        <span>Refresh AI History</span>
                      </button>
                    </div>
                  </div>

                  <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                    AI findings are generated separately from deterministic rules. Only a sanitized,
                    bounded evidence package is previewed and transmitted after your explicit approval.
                  </div>

                  {detail.status !== 'completed' && (
                    <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                      Complete the local deterministic investigation before requesting AI analysis.
                    </div>
                  )}

                  {aiError && (
                    <div
                      role="alert"
                      style={{
                        padding: '10px 14px',
                        borderRadius: 'var(--radius-md)',
                        backgroundColor: 'var(--color-critical-bg)',
                        color: 'var(--color-critical)',
                        fontSize: '12px',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '8px',
                      }}
                    >
                      <AlertCircle size={14} />
                      <span>{aiError}</span>
                    </div>
                  )}

                  {aiNotice && (
                    <div
                      role="status"
                      style={{
                        padding: '10px 14px',
                        borderRadius: 'var(--radius-md)',
                        border: '1px solid var(--border-color)',
                        backgroundColor: '#FAFAFB',
                        color: 'var(--text-primary)',
                        fontSize: '12px',
                      }}
                    >
                      {aiNotice}
                    </div>
                  )}

                  {aiPreview && (
                    <div
                      role="region"
                      aria-label="AI evidence preview and consent"
                      style={{
                        padding: '14px 16px',
                        borderRadius: 'var(--radius-md)',
                        border: '1px solid var(--border-color)',
                        borderLeft: '3px solid var(--accent-red)',
                        backgroundColor: '#FFFFFF',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        <span style={{ fontWeight: 700, fontSize: '12.5px' }}>
                          Sanitized Evidence Preview
                        </span>
                        <span className="badge badge-info">
                          {aiPreview.provider} · {aiPreview.model}
                        </span>
                        <span className="badge badge-neutral">
                          max {aiPreview.max_output_tokens} tokens
                        </span>
                      </div>
                      <div style={{ fontSize: '11.5px', color: 'var(--color-critical)' }}>
                        {aiPreview.privacy_warning}
                      </div>
                      <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                        {aiPreview.notice}
                      </div>
                      <div className="mono" style={{ fontSize: '10.5px', color: 'var(--text-muted)', wordBreak: 'break-all' }}>
                        Preview digest: {aiPreview.preview_digest}
                      </div>
                      <pre
                        className="mono"
                        style={{
                          margin: 0,
                          padding: '10px 12px',
                          borderRadius: 'var(--radius-md)',
                          border: '1px solid var(--border-subtle)',
                          backgroundColor: '#F7F8FA',
                          fontSize: '11px',
                          lineHeight: 1.45,
                          maxHeight: '220px',
                          overflow: 'auto',
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-word',
                        }}
                      >
                        {aiPreview.sanitized_context}
                      </pre>
                      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                        {!aiApprovedDigest ? (
                          <>
                            <button
                              className="btn btn-primary btn-sm"
                              onClick={() => void handleAiConsent(true)}
                              disabled={aiConsentBusy}
                              type="button"
                            >
                              {aiConsentBusy ? 'Approving...' : 'Approve Cloud Transmission'}
                            </button>
                            <button
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleAiConsent(false)}
                              disabled={aiConsentBusy}
                              type="button"
                            >
                              Reject
                            </button>
                          </>
                        ) : (
                          <>
                            <button
                              className="btn btn-primary btn-sm"
                              onClick={() => void handleAiAnalyze()}
                              disabled={aiAnalyzing}
                              type="button"
                            >
                              <Play size={13} />
                              <span>{aiAnalyzing ? 'Running AI Analysis...' : 'Run AI Analysis'}</span>
                            </button>
                            <button
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleAiConsent(false)}
                              disabled={aiConsentBusy || aiAnalyzing}
                              type="button"
                            >
                              Revoke Approval
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                  )}

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    <div style={{ fontSize: '12px', fontWeight: 700 }}>
                      AI Investigation History ({aiRuns.length})
                    </div>
                    {aiRunsLoading ? (
                      <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                        Loading AI investigation history...
                      </div>
                    ) : aiRuns.length === 0 ? (
                      <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                        No AI analysis runs recorded for this investigation yet.
                      </div>
                    ) : (
                      aiRuns.map((run) => (
                        <div
                          key={run.id}
                          style={{
                            padding: '10px 14px',
                            borderRadius: 'var(--radius-md)',
                            border: '1px solid var(--border-color)',
                            backgroundColor: selectedAiRun?.id === run.id ? '#FAFAFB' : '#FFFFFF',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: '12px',
                            flexWrap: 'wrap',
                          }}
                        >
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '2px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                              <span className={`badge ${aiStatusBadgeClass(run.status)}`}>
                                {run.status}
                              </span>
                              <span className="mono" style={{ fontSize: '11.5px', fontWeight: 600 }}>
                                {run.provider}
                                {run.model ? ` · ${run.model}` : ''}
                              </span>
                              <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                                {run.findings_count} AI finding(s)
                              </span>
                            </div>
                            <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                              {new Date(run.created_at).toLocaleString()}
                              {run.error_message ? ` · ${run.error_message}` : ''}
                            </span>
                          </div>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={() => void handleViewAiRun(run.id)}
                            disabled={selectedAiRunLoading}
                            aria-label={`View AI run ${run.id}`}
                            type="button"
                          >
                            View AI Result
                          </button>
                        </div>
                      ))
                    )}
                  </div>

                  {selectedAiRunLoading && (
                    <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                      Loading AI analysis result...
                    </div>
                  )}

                  {selectedAiRun && !selectedAiRunLoading && (
                    <div
                      style={{
                        padding: '14px 16px',
                        borderRadius: 'var(--radius-md)',
                        border: '1px solid var(--border-color)',
                        borderLeft: '3px solid var(--accent-red)',
                        backgroundColor: '#FFFFFF',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                      }}
                      aria-label="Selected AI investigation result"
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        <span style={{ fontSize: '12.5px', fontWeight: 700 }}>
                          AI Findings
                        </span>
                        <span className="badge badge-info">AI-Generated — Verify Against Evidence</span>
                        <span className={`badge ${aiStatusBadgeClass(selectedAiRun.status)}`}>
                          {selectedAiRun.status}
                        </span>
                      </div>
                      <div style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>
                        Provider: {selectedAiRun.provider}
                        {selectedAiRun.model ? ` (${selectedAiRun.model})` : ''} · Run ID:{' '}
                        <span className="mono">{selectedAiRun.id}</span>
                      </div>
                      {selectedAiRun.summary && (
                        <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                          <strong>Summary:</strong> {selectedAiRun.summary}
                        </div>
                      )}
                      {selectedAiRun.error_message && (
                        <div style={{ fontSize: '12px', color: 'var(--color-critical)' }}>
                          <strong>Error:</strong> {selectedAiRun.error_message}
                        </div>
                      )}
                      {selectedAiRun.findings.length === 0 ? (
                        <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                          No validated AI findings were recorded for this run.
                        </div>
                      ) : (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                          {selectedAiRun.findings.map((finding) => (
                            <div
                              key={finding.finding_id}
                              style={{
                                padding: '12px 14px',
                                borderRadius: 'var(--radius-md)',
                                border: '1px solid var(--border-subtle)',
                                backgroundColor: '#FAFAFB',
                                display: 'flex',
                                flexDirection: 'column',
                                gap: '4px',
                              }}
                            >
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{ fontWeight: 700, fontSize: '12.5px' }}>{finding.title}</span>
                                <span className={`badge ${severityBadgeClass(finding.severity)}`}>
                                  {finding.severity}
                                </span>
                                <span className="mono" style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>
                                  {finding.finding_id}
                                </span>
                              </div>
                              <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                                {finding.description}
                              </span>
                              <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                                <strong>Reasoning:</strong> {finding.reasoning}
                              </span>
                              <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                                <strong>Confidence:</strong> {finding.confidence}
                              </span>
                              <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                                <strong>Limitations:</strong> {finding.limitations}
                              </span>
                              <span style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                                <strong>Recommendations:</strong> {finding.recommendations}
                              </span>
                              <details style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                                <summary>
                                  Supporting references ({finding.supporting_evidence_ids.length} evidence,{' '}
                                  {finding.supporting_finding_ids.length} deterministic finding(s))
                                </summary>
                                <div className="mono" style={{ wordBreak: 'break-all', marginTop: '4px' }}>
                                  <div>
                                    Evidence: {finding.supporting_evidence_ids.join(', ') || 'None'}
                                  </div>
                                  <div>
                                    Deterministic findings:{' '}
                                    {finding.supporting_finding_ids.join(', ') || 'None'}
                                  </div>
                                </div>
                              </details>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
