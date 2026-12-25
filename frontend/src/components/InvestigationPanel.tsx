import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Download, Play, RefreshCw, Shield } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useNotifications } from '../context/NotificationContext';
import {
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
    try {
      const data = await api.getInvestigation(investigationId);
      setDetail(data);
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
                  <div style={{ fontSize: '12px', fontWeight: 700, marginBottom: '6px' }}>Findings</div>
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
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
