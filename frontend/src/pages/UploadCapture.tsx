import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  UploadCloud,
  FolderOpen,
  Download,
  Play,
  Shield,
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  Activity,
  Clock,
  Layers,
  FileCode,
  Loader2,
  Network,
  Globe,
  Server,
  ChevronLeft,
  ChevronRight,
  X,
} from 'lucide-react';
import { MetricCard } from '../components/MetricCard';
import {
  CaptureEngineStatus,
  CapturePacketPreview,
  formatBytes,
  getSeverityBadgeClass,
} from '../types';
import { api, UploadHandle } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useCapture } from '../context/CaptureContext';
import { useNotifications } from '../context/NotificationContext';

interface UploadCaptureProps {
  apiOnline: boolean;
  globalSearchQuery: string;
}

const ALLOWED_EXTENSIONS = ['.pcap', '.pcapng', '.cap'];
const DEFAULT_MAX_MB = 100;
const PACKET_PAGE_SIZE = 25;

function getFileExtension(filename: string): string {
  const idx = filename.lastIndexOf('.');
  return idx >= 0 ? filename.slice(idx).toLowerCase() : '';
}

export const UploadCapture: React.FC<UploadCaptureProps> = ({
  apiOnline,
  globalSearchQuery,
}) => {
  const { currentUser } = useAuth();
  const { addNotification } = useNotifications();
  const {
    activeCaptureId,
    captures,
    activeSummary: analysis,
    loadingSummary,
    captureError,
    setActiveCaptureId,
    registerAnalysisResult,
  } = useCapture();

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const uploadHandleRef = useRef<UploadHandle<typeof analysis> | null>(null);

  const [engineStatus, setEngineStatus] = useState<CaptureEngineStatus | null>(null);
  const [selectedFile, setSelectedFile] = useState<{ name: string; size: number } | null>(null);
  const [isDragging, setIsDragging] = useState<boolean>(false);

  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [uploadPercent, setUploadPercent] = useState<number>(0);
  const [uploadBytes, setUploadBytes] = useState<{ loaded: number; total: number }>({
    loaded: 0,
    total: 0,
  });
  const [processingStage, setProcessingStage] = useState<'idle' | 'uploading' | 'analyzing'>('idle');
  const [isLoadingSample, setIsLoadingSample] = useState<boolean>(false);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');

  const [packetPage, setPacketPage] = useState<number>(1);
  const [totalPages, setTotalPages] = useState<number>(1);
  const [filteredTotalPackets, setFilteredTotalPackets] = useState<number>(0);
  const [totalCapturePackets, setTotalCapturePackets] = useState<number>(0);
  const [pagedPackets, setPagedPackets] = useState<CapturePacketPreview[]>([]);
  const [loadingPackets, setLoadingPackets] = useState<boolean>(false);
  const [packetsError, setPacketsError] = useState<string | null>(null);

  const maxFileSizeMb = engineStatus?.max_file_size_mb || DEFAULT_MAX_MB;
  const maxFileSizeBytes = maxFileSizeMb * 1024 * 1024;

  // Abort any active XHR upload on unmount
  useEffect(() => {
    return () => {
      uploadHandleRef.current?.abort();
      uploadHandleRef.current = null;
    };
  }, []);

  const fetchCaptureStatus = useCallback(
    async (signal?: AbortSignal) => {
      if (!apiOnline) {
        setEngineStatus(null);
        return;
      }
      try {
        const status = await api.getCaptureStatus(signal);
        if (!signal?.aborted) {
          setEngineStatus(status);
        }
      } catch {
        if (!signal?.aborted) {
          setEngineStatus(null);
        }
      }
    },
    [apiOnline]
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchCaptureStatus(controller.signal);
    return () => controller.abort();
  }, [fetchCaptureStatus]);

  useEffect(() => {
    if (analysis) {
      setSelectedFile({ name: analysis.filename, size: analysis.file_size_bytes });
    }
  }, [analysis?.capture_id, analysis?.filename, analysis?.file_size_bytes]);

  useEffect(() => {
    setPacketPage(1);
  }, [activeCaptureId, protocolFilter, globalSearchQuery]);

  useEffect(() => {
    setProtocolFilter('ALL');
  }, [activeCaptureId]);

  // Fetch paginated packets ONLY when activeCaptureId / pagination / filter changes
  useEffect(() => {
    if (!activeCaptureId || !currentUser || !apiOnline) {
      setPagedPackets([]);
      setFilteredTotalPackets(0);
      setTotalCapturePackets(0);
      setTotalPages(1);
      return;
    }

    const controller = new AbortController();
    setLoadingPackets(true);
    setPacketsError(null);

    api
      .getCapturePackets(
        activeCaptureId,
        {
          page: packetPage,
          page_size: PACKET_PAGE_SIZE,
          protocol: protocolFilter,
          search: globalSearchQuery,
        },
        controller.signal
      )
      .then((res) => {
        if (controller.signal.aborted) return;
        setPagedPackets(res.packets);
        setTotalCapturePackets(res.total_packets);
        setFilteredTotalPackets(res.filtered_total);
        setTotalPages(res.total_pages);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setPacketsError(err instanceof Error ? err.message : 'Failed to load stored packets.');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoadingPackets(false);
      });

    return () => {
      controller.abort();
    };
  }, [activeCaptureId, packetPage, protocolFilter, globalSearchQuery, currentUser, apiOnline]);

  const validateAndProcessFile = async (file: File) => {
    setErrorMsg(null);

    const ext = getFileExtension(file.name);
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      const msg = `Unsupported file format "${ext || 'unknown'}". Please select a .pcap, .pcapng, or .cap capture file.`;
      setErrorMsg(msg);
      addNotification('Invalid Capture Format', msg, 'warning');
      return;
    }

    if (file.size === 0) {
      const msg = 'The selected capture file is empty (0 bytes).';
      setErrorMsg(msg);
      addNotification('Empty Capture File', msg, 'warning');
      return;
    }

    if (file.size > maxFileSizeBytes) {
      const msg = `File "${file.name}" (${formatBytes(file.size)}) exceeds the ${maxFileSizeMb}MB maximum limit.`;
      setErrorMsg(msg);
      addNotification('File Too Large', msg, 'warning');
      return;
    }

    setSelectedFile({ name: file.name, size: file.size });

    if (!apiOnline) {
      const msg = 'Backend API is offline. Start the FastAPI server before uploading captures.';
      setErrorMsg(msg);
      addNotification('Backend Offline', msg, 'error');
      return;
    }

    if (!currentUser) {
      const msg = 'Authentication required. Please sign in via the top bar to upload and analyze capture files.';
      setErrorMsg(msg);
      addNotification('Sign In Required', msg, 'warning');
      return;
    }

    setIsUploading(true);
    setProcessingStage('uploading');
    setUploadPercent(0);
    setUploadBytes({ loaded: 0, total: file.size });
    setProtocolFilter('ALL');
    setPacketPage(1);

    const handle = api.uploadCaptureWithHandle(file, (percent, loaded, total) => {
      setUploadPercent(percent);
      setUploadBytes({ loaded, total });
      if (percent >= 100) {
        setProcessingStage('analyzing');
      }
    });
    uploadHandleRef.current = handle;

    try {
      const result = await handle.promise;
      uploadHandleRef.current = null;
      setProcessingStage('idle');
      await registerAnalysisResult(result);
      setSelectedFile({ name: result.filename, size: result.file_size_bytes });
      addNotification(
        'Capture Analyzed',
        `Processed ${result.total_packets} packets from ${result.filename} via ${result.engine.toUpperCase()}.`,
        'success'
      );
    } catch (err: unknown) {
      uploadHandleRef.current = null;
      const message =
        err instanceof Error ? err.message : 'Failed to upload and analyze capture file.';
      if (message !== 'Upload cancelled.') {
        setErrorMsg(message);
        addNotification('Capture Analysis Failed', message, 'error');
      }
    } finally {
      setIsUploading(false);
      setProcessingStage('idle');
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) {
      void validateAndProcessFile(file);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (isUploading || isLoadingSample) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void validateAndProcessFile(file);
    }
  };

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isUploading && !isLoadingSample) {
      setIsDragging(true);
    }
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  };

  const handleOpenPicker = () => {
    if (isUploading || isLoadingSample) return;
    fileInputRef.current?.click();
  };

  const handleDropzoneKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      handleOpenPicker();
    }
  };

  const handleLoadSampleCapture = async () => {
    if (isUploading || isLoadingSample) return;
    setErrorMsg(null);

    if (!apiOnline) {
      const msg = 'Backend API is offline. Start the FastAPI server to analyze the sample capture.';
      setErrorMsg(msg);
      addNotification('Backend Offline', msg, 'error');
      return;
    }

    if (!currentUser) {
      const msg = 'Authentication required. Please sign in via the top bar to load the sample capture.';
      setErrorMsg(msg);
      addNotification('Sign In Required', msg, 'warning');
      return;
    }

    setIsLoadingSample(true);
    setProcessingStage('analyzing');
    setProtocolFilter('ALL');
    setPacketPage(1);

    try {
      const result = await api.analyzeSampleCapture();
      await registerAnalysisResult(result);
      setSelectedFile({ name: result.filename, size: result.file_size_bytes });
      addNotification(
        'Sample Capture Loaded',
        `Analyzed ${result.total_packets} packets from ${result.filename}.`,
        'success'
      );
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : 'Failed to load sample capture from server.';
      setErrorMsg(message);
      addNotification('Sample Capture Failed', message, 'error');
    } finally {
      setIsLoadingSample(false);
      setProcessingStage('idle');
    }
  };

  const handleExportJson = () => {
    if (!analysis) return;
    try {
      const payload = JSON.stringify(analysis, null, 2);
      const blob = new Blob([payload], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const baseName = analysis.filename
        .replace(/\.(pcapng|pcap|cap)$/i, '')
        .replace(/[^a-zA-Z0-9._-]+/g, '_');
      const exportName = `${baseName || 'capture'}_analysis.json`;

      const link = document.createElement('a');
      link.href = url;
      link.download = exportName;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      addNotification('JSON Exported', `Saved ${exportName}`, 'success');
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unable to export JSON analysis file.';
      setErrorMsg(message);
      addNotification('Export Failed', message, 'error');
    }
  };

  const activeFilename = selectedFile?.name || analysis?.filename || null;
  const availableProtocols = analysis
    ? ['ALL', ...analysis.protocols.map((p) => p.protocol)]
    : ['ALL'];

  const busy = isUploading || isLoadingSample;
  const sampleUnavailable = Boolean(engineStatus && !engineStatus.sample_available);
  const displayError = errorMsg || captureError;

  return (
    <>
      <div className="netscope-hero-banner" style={{ flexWrap: 'wrap', gap: '16px' }}>
        <div className="hero-banner-left">
          <div className="hero-icon-container">
            <UploadCloud size={30} />
          </div>
          <div className="hero-titles">
            <h1 className="hero-title">Upload Network Capture</h1>
            <p className="hero-subtitle">
              PCAP / PCAPNG Packet Forensics &amp; Threat Inspection —{' '}
              <strong>Upload. Dissect. Export.</strong>
            </p>
            {activeFilename && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                  marginTop: '6px',
                  flexWrap: 'wrap',
                }}
              >
                <span className="hero-pill-badge">
                  <FileCode size={12} color="var(--accent-red)" />
                  <span className="mono">{activeFilename}</span>
                  {selectedFile?.size ? (
                    <span style={{ color: 'var(--text-muted)' }}>
                      ({formatBytes(selectedFile.size)})
                    </span>
                  ) : null}
                </span>
              </div>
            )}
          </div>
        </div>

        <div className="hero-badge-container" style={{ flexWrap: 'wrap' }}>
          {captures.length > 1 && (
            <select
              className="form-input"
              style={{ height: '32px', fontSize: '12px', padding: '0 8px' }}
              value={activeCaptureId || ''}
              onChange={(e) => setActiveCaptureId(e.target.value || null)}
              aria-label="Select stored capture"
            >
              {captures.map((c) => (
                <option key={c.capture_id} value={c.capture_id}>
                  {c.filename} ({c.total_packets} pkts)
                </option>
              ))}
            </select>
          )}

          {analysis?.severity && (
            <span
              className={`badge ${getSeverityBadgeClass(analysis.severity)}`}
              style={{ padding: '6px 12px' }}
            >
              <Shield size={12} />
              <span>Severity: {analysis.severity}</span>
            </span>
          )}

          <button
            className="btn btn-secondary btn-sm"
            onClick={() => void handleLoadSampleCapture()}
            disabled={busy || !apiOnline || sampleUnavailable}
            title={
              sampleUnavailable
                ? 'No sample capture file is configured on the server'
                : 'Load and analyze server sample capture'
            }
            type="button"
          >
            {isLoadingSample ? <Loader2 size={14} className="spin" /> : <Play size={14} />}
            <span>{isLoadingSample ? 'Analyzing Sample...' : 'Load Sample Capture'}</span>
          </button>

          <button
            className="btn btn-primary btn-sm"
            onClick={handleExportJson}
            disabled={!analysis || busy}
            type="button"
          >
            <Download size={14} />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      <div className="panel-card">
        <div className="panel-header" style={{ flexWrap: 'wrap', gap: '10px' }}>
          <div className="panel-title-group">
            <FolderOpen size={16} color="var(--accent-red)" />
            <h2 className="panel-title">Upload Network Capture File</h2>
          </div>

          <div className="panel-controls">
            {apiOnline && engineStatus ? (
              <span
                className={`badge ${engineStatus.tshark_available ? 'badge-success' : 'badge-info'}`}
              >
                {engineStatus.tshark_available ? 'TShark Engine Ready' : 'Binary Parser Ready'} ·
                Max {maxFileSizeMb}MB
              </span>
            ) : (
              <span className={`badge ${apiOnline ? 'badge-neutral' : 'badge-critical'}`}>
                {apiOnline ? 'Checking Engine...' : 'Backend Offline'}
              </span>
            )}
          </div>
        </div>

        <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <input
            ref={fileInputRef}
            type="file"
            accept=".pcap,.pcapng,.cap"
            onChange={handleFileInputChange}
            style={{ display: 'none' }}
          />

          <div
            role="button"
            tabIndex={busy ? -1 : 0}
            aria-label="Click or Drag & Drop PCAP / PCAPNG File Here"
            className={`capture-dropzone ${isDragging ? 'dragging' : ''} ${busy ? 'disabled' : ''}`}
            onClick={handleOpenPicker}
            onKeyDown={handleDropzoneKeyDown}
            onDrop={handleDrop}
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
          >
            <div className="capture-dropzone-icon">
              {busy ? <Loader2 size={26} className="spin" /> : <FolderOpen size={26} />}
            </div>
            <div style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)' }}>
              Click or Drag &amp; Drop PCAP / PCAPNG File Here
            </div>
            <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)' }}>
              Supports .pcap, .pcapng, .cap files up to {maxFileSizeMb}MB
            </div>
          </div>

          {selectedFile && (
            <div
              style={{
                backgroundColor: '#F8F9FA',
                border: '1px solid var(--border-color)',
                borderRadius: 'var(--radius-md)',
                padding: '12px 16px',
                display: 'flex',
                flexDirection: 'column',
                gap: '10px',
              }}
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
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <FileCode size={16} color="var(--accent-red)" />
                  <span className="mono" style={{ fontWeight: 600, fontSize: '13px' }}>
                    {selectedFile.name}
                  </span>
                  <span className="badge badge-neutral">{formatBytes(selectedFile.size)}</span>
                </div>

                {processingStage === 'uploading' && (
                  <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                    Uploading {uploadPercent}% ({formatBytes(uploadBytes.loaded)} /{' '}
                    {formatBytes(uploadBytes.total)})
                  </span>
                )}
                {processingStage === 'analyzing' && (
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      fontSize: '12px',
                      fontWeight: 600,
                      color: 'var(--accent-red)',
                    }}
                  >
                    <Loader2 size={13} className="spin" />
                    Processing packet capture on backend...
                  </span>
                )}
                {processingStage === 'idle' && analysis && analysis.filename === selectedFile.name && (
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      fontSize: '12px',
                      fontWeight: 600,
                      color: 'var(--color-success)',
                    }}
                  >
                    <CheckCircle2 size={14} />
                    Analysis Complete ({analysis.engine.toUpperCase()})
                  </span>
                )}
              </div>

              {(processingStage === 'uploading' || processingStage === 'analyzing') && (
                <div className="capture-progress-track">
                  <div
                    className="capture-progress-fill"
                    style={{ width: `${processingStage === 'analyzing' ? 100 : uploadPercent}%` }}
                  />
                </div>
              )}
            </div>
          )}

          {displayError && (
            <div
              role="alert"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '12px',
                padding: '12px 16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--color-critical-bg)',
                border: '1px solid #FECACA',
                color: '#991B1B',
                fontSize: '13px',
                fontWeight: 500,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <AlertCircle size={16} style={{ flexShrink: 0 }} />
                <span>{displayError}</span>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                onClick={() => setErrorMsg(null)}
                aria-label="Dismiss error"
              >
                <X size={15} />
              </button>
            </div>
          )}
        </div>
      </div>

      {loadingSummary && !analysis ? (
        <div className="panel-card">
          <div className="empty-state-box">
            <Loader2 size={26} className="spin" color="var(--accent-red)" />
            <div className="empty-state-title">Loading Stored Packet Capture...</div>
            <div className="empty-state-desc">
              Restoring your previous capture analysis and packets from the NetScope database.
            </div>
          </div>
        </div>
      ) : !analysis ? (
        <div className="panel-card">
          <div className="empty-state-box">
            <div className="empty-state-icon">
              <Network size={22} />
            </div>
            <div className="empty-state-title">No Packet Capture Analyzed Yet</div>
            <div className="empty-state-desc">
              Upload a <code>.pcap</code>, <code>.pcapng</code>, or <code>.cap</code> file above, or
              click <strong>Load Sample Capture</strong> to inspect protocols, IP talkers, DNS/HTTP
              telemetry, and potential anomalies.
            </div>
          </div>
        </div>
      ) : (
        <>
          <div className="metrics-grid-4">
            <MetricCard
              label="Capture Filename"
              value={
                analysis.filename.length > 18
                  ? `${analysis.filename.slice(0, 15)}...`
                  : analysis.filename
              }
              icon={FileCode}
              subtitle={`${formatBytes(analysis.file_size_bytes)} · ${analysis.engine.toUpperCase()} engine`}
            />

            <MetricCard
              label="Total Packets"
              value={analysis.total_packets.toLocaleString()}
              icon={Layers}
              subtitle={`${formatBytes(analysis.total_bytes)} captured`}
            />

            <MetricCard
              label="Capture Duration"
              value={`${analysis.duration_seconds.toFixed(2)}s`}
              icon={Clock}
              subtitle={
                analysis.start_time
                  ? `Started ${new Date(analysis.start_time).toLocaleTimeString()}`
                  : 'Timestamp metadata unavailable'
              }
            />

            <MetricCard
              label="Suspicious Findings"
              value={analysis.suspicious_activity.length}
              icon={AlertTriangle}
              trend={
                analysis.severity
                  ? {
                      direction:
                        analysis.severity === 'HIGH' || analysis.severity === 'CRITICAL'
                          ? 'down'
                          : 'neutral',
                      text: analysis.severity,
                    }
                  : undefined
              }
              subtitle={
                analysis.suspicious_activity.length > 0
                  ? 'Review flagged traffic below'
                  : 'No anomalies flagged'
              }
            />
          </div>

          <div className="panel-card">
            <div className="panel-header">
              <div className="panel-title-group">
                <Shield size={16} color="var(--accent-red)" />
                <h2 className="panel-title">Identified Suspicious Activity</h2>
              </div>
              {analysis.severity && (
                <span className={`badge ${getSeverityBadgeClass(analysis.severity)}`}>
                  Overall: {analysis.severity}
                </span>
              )}
            </div>
            <div className="panel-body">
              {analysis.suspicious_activity.length === 0 ? (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '10px',
                    color: 'var(--text-secondary)',
                    fontSize: '13px',
                  }}
                >
                  <CheckCircle2 size={18} color="var(--color-success)" />
                  <span>
                    No suspicious traffic patterns or high-risk port anomalies were detected in this
                    capture.
                  </span>
                </div>
              ) : (
                <div className="table-container">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Severity</th>
                        <th>Category</th>
                        <th>Finding</th>
                        <th>Endpoints</th>
                        <th>Packets</th>
                      </tr>
                    </thead>
                    <tbody>
                      {analysis.suspicious_activity.map((finding, idx) => (
                        <tr key={`${finding.title}-${idx}`}>
                          <td>
                            <span className={`badge ${getSeverityBadgeClass(finding.severity)}`}>
                              {finding.severity}
                            </span>
                          </td>
                          <td style={{ fontWeight: 600 }}>{finding.category}</td>
                          <td>
                            <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                              {finding.title}
                            </div>
                            <div
                              style={{
                                fontSize: '12px',
                                color: 'var(--text-secondary)',
                                marginTop: '2px',
                              }}
                            >
                              {finding.description}
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: '12px' }}>
                            {finding.source_ip || '-'}
                            {finding.dest_ip ? ` → ${finding.dest_ip}` : ''}
                            {finding.dest_port ? `:${finding.dest_port}` : ''}
                          </td>
                          <td className="mono">{finding.packet_count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <div className="capture-grid-2">
            <div className="panel-card">
              <div className="panel-header">
                <div className="panel-title-group">
                  <Activity size={16} color="var(--accent-red)" />
                  <h2 className="panel-title">Protocol Distribution</h2>
                </div>
                <span className="badge badge-neutral">{analysis.protocols.length} protocols</span>
              </div>
              <div className="panel-body">
                {analysis.protocols.length === 0 ? (
                  <p style={{ color: 'var(--text-secondary)', fontSize: '13px' }}>
                    No protocol records found.
                  </p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    {analysis.protocols.map((proto) => (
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
                          <span style={{ color: 'var(--text-secondary)' }}>
                            {proto.count.toLocaleString()} pkts ({proto.percentage}%)
                          </span>
                        </div>
                        <div className="capture-progress-track" style={{ height: '6px' }}>
                          <div
                            className="capture-progress-fill"
                            style={{ width: `${Math.min(100, proto.percentage)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="panel-card">
              <div className="panel-header">
                <div className="panel-title-group">
                  <Server size={16} color="var(--accent-red)" />
                  <h2 className="panel-title">TCP, UDP, DNS &amp; HTTP Statistics</h2>
                </div>
              </div>
              <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div className="meta-box-grid">
                  <div>
                    <div className="inspector-meta-label">TCP Packets</div>
                    <div className="inspector-meta-value mono">
                      {analysis.tcp_stats.total_packets}
                    </div>
                    <div className="form-hint">
                      SYN: {analysis.tcp_stats.syn_count} · SYN-ACK:{' '}
                      {analysis.tcp_stats.syn_ack_count} · RST: {analysis.tcp_stats.rst_count} ·
                      FIN: {analysis.tcp_stats.fin_count}
                    </div>
                  </div>
                  <div>
                    <div className="inspector-meta-label">UDP Packets</div>
                    <div className="inspector-meta-value mono">
                      {analysis.udp_stats.total_packets}
                    </div>
                    <div className="form-hint">
                      Unique Dst Ports: {analysis.udp_stats.unique_dst_ports.length}
                    </div>
                  </div>
                  <div>
                    <div className="inspector-meta-label">DNS Queries</div>
                    <div className="inspector-meta-value mono">
                      {analysis.dns_stats.total_queries}
                    </div>
                    <div className="form-hint">
                      Unique Domains: {analysis.dns_stats.unique_domains.length}
                    </div>
                  </div>
                  <div>
                    <div className="inspector-meta-label">HTTP Requests</div>
                    <div className="inspector-meta-value mono">
                      {analysis.http_stats.total_requests}
                    </div>
                    <div className="form-hint">Hosts: {analysis.http_stats.hosts.length}</div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div className="capture-grid-2">
            <div className="panel-card">
              <div className="panel-header">
                <div className="panel-title-group">
                  <Globe size={16} color="var(--accent-red)" />
                  <h2 className="panel-title">Source IP Addresses</h2>
                </div>
                <span className="badge badge-neutral">{analysis.source_ips.length}</span>
              </div>
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Packets</th>
                      <th>Bytes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.source_ips.length === 0 ? (
                      <tr>
                        <td colSpan={3} style={{ color: 'var(--text-secondary)' }}>
                          No IPv4/IPv6 source addresses observed.
                        </td>
                      </tr>
                    ) : (
                      analysis.source_ips.map((entry) => (
                        <tr key={entry.ip}>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            {entry.ip}
                          </td>
                          <td className="mono">{entry.packet_count.toLocaleString()}</td>
                          <td className="mono">{formatBytes(entry.bytes)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="panel-card">
              <div className="panel-header">
                <div className="panel-title-group">
                  <Globe size={16} color="var(--accent-red)" />
                  <h2 className="panel-title">Destination IP Addresses</h2>
                </div>
                <span className="badge badge-neutral">{analysis.dest_ips.length}</span>
              </div>
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Destination IP</th>
                      <th>Packets</th>
                      <th>Bytes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.dest_ips.length === 0 ? (
                      <tr>
                        <td colSpan={3} style={{ color: 'var(--text-secondary)' }}>
                          No IPv4/IPv6 destination addresses observed.
                        </td>
                      </tr>
                    ) : (
                      analysis.dest_ips.map((entry) => (
                        <tr key={entry.ip}>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            {entry.ip}
                          </td>
                          <td className="mono">{entry.packet_count.toLocaleString()}</td>
                          <td className="mono">{formatBytes(entry.bytes)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div className="panel-card">
            <div className="panel-header" style={{ flexWrap: 'wrap', gap: '10px' }}>
              <div className="panel-title-group">
                <Layers size={16} color="var(--accent-red)" />
                <h2 className="panel-title">Packet Dissection</h2>
                <span className="badge badge-neutral">
                  Showing {pagedPackets.length} of {filteredTotalPackets.toLocaleString()} packets
                  {filteredTotalPackets !== totalCapturePackets
                    ? ` (${totalCapturePackets.toLocaleString()} total)`
                    : ''}
                </span>
              </div>

              <div className="pill-tabs-container">
                {availableProtocols.map((proto) => (
                  <button
                    key={proto}
                    type="button"
                    className={`pill-tab-btn ${protocolFilter === proto ? 'active' : ''}`}
                    style={{ padding: '4px 12px', fontSize: '12px' }}
                    onClick={() => setProtocolFilter(proto)}
                  >
                    {proto}
                  </button>
                ))}
              </div>
            </div>

            {packetsError && (
              <div
                role="alert"
                style={{
                  padding: '10px 16px',
                  backgroundColor: 'var(--color-critical-bg)',
                  color: '#991B1B',
                  fontSize: '12.5px',
                }}
              >
                {packetsError}
              </div>
            )}

            <div className="table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>No.</th>
                    <th>Time (s)</th>
                    <th>Protocol</th>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>Length</th>
                    <th>Info</th>
                  </tr>
                </thead>
                <tbody>
                  {loadingPackets ? (
                    <tr>
                      <td
                        colSpan={7}
                        style={{
                          textAlign: 'center',
                          padding: '24px',
                          color: 'var(--text-secondary)',
                        }}
                      >
                        <Loader2
                          size={18}
                          className="spin"
                          style={{ verticalAlign: 'middle', marginRight: '8px' }}
                        />
                        Loading stored packets...
                      </td>
                    </tr>
                  ) : pagedPackets.length === 0 ? (
                    <tr>
                      <td
                        colSpan={7}
                        style={{
                          textAlign: 'center',
                          color: 'var(--text-secondary)',
                          padding: '24px',
                        }}
                      >
                        No packets match the current filter.
                      </td>
                    </tr>
                  ) : (
                    pagedPackets.map((pkt) => (
                      <tr key={pkt.id ?? pkt.frame_number}>
                        <td className="mono">{pkt.frame_number}</td>
                        <td className="mono">{pkt.timestamp.toFixed(4)}</td>
                        <td>
                          <span className="badge badge-info">{pkt.protocol}</span>
                        </td>
                        <td className="mono" style={{ fontSize: '12px' }}>
                          {pkt.source_ip}
                          {pkt.source_port !== null && pkt.source_port !== undefined
                            ? `:${pkt.source_port}`
                            : ''}
                        </td>
                        <td className="mono" style={{ fontSize: '12px' }}>
                          {pkt.dest_ip}
                          {pkt.dest_port !== null && pkt.dest_port !== undefined
                            ? `:${pkt.dest_port}`
                            : ''}
                        </td>
                        <td className="mono">{pkt.length}</td>
                        <td style={{ fontSize: '12.5px', color: 'var(--text-secondary)' }}>
                          {pkt.info}
                        </td>
                      </tr>
                    ))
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
                Page {packetPage} of {totalPages} · Showing {pagedPackets.length} of{' '}
                {filteredTotalPackets.toLocaleString()} packets
              </span>
              <div style={{ display: 'flex', gap: '6px' }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={packetPage <= 1 || loadingPackets}
                  onClick={() => setPacketPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft size={14} />
                  <span>Previous</span>
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={packetPage >= totalPages || loadingPackets}
                  onClick={() => setPacketPage((p) => Math.min(totalPages, p + 1))}
                >
                  <span>Next</span>
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </div>
        </>
      )}
    </>
  );
};
