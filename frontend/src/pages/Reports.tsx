import React, { useState, useEffect, useCallback } from 'react';
import { FileText, Download, Shield, FileCheck, RefreshCw, Clock, AlertCircle } from 'lucide-react';
import { SecurityReport, ScanSummaryResponse, UserResponse, mapCaptureSeverity } from '../types';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useCapture } from '../context/CaptureContext';
import { useNotifications } from '../context/NotificationContext';
import { InvestigationPanel } from '../components/InvestigationPanel';

interface ReportsProps {
  apiOnline: boolean;
  globalSearchQuery: string;
}

function makeReportId(prefix: string): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
  }
  return `${prefix}-${Date.now().toString(36)}`;
}

const GENERATED_REPORTS_PREFIX = 'netscope_generated_reports_';

function generatedReportsStorageKey(user: UserResponse | null): string {
  return `${GENERATED_REPORTS_PREFIX}${user ? user.id : 'guest'}`;
}

function readGeneratedReports(user: UserResponse | null): SecurityReport[] {
  try {
    const raw = localStorage.getItem(generatedReportsStorageKey(user));
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is SecurityReport => {
        if (!item || typeof item !== 'object') return false;
        const r = item as Partial<SecurityReport>;
        return (
          typeof r.id === 'string' &&
          typeof r.title === 'string' &&
          typeof r.category === 'string' &&
          typeof r.generatedAt === 'string' &&
          typeof r.severity === 'string' &&
          typeof r.summary === 'string' &&
          typeof r.details === 'string'
        );
      })
      .slice(0, 20);
  } catch {
    return [];
  }
}

function writeGeneratedReports(user: UserResponse | null, reports: SecurityReport[]): void {
  try {
    localStorage.setItem(generatedReportsStorageKey(user), JSON.stringify(reports.slice(0, 20)));
  } catch {
    // ignore storage errors
  }
}

export const Reports: React.FC<ReportsProps> = ({ apiOnline, globalSearchQuery }) => {
  const { currentUser } = useAuth();
  const { activeSummary, captures, refreshCaptures } = useCapture();
  const { addNotification } = useNotifications();

  const [selectedCategory, setSelectedCategory] = useState<string>('All Reports');
  const [reports, setReports] = useState<SecurityReport[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [generating, setGenerating] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadReports = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadError(null);
      try {
        let scans: ScanSummaryResponse[] = [];
        if (currentUser && apiOnline) {
          scans = await api.getScanHistory(signal);
        }
        if (signal?.aborted) return;

        const captureProtocols = activeSummary
          ? activeSummary.protocols
              .map((p) => `${p.protocol} (${p.count} pkts, ${p.percentage}%)`)
              .join(', ')
          : '';
        const captureTopTalkers = activeSummary
          ? activeSummary.source_ips
              .slice(0, 5)
              .map((ip) => `${ip.ip} (${ip.packet_count} pkts / ${ip.bytes} bytes)`)
              .join(', ')
          : '';
        const captureFindingsText =
          activeSummary && activeSummary.suspicious_activity.length > 0
            ? activeSummary.suspicious_activity
                .map((f) => `[${f.severity}] ${f.title}: ${f.description}`)
                .join('\n')
            : 'No suspicious traffic anomalies flagged.';

        const openPortTotal = scans.reduce((acc, s) => acc + (s.open_ports_count || 0), 0);

        const compiled: SecurityReport[] = [
          {
            id: 'rep-001',
            title: 'Network Port Reconnaissance Audit',
            category: 'Network Activity',
            generatedAt: new Date().toISOString(),
            author: currentUser?.email || 'System Automated Auditor',
            severity: openPortTotal > 0 ? 'Medium' : 'Low',
            findingsCount: openPortTotal,
            targetOrScope: 'Local Subnet & Authorized Targets',
            summary: `Comprehensive network probe covering ${scans.length} target hosts. Detected ${openPortTotal} open ports and active socket connections.`,
            details: `Scans Recorded: ${scans.length}\nOpen Ports Total: ${openPortTotal}\nAuthorized Scope: Configured via backend SCAN_ALLOWED_CIDRS.`,
          },
          {
            id: 'rep-002',
            title: activeSummary
              ? `Capture Threat Audit — ${activeSummary.filename}`
              : 'Capture Threat Audit (No Capture Loaded)',
            category: 'Security Events',
            generatedAt: activeSummary?.analyzed_at || new Date().toISOString(),
            author: 'Netscope AI Intelligence Engine',
            severity: activeSummary ? mapCaptureSeverity(activeSummary.severity) : 'Low',
            findingsCount: activeSummary ? activeSummary.suspicious_activity.length : 0,
            targetOrScope: activeSummary ? activeSummary.filename : 'None',
            summary: activeSummary
              ? `Analyzed ${activeSummary.total_packets} packets (${activeSummary.total_bytes} bytes) from ${activeSummary.filename}. Identified ${activeSummary.suspicious_activity.length} suspicious finding(s) with overall severity ${activeSummary.severity || 'LOW'}.`
              : 'No packet capture is currently stored in SQLite. Capture live traffic in Network Monitor or upload a PCAP file to generate threat findings.',
            details: activeSummary
              ? `Capture ID: ${activeSummary.capture_id || 'N/A'}\nEngine: ${activeSummary.engine.toUpperCase()}\nTop Source IPs: ${captureTopTalkers || 'None'}\nFindings:\n${captureFindingsText}`
              : 'No active capture records in SQLite.',
          },
          {
            id: 'rep-003',
            title: activeSummary
              ? `Packet Telemetry — ${activeSummary.filename}`
              : 'Packet Telemetry & Protocol Distribution',
            category: 'Packet Analysis',
            generatedAt: activeSummary?.analyzed_at || new Date().toISOString(),
            author: 'Netscope AI Packet Inspector',
            severity: activeSummary ? mapCaptureSeverity(activeSummary.severity) : 'Low',
            findingsCount: activeSummary ? activeSummary.total_packets : 0,
            targetOrScope: activeSummary
              ? `${activeSummary.filename} (${captures.length} stored capture(s))`
              : 'PCAP Capture Trace',
            summary: activeSummary
              ? `Dissected ${activeSummary.total_packets} packets over ${activeSummary.duration_seconds.toFixed(2)}s. Protocols: ${captureProtocols || 'None'}. DNS queries: ${activeSummary.dns_stats.total_queries}, HTTP requests: ${activeSummary.http_stats.total_requests}.`
              : 'Upload a PCAP/PCAPNG capture in Upload Capture to generate live packet telemetry and protocol distribution reports.',
            details: activeSummary
              ? `Filename: ${activeSummary.filename}\nTotal Packets: ${activeSummary.total_packets}\nTotal Bytes: ${activeSummary.total_bytes}\nDuration: ${activeSummary.duration_seconds.toFixed(4)}s\nProtocols: ${captureProtocols || 'None'}\nTop Source IPs: ${captureTopTalkers || 'None'}\nDNS Domains: ${activeSummary.dns_stats.unique_domains.join(', ') || 'None'}\nHTTP URIs: ${activeSummary.http_stats.uris.join(', ') || 'None'}`
              : 'No stored packet capture loaded yet. Use Upload Capture to analyze a trace.',
          },
        ];

        const saved = readGeneratedReports(currentUser);
        const merged = [...saved, ...compiled].filter(
          (rep, idx, arr) => arr.findIndex((x) => x.id === rep.id) === idx
        );
        setReports(merged);
      } catch (err: unknown) {
        if (!signal?.aborted) {
          setLoadError(err instanceof Error ? err.message : 'Failed to compile reports.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [currentUser, apiOnline, activeSummary, captures.length]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadReports(controller.signal);
    return () => controller.abort();
  }, [loadReports]);

  const handleRefresh = async () => {
    await refreshCaptures();
    await loadReports();
  };

  const handleDownloadReport = (report: SecurityReport) => {
    const reportContent = `================================================================================
NETSCOPE AI 2.0 — SECURITY AUDIT REPORT
================================================================================
Title:           ${report.title}
Report ID:       ${report.id}
Category:        ${report.category}
Generated At:    ${new Date(report.generatedAt).toUTCString()}
Author:          ${report.author}
Severity Rating: ${report.severity.toUpperCase()}
Findings Count:  ${report.findingsCount}
Target Scope:    ${report.targetOrScope}

EXECUTIVE SUMMARY:
--------------------------------------------------------------------------------
${report.summary}

TECHNICAL AUDIT DETAILS:
--------------------------------------------------------------------------------
${report.details}

© 2026 NETSCOPE AI. All rights reserved.
================================================================================`;

    const blob = new Blob([reportContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `NETSCOPE-${report.id}-${report.category.replace(/\s+/g, '_')}.txt`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    addNotification('Report Exported', `Downloaded ${link.download}`, 'success');
  };

  const handleGenerateFreshReport = async () => {
    if (generating) return;
    setGenerating(true);
    setLoadError(null);
    try {
      const scans = currentUser && apiOnline ? await api.getScanHistory() : [];
      const newReport: SecurityReport = {
        id: makeReportId('rep'),
        title: `On-Demand Investigation Audit (${new Date().toLocaleDateString()})`,
        category: 'Investigation Summary',
        generatedAt: new Date().toISOString(),
        author: currentUser?.email || 'Investigator',
        severity: activeSummary
          ? mapCaptureSeverity(activeSummary.severity)
          : scans.some((s) => s.open_ports_count > 0)
          ? 'Medium'
          : 'Low',
        findingsCount:
          scans.reduce((a, s) => a + (s.open_ports_count || 0), 0) +
          (activeSummary?.suspicious_activity.length || 0),
        targetOrScope: activeSummary ? activeSummary.filename : 'Current Runtime Environment',
        summary: activeSummary
          ? `Fresh investigation snapshot consolidating ${scans.length} scan job(s) and stored capture ${activeSummary.filename} (${activeSummary.total_packets} packets, ${activeSummary.suspicious_activity.length} findings).`
          : `Fresh investigation snapshot generated on demand. Consolidated current scan telemetry and backend health status.`,
        details: `Scan Jobs Recorded: ${scans.length}\nActive Capture: ${
          activeSummary
            ? `${activeSummary.filename} (${activeSummary.total_packets} packets, severity ${activeSummary.severity || 'LOW'})`
            : 'None'
        }\nAPI Health: ${apiOnline ? 'ONLINE' : 'OFFLINE'}\nTimestamp: ${new Date().toISOString()}`,
      };

      const saved = readGeneratedReports(currentUser);
      const nextSaved = [newReport, ...saved.filter((r) => r.id !== newReport.id)].slice(0, 20);
      writeGeneratedReports(currentUser, nextSaved);
      setReports((prev) => [newReport, ...prev.filter((r) => r.id !== newReport.id)]);
      addNotification('Report Generated', `Created ${newReport.title}`, 'success');
    } catch (err: unknown) {
      setLoadError(err instanceof Error ? err.message : 'Error generating report.');
    } finally {
      setGenerating(false);
    }
  };

  const effectiveSearch = globalSearchQuery.toLowerCase().trim();

  const filteredReports = reports.filter((rep) => {
    if (selectedCategory !== 'All Reports' && rep.category !== selectedCategory) {
      return false;
    }
    if (effectiveSearch) {
      const text = `${rep.title} ${rep.summary} ${rep.category} ${rep.severity}`.toLowerCase();
      if (!text.includes(effectiveSearch)) return false;
    }
    return true;
  });

  return (
    <>
      <div className="netscope-hero-banner">
        <div className="hero-banner-left">
          <div className="hero-icon-container">
            <FileText size={30} />
          </div>
          <div className="hero-titles">
            <h1 className="hero-title">Security Reports</h1>
            <p className="hero-subtitle">
              Audit Telemetry, Threat Summaries &amp; Compliance Export —{' '}
              <strong>Generate. Review. Export.</strong>
            </p>
          </div>
        </div>
        <div className="hero-badge-container">
          <button
            className="btn btn-primary btn-sm"
            onClick={() => void handleGenerateFreshReport()}
            disabled={generating}
            type="button"
          >
            <FileCheck size={14} />
            <span>{generating ? 'Compiling Report...' : 'Generate Security Report'}</span>
          </button>
        </div>
      </div>

      {loadError && (
        <div
          role="alert"
          style={{
            padding: '10px 16px',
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
          <span>{loadError}</span>
        </div>
      )}

      <div
        className="pill-tabs-container"
        style={{
          background: '#FFFFFF',
          padding: '12px 18px',
          borderRadius: 'var(--radius-lg)',
          border: '1px solid var(--border-color)',
        }}
      >
        {[
          'All Reports',
          'Network Activity',
          'Security Events',
          'Packet Analysis',
          'Investigation Summary',
        ].map((cat) => (
          <button
            key={cat}
            className={`pill-tab-btn ${selectedCategory === cat ? 'active' : ''}`}
            onClick={() => setSelectedCategory(cat)}
            type="button"
          >
            {cat}
          </button>
        ))}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1.8fr', gap: '20px' }}>
        <div className="panel-card">
          <div className="panel-header">
            <div className="panel-title-group">
              <Shield size={16} color="var(--accent-red)" />
              <h2 className="panel-title">Audit Overview</h2>
            </div>
            <span className="badge badge-success">Export Ready</span>
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            {activeSummary && activeSummary.protocols.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {activeSummary.protocols.slice(0, 6).map((p) => (
                  <div key={p.protocol} style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
                      <span className="mono" style={{ fontWeight: 700 }}>
                        {p.protocol}
                      </span>
                      <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                        {p.count} pkts ({p.percentage}%)
                      </span>
                    </div>
                    <div
                      style={{
                        height: '7px',
                        background: '#F1F2F5',
                        borderRadius: '4px',
                        overflow: 'hidden',
                      }}
                    >
                      <div
                        style={{
                          width: `${Math.min(100, Math.max(2, p.percentage))}%`,
                          height: '100%',
                          background: 'var(--accent-red)',
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div
                style={{
                  padding: '24px 12px',
                  textAlign: 'center',
                  fontSize: '12.5px',
                  color: 'var(--text-muted)',
                }}
              >
                No active packet capture telemetry loaded ({captures.length} stored capture(s)).
              </div>
            )}

            <div
              style={{
                borderTop: '1px solid var(--border-subtle)',
                paddingTop: '12px',
                fontSize: '12.5px',
                color: 'var(--text-secondary)',
              }}
            >
              Reports are compiled from verified SQLite packet capture records, host port
              reconnaissance jobs, and authenticated investigation sessions.
            </div>
          </div>
        </div>

        <div className="panel-card">
          <div className="panel-header">
            <div className="panel-title-group">
              <Clock size={16} color="var(--accent-red)" />
              <h2 className="panel-title">Audit Reports Archive</h2>
              <span className="badge badge-neutral">{filteredReports.length} Available</span>
            </div>
            <button
              className="btn btn-secondary btn-sm"
              onClick={() => void handleRefresh()}
              disabled={loading}
              type="button"
            >
              <RefreshCw size={13} className={loading ? 'spin' : ''} />
              <span>Refresh</span>
            </button>
          </div>

          <div style={{ padding: '16px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {filteredReports.length === 0 ? (
              <div className="empty-state-box" style={{ padding: '24px' }}>
                <span style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
                  No reports match the current category or search filter.
                </span>
              </div>
            ) : (
              filteredReports.map((report) => (
                <div
                  key={report.id}
                  style={{
                    padding: '14px 18px',
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--border-color)',
                    backgroundColor: '#FFFFFF',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '16px',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
                    <div
                      style={{
                        width: '40px',
                        height: '40px',
                        borderRadius: 'var(--radius-md)',
                        backgroundColor: '#FDF2F3',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        color: 'var(--accent-red)',
                        flexShrink: 0,
                      }}
                    >
                      <FileText size={20} />
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '2px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span
                          style={{
                            fontWeight: 700,
                            fontSize: '13.5px',
                            color: 'var(--text-primary)',
                          }}
                        >
                          {report.title}
                        </span>
                        <span
                          className={`badge ${
                            report.severity === 'Critical' || report.severity === 'High'
                              ? 'badge-critical'
                              : report.severity === 'Medium'
                              ? 'badge-warning'
                              : 'badge-success'
                          }`}
                        >
                          {report.severity}
                        </span>
                      </div>
                      <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                        {report.summary}
                      </span>
                      <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                        Scope: {report.targetOrScope} ·{' '}
                        {new Date(report.generatedAt).toLocaleDateString()} · {report.findingsCount}{' '}
                        findings
                      </span>
                    </div>
                  </div>

                  <button
                    className="btn btn-secondary btn-sm"
                    onClick={() => handleDownloadReport(report)}
                    title="Download verified audit file"
                    type="button"
                  >
                    <Download size={14} />
                    <span>Download</span>
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <InvestigationPanel apiOnline={apiOnline} captures={captures} />
    </>
  );
};
