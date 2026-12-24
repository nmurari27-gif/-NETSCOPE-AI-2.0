import React from 'react';
import {
  Info,
  Shield,
  Server,
  Cpu,
  Layers,
  ExternalLink,
  Code2,
  Lock,
  Terminal,
} from 'lucide-react';
import { HealthResponse } from '../types';
import { api } from '../services/api';

interface AboutProps {
  apiOnline: boolean;
  healthData: HealthResponse | null;
}

export const About: React.FC<AboutProps> = ({ apiOnline, healthData }) => {
  return (
    <>
      <div className="netscope-hero-banner">
        <div className="hero-banner-left">
          <div className="hero-icon-container">
            <Info size={30} />
          </div>
          <div className="hero-titles">
            <h1 className="hero-title">About NETSCOPE AI</h1>
            <p className="hero-subtitle">
              Intelligent Cybersecurity &amp; Network Intelligence Platform —{' '}
              <strong>Built for a safer, smarter network.</strong>
            </p>
          </div>
        </div>
        <div className="hero-badge-container">
          <span className="hero-pill-badge red-accent">
            <Shield size={12} />
            Enterprise Edition 2.0
          </span>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr', gap: '24px' }}>
        <div className="panel-card">
          <div className="panel-header">
            <div className="panel-title-group">
              <Shield size={16} color="var(--accent-red)" />
              <h2 className="panel-title">Platform Purpose &amp; Capabilities</h2>
            </div>
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
              <div
                style={{
                  width: '56px',
                  height: '56px',
                  borderRadius: 'var(--radius-lg)',
                  background: 'linear-gradient(135deg, var(--accent-red), var(--accent-darkred))',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: '#FFFFFF',
                  boxShadow: '0 4px 12px var(--accent-red-glow)',
                  flexShrink: 0,
                }}
              >
                <Shield size={32} />
              </div>
              <div>
                <h3 style={{ fontSize: '18px', fontWeight: 800, color: 'var(--text-primary)' }}>
                  NETSCOPE <span style={{ color: 'var(--accent-red)' }}>AI</span> 2.0
                </h3>
                <span
                  style={{
                    fontSize: '12px',
                    color: 'var(--text-muted)',
                    textTransform: 'uppercase',
                    letterSpacing: '0.5px',
                  }}
                >
                  Investigate · Analyze · Secure
                </span>
              </div>
            </div>

            <p style={{ fontSize: '13.5px', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
              NETSCOPE AI is an advanced cybersecurity intelligence and network reconnaissance
              workspace. It empowers security operators and network engineers to continuously
              monitor host connectivity, conduct targeted asynchronous port reconnaissance, evaluate
              threat intelligence, and interactively investigate packet telemetry using AI
              assistance.
            </p>

            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <span className="badge badge-neutral" style={{ padding: '6px 12px' }}>
                <Cpu size={12} style={{ marginRight: '4px' }} /> AI Powered
              </span>
              <span className="badge badge-neutral" style={{ padding: '6px 12px' }}>
                <Server size={12} style={{ marginRight: '4px' }} /> Asynchronous Scanner
              </span>
              <span className="badge badge-neutral" style={{ padding: '6px 12px' }}>
                <Lock size={12} style={{ marginRight: '4px' }} /> Argon2id &amp; JWT Auth
              </span>
              <span className="badge badge-neutral" style={{ padding: '6px 12px' }}>
                <Terminal size={12} style={{ marginRight: '4px' }} /> SlowAPI Rate-Limited
              </span>
            </div>
          </div>
        </div>

        <div className="panel-card">
          <div className="panel-header">
            <div className="panel-title-group">
              <Layers size={16} color="var(--accent-red)" />
              <h2 className="panel-title">System Version Details</h2>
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
              <span style={{ color: 'var(--text-secondary)' }}>Frontend Version</span>
              <span className="mono" style={{ fontWeight: 700 }}>
                v2.0.0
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
              <span style={{ color: 'var(--text-secondary)' }}>Backend API Version</span>
              <span className="mono" style={{ fontWeight: 700 }}>
                {healthData?.version ? `v${healthData.version}` : 'v2.0.0'}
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
              <span style={{ color: 'var(--text-secondary)' }}>API Status</span>
              <span>
                <span className={`badge ${apiOnline ? 'badge-success' : 'badge-critical'}`}>
                  {apiOnline ? `Online (${api.getBaseHostLabel()})` : 'Offline'}
                </span>
              </span>
            </div>

            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                paddingTop: '4px',
              }}
            >
              <span style={{ color: 'var(--text-secondary)' }}>Interactive API Docs</span>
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
                  <span>FastAPI Swagger UI</span>
                  <ExternalLink size={12} />
                </a>
              ) : (
                <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Unavailable</span>
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="panel-card">
        <div className="panel-header">
          <div className="panel-title-group">
            <Code2 size={16} color="var(--accent-red)" />
            <h2 className="panel-title">Technology Stack &amp; Engineering Architecture</h2>
          </div>
        </div>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Tier</th>
                <th>Core Framework</th>
                <th>Key Libraries / Tools</th>
                <th>Role &amp; Responsibility</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td style={{ fontWeight: 700 }}>Frontend</td>
                <td>React 18 + Vite</td>
                <td>TypeScript 5, Lucide React, CSS Design Tokens</td>
                <td>High-performance single-page cybersecurity UI with real-time packet inspection</td>
              </tr>
              <tr>
                <td style={{ fontWeight: 700 }}>Backend</td>
                <td>Python 3 + FastAPI</td>
                <td>Uvicorn, Pydantic v2, SlowAPI</td>
                <td>Asynchronous REST API, rate-limiting, CORS, input validation</td>
              </tr>
              <tr>
                <td style={{ fontWeight: 700 }}>Intelligence</td>
                <td>Cloud AI API</td>
                <td>Provider-Independent Adapter Layer</td>
                <td>Evidence-grounded cybersecurity reasoning and incident investigation</td>
              </tr>
              <tr>
                <td style={{ fontWeight: 700 }}>Packet Analysis</td>
                <td>Wireshark / TShark</td>
                <td>Npcap, Controlled Subprocess Execution</td>
                <td>Live packet capture, PCAP/PCAPNG parsing, heuristic anomaly detection</td>
              </tr>
              <tr>
                <td style={{ fontWeight: 700 }}>Persistence</td>
                <td>SQLAlchemy 2.0</td>
                <td>Aiosqlite, SQLite3</td>
                <td>Async transactional storage for users, invite codes, scan jobs, and chat sessions</td>
              </tr>
              <tr>
                <td style={{ fontWeight: 700 }}>Security</td>
                <td>Argon2id + JWT</td>
                <td>Argon2-cffi, PyJWT (HS256)</td>
                <td>Password hashing, cryptographic bearer tokens, invite gating</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '16px 20px',
          color: 'var(--text-muted)',
          fontSize: '12px',
        }}
      >
        <span>© 2026 NETSCOPE AI. All rights reserved.</span>
        <span style={{ color: 'var(--accent-red)', fontWeight: 600 }}>
          Securing Networks. Empowering You.
        </span>
      </div>
    </>
  );
};
