import React, { useState, useEffect } from 'react';
import {
  Settings as SettingsIcon,
  Shield,
  Bell,
  Sliders,
  Server,
  Save,
  RotateCcw,
  CheckCircle2,
} from 'lucide-react';
import { AppSettings, HealthResponse } from '../types';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useSettings } from '../context/SettingsContext';
import { useNotifications } from '../context/NotificationContext';

interface SettingsProps {
  apiOnline: boolean;
  healthData: HealthResponse | null;
  onRefreshHealth: () => void;
}

type SettingsTab = 'general' | 'security' | 'notifications' | 'appearance' | 'advanced';

export const Settings: React.FC<SettingsProps> = ({
  apiOnline,
  healthData,
  onRefreshHealth,
}) => {
  const { currentUser } = useAuth();
  const { settings, updateSettings, resetSettings } = useSettings();
  const { addNotification } = useNotifications();

  const [activeTab, setActiveTab] = useState<SettingsTab>('general');
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [saveStatus, setSaveStatus] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaveError(null);
    setSaveStatus(null);
    try {
      const saved = updateSettings(draft);
      setDraft(saved);
      setSaveStatus('Preferences saved successfully.');
      addNotification('Settings Updated', 'Application preferences saved locally.', 'success');
      onRefreshHealth();

      if (
        saved.desktopNotifications &&
        activeTab === 'notifications' &&
        typeof window !== 'undefined' &&
        'Notification' in window &&
        Notification.permission !== 'granted'
      ) {
        let permission: NotificationPermission = Notification.permission;
        if (permission === 'default') {
          try {
            permission = await Notification.requestPermission();
          } catch {
            permission = 'denied';
          }
        }
        if (permission !== 'granted') {
          setSaveError(
            'Preferences saved, but desktop notifications are blocked. Allow notifications for this site in your browser settings.'
          );
        }
      }
    } catch (err: unknown) {
      setSaveError(err instanceof Error ? err.message : 'Invalid preferences.');
    }
  };

  const handleDesktopNotificationsToggle = async (checked: boolean) => {
    setDraft((prev) => ({ ...prev, desktopNotifications: checked }));
    setSaveError(null);
    if (
      checked &&
      typeof window !== 'undefined' &&
      'Notification' in window &&
      Notification.permission === 'default'
    ) {
      try {
        const permission = await Notification.requestPermission();
        if (permission !== 'granted') {
          setSaveError(
            'Desktop notifications are blocked. Allow notifications for this site in your browser settings.'
          );
        }
      } catch {
        setSaveError('Desktop notifications are not available in this browser.');
      }
    }
  };

  const handleReset = () => {
    const defaults = resetSettings();
    setDraft(defaults);
    setSaveError(null);
    setSaveStatus('Reset to default configurations.');
    addNotification('Settings Reset', 'Restored default preferences.', 'info');
    onRefreshHealth();
  };

  return (
    <>
      <div className="netscope-hero-banner">
        <div className="hero-banner-left">
          <div className="hero-icon-container">
            <SettingsIcon size={30} />
          </div>
          <div className="hero-titles">
            <h1 className="hero-title">Settings</h1>
            <p className="hero-subtitle">
              Application Configuration &amp; Operational Parameters —{' '}
              <strong>Customize. Configure. Control.</strong>
            </p>
          </div>
        </div>
        <div className="hero-badge-container">
          <span className="hero-pill-badge">
            <Server size={12} />
            Config v2.0.0
          </span>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '240px 1fr', gap: '24px' }}>
        <div className="panel-card" style={{ padding: '12px', height: 'fit-content' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
            {(
              [
                { id: 'general', label: 'General Settings', icon: Sliders },
                { id: 'security', label: 'Security & API', icon: Shield },
                { id: 'notifications', label: 'Notifications', icon: Bell },
                { id: 'appearance', label: 'Appearance', icon: SettingsIcon },
                { id: 'advanced', label: 'Advanced System', icon: Server },
              ] as const
            ).map((tab) => {
              const IconComp = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(tab.id);
                    setSaveStatus(null);
                    setSaveError(null);
                  }}
                  className={`nav-link-btn ${isActive ? 'active' : ''}`}
                  style={{
                    color: isActive ? '#FFFFFF' : 'var(--text-primary)',
                    backgroundColor: isActive ? 'var(--accent-red)' : 'transparent',
                  }}
                >
                  <IconComp size={16} />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="panel-card">
          <form onSubmit={handleSave}>
            <div className="panel-header">
              <h2 className="panel-title" style={{ textTransform: 'capitalize' }}>
                {activeTab} Preferences
              </h2>
              {saveStatus && (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    color: 'var(--color-success)',
                    fontSize: '12.5px',
                    fontWeight: 600,
                  }}
                >
                  <CheckCircle2 size={15} />
                  <span>{saveStatus}</span>
                </div>
              )}
              {saveError && (
                <div
                  role="alert"
                  style={{ color: 'var(--color-critical)', fontSize: '12.5px', fontWeight: 600 }}
                >
                  {saveError}
                </div>
              )}
            </div>

            <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              {activeTab === 'general' && (
                <>
                  <div className="form-group">
                    <label className="form-label" htmlFor="settings-refresh-interval">
                      Auto-Refresh Interval (Seconds)
                    </label>
                    <select
                      id="settings-refresh-interval"
                      className="form-input"
                      value={draft.autoRefreshInterval}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          autoRefreshInterval: parseInt(e.target.value, 10),
                        })
                      }
                    >
                      <option value="0">Off (Manual Refresh)</option>
                      <option value="5">Every 5 Seconds</option>
                      <option value="10">Every 10 Seconds</option>
                      <option value="30">Every 30 Seconds</option>
                    </select>
                    <span className="form-hint">
                      Controls background polling for active port scan jobs and system health.
                    </span>
                  </div>

                  <div className="form-group">
                    <label className="form-label" htmlFor="settings-scan-timeout">
                      Default Port Probe Timeout (Seconds)
                    </label>
                    <input
                      id="settings-scan-timeout"
                      type="number"
                      step="0.1"
                      min="0.2"
                      max="5.0"
                      className="form-input"
                      value={draft.defaultScanTimeout}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          defaultScanTimeout: parseFloat(e.target.value) || 1.5,
                        })
                      }
                    />
                    <span className="form-hint">
                      Maximum socket connection timeout per port (bounded 0.2s – 5.0s).
                    </span>
                  </div>
                </>
              )}

              {activeTab === 'security' && (
                <>
                  <div className="form-group">
                    <label className="form-label" htmlFor="settings-api-url">
                      Backend API Base URL
                    </label>
                    <input
                      id="settings-api-url"
                      type="text"
                      required
                      className="form-input mono"
                      value={draft.apiBaseUrl}
                      onChange={(e) => setDraft({ ...draft, apiBaseUrl: e.target.value })}
                    />
                    <span className="form-hint">
                      Active target: <code>{api.getBaseUrl()}</code>. Restricted to trusted
                      loopback/origin hosts.
                    </span>
                  </div>

                  <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '16px' }}>
                    <div className="form-label" style={{ marginBottom: '8px' }}>
                      Active Operator Authentication
                    </div>
                    {currentUser ? (
                      <div
                        style={{
                          padding: '12px',
                          borderRadius: 'var(--radius-md)',
                          backgroundColor: '#F8F9FA',
                          border: '1px solid var(--border-color)',
                          fontSize: '13px',
                        }}
                      >
                        <div>
                          <strong>Email:</strong> {currentUser.email}
                        </div>
                        <div>
                          <strong>Account Role:</strong>{' '}
                          {currentUser.is_admin ? 'Administrator' : 'Standard Investigator'}
                        </div>
                        <div>
                          <strong>Registered:</strong>{' '}
                          {new Date(currentUser.created_at).toLocaleDateString()}
                        </div>
                      </div>
                    ) : (
                      <div style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
                        Currently unauthenticated (Guest Mode). Use the Topbar{' '}
                        <strong>Sign In</strong> button to authenticate.
                      </div>
                    )}
                  </div>
                </>
              )}

              {activeTab === 'notifications' && (
                <>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '12px 0',
                      borderBottom: '1px solid var(--border-subtle)',
                    }}
                  >
                    <div>
                      <div className="form-label">Desktop Security Alerts</div>
                      <div className="form-hint">
                        Show system alerts when high-risk open ports or anomalies are detected.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label="Desktop Security Alerts"
                      checked={draft.desktopNotifications}
                      onChange={(e) => void handleDesktopNotificationsToggle(e.target.checked)}
                    />
                  </div>

                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '12px 0',
                    }}
                  >
                    <div>
                      <div className="form-label">Sound Notifications</div>
                      <div className="form-hint">
                        Play an auditory chime upon scan completion.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label="Sound Notifications"
                      checked={draft.soundAlerts}
                      onChange={(e) => setDraft({ ...draft, soundAlerts: e.target.checked })}
                    />
                  </div>
                </>
              )}

              {activeTab === 'appearance' && (
                <>
                  <div className="form-group">
                    <label className="form-label" htmlFor="settings-table-density">
                      Table Row Density
                    </label>
                    <select
                      id="settings-table-density"
                      className="form-input"
                      value={draft.tableDensity}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          tableDensity: e.target.value as AppSettings['tableDensity'],
                        })
                      }
                    >
                      <option value="comfortable">Comfortable (Standard SaaS)</option>
                      <option value="compact">Compact (High Information Density)</option>
                    </select>
                  </div>

                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '12px 0',
                    }}
                  >
                    <div>
                      <div className="form-label">High-Contrast Status Badges</div>
                      <div className="form-hint">
                        Highlight Critical and Flagged packets with intense contrast.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label="High-Contrast Status Badges"
                      checked={draft.highContrastBadges}
                      onChange={(e) =>
                        setDraft({ ...draft, highContrastBadges: e.target.checked })
                      }
                    />
                  </div>
                </>
              )}

              {activeTab === 'advanced' && (
                <>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px' }}>
                    <div
                      style={{
                        padding: '14px',
                        borderRadius: 'var(--radius-md)',
                        backgroundColor: '#F8F9FA',
                        border: '1px solid var(--border-color)',
                      }}
                    >
                      <div style={{ fontWeight: 700, fontSize: '13px', color: 'var(--text-primary)' }}>
                        Scanner Concurrency
                      </div>
                      <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>
                        Asyncio Semaphore concurrency limit: <strong>50 probes</strong>
                      </div>
                    </div>

                    <div
                      style={{
                        padding: '14px',
                        borderRadius: 'var(--radius-md)',
                        backgroundColor: '#F8F9FA',
                        border: '1px solid var(--border-color)',
                      }}
                    >
                      <div style={{ fontWeight: 700, fontSize: '13px', color: 'var(--text-primary)' }}>
                        SlowAPI Rate Limits
                      </div>
                      <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>
                        Chat: 20/min · Login: 5/5min · Signup: 5/10min
                      </div>
                    </div>
                  </div>

                  <div
                    style={{
                      padding: '14px',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: '#F8F9FA',
                      border: '1px solid var(--border-color)',
                    }}
                  >
                    <div style={{ fontWeight: 700, fontSize: '13px' }}>Backend Diagnostics</div>
                    <div style={{ fontSize: '12px', marginTop: '6px', color: 'var(--text-secondary)' }}>
                      Platform: {healthData?.platform || 'Netscope AI'} | Status:{' '}
                      {healthData?.status || (apiOnline ? 'online' : 'offline')} | Version:{' '}
                      {healthData?.version || '2.0.0'}
                    </div>
                  </div>
                </>
              )}

              <div
                style={{
                  fontSize: '11.5px',
                  color: 'var(--text-muted)',
                  borderTop: '1px solid var(--border-subtle)',
                  paddingTop: '12px',
                }}
              >
                * Preferences are stored locally in browser storage. Passwords and JWT tokens are
                never stored in preferences. Backend sync endpoint: pending backend integration.
              </div>
            </div>

            <div
              className="modal-footer"
              style={{ borderTop: '1px solid var(--border-color)', backgroundColor: '#FAFAFC' }}
            >
              <button type="button" className="btn btn-secondary" onClick={handleReset}>
                <RotateCcw size={14} />
                <span>Reset to Defaults</span>
              </button>

              <button type="submit" className="btn btn-primary">
                <Save size={14} />
                <span>Save Changes</span>
              </button>
            </div>
          </form>
        </div>
      </div>
    </>
  );
};
