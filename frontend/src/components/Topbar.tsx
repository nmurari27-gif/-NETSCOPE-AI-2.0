import React, { useState, useEffect, useRef } from 'react';
import {
  Menu,
  Search,
  Bell,
  Settings,
  Shield,
  User as UserIcon,
  LogOut,
  RefreshCw,
  X,
  AlertCircle,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useNotifications } from '../context/NotificationContext';

interface TopbarProps {
  onToggleMobile: () => void;
  searchQuery: string;
  onSearchChange: (query: string) => void;
  apiOnline: boolean;
  onRefreshHealth: () => void;
  onOpenSettings: () => void;
}

export const Topbar: React.FC<TopbarProps> = ({
  onToggleMobile,
  searchQuery,
  onSearchChange,
  apiOnline,
  onRefreshHealth,
  onOpenSettings,
}) => {
  const { currentUser, login, signup, logout } = useAuth();
  const { notifications, unreadCount, markAllRead } = useNotifications();

  const [showAuthModal, setShowAuthModal] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'signup'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [inviteCode, setInviteCode] = useState('');
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [showNotifications, setShowNotifications] = useState(false);
  const notifContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!showAuthModal && !showNotifications) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (showAuthModal && !authLoading) setShowAuthModal(false);
        if (showNotifications) setShowNotifications(false);
      }
    };

    const handleClickOutside = (e: MouseEvent) => {
      if (
        showNotifications &&
        notifContainerRef.current &&
        !notifContainerRef.current.contains(e.target as Node)
      ) {
        setShowNotifications(false);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    document.addEventListener('mousedown', handleClickOutside);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [showAuthModal, showNotifications, authLoading]);

  const openAuthModal = () => {
    setAuthError(null);
    setAuthMode('login');
    setPassword('');
    setInviteCode('');
    setShowAuthModal(true);
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (authLoading) return;
    setAuthError(null);
    setAuthLoading(true);

    try {
      if (authMode === 'login') {
        await login({ email: email.trim(), password });
      } else {
        await signup({ email: email.trim(), password, invite_code: inviteCode.trim() });
      }
      setShowAuthModal(false);
      setEmail('');
      setPassword('');
      setInviteCode('');
    } catch (err: unknown) {
      setAuthError(err instanceof Error ? err.message : 'Backend Offline');
    } finally {
      setAuthLoading(false);
    }
  };

  return (
    <>
      <header className="app-topbar">
        <div className="topbar-left">
          <button
            className="mobile-menu-btn"
            onClick={onToggleMobile}
            title="Toggle Menu"
            aria-label="Toggle Menu"
            type="button"
          >
            <Menu size={20} />
          </button>

          <div className="topbar-search-container">
            <Search size={16} className="search-icon" />
            <input
              type="text"
              className="topbar-search-input"
              aria-label="Global search"
              placeholder="Search anything... (e.g. IP, port, protocol, query)"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
            />
          </div>
        </div>

        <div className="topbar-actions">
          <button
            className={`backend-pill-badge ${apiOnline ? 'online' : 'offline'}`}
            onClick={onRefreshHealth}
            title="Click to re-check API connection"
            type="button"
            style={{ cursor: 'pointer', border: 'none' }}
          >
            <span className={`status-dot ${apiOnline ? '' : 'offline'}`} />
            <span>{apiOnline ? 'API Connected' : 'API Offline'}</span>
            <RefreshCw size={11} style={{ marginLeft: '4px' }} />
          </button>

          <div ref={notifContainerRef} style={{ position: 'relative' }}>
            <button
              className="topbar-icon-btn"
              onClick={() => {
                const next = !showNotifications;
                setShowNotifications(next);
                if (next) markAllRead();
              }}
              title="Notifications"
              aria-label="Notifications"
              aria-expanded={showNotifications}
              type="button"
            >
              <Bell size={18} />
              {unreadCount > 0 && <span className="notif-badge-count">{unreadCount}</span>}
            </button>

            {showNotifications && (
              <div
                style={{
                  position: 'absolute',
                  right: 0,
                  top: '46px',
                  width: '320px',
                  backgroundColor: '#FFFFFF',
                  border: '1px solid var(--border-color)',
                  borderRadius: 'var(--radius-md)',
                  boxShadow: 'var(--shadow-lg)',
                  zIndex: 50,
                  padding: '12px',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    paddingBottom: '8px',
                    borderBottom: '1px solid var(--border-subtle)',
                    marginBottom: '8px',
                  }}
                >
                  <span style={{ fontWeight: 700, fontSize: '13px' }}>System Notifications</span>
                  <button
                    type="button"
                    aria-label="Close notifications"
                    onClick={() => setShowNotifications(false)}
                    style={{ background: 'transparent', border: 'none', cursor: 'pointer' }}
                  >
                    <X size={14} />
                  </button>
                </div>
                <div
                  style={{
                    maxHeight: '240px',
                    overflowY: 'auto',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '8px',
                  }}
                >
                  {notifications.length === 0 ? (
                    <div
                      style={{
                        fontSize: '12px',
                        color: 'var(--text-muted)',
                        textAlign: 'center',
                        padding: '16px 0',
                      }}
                    >
                      No recent notifications
                    </div>
                  ) : (
                    notifications.map((n) => (
                      <div
                        key={n.id}
                        style={{
                          padding: '8px',
                          borderRadius: 'var(--radius-sm)',
                          backgroundColor:
                            n.type === 'error' ? 'var(--color-critical-bg)' : '#F9FAFB',
                          fontSize: '12px',
                        }}
                      >
                        <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                          {n.title}
                        </div>
                        <div style={{ color: 'var(--text-secondary)', marginTop: '2px' }}>
                          {n.message}
                        </div>
                        <div
                          style={{
                            fontSize: '10px',
                            color: 'var(--text-muted)',
                            marginTop: '4px',
                          }}
                        >
                          {n.timestamp}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>

          <button
            className="topbar-icon-btn"
            onClick={onOpenSettings}
            title="Open Settings"
            aria-label="Open Settings"
            type="button"
          >
            <Settings size={18} />
          </button>

          {currentUser ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <div className="user-profile-btn">
                <div className="avatar-shield">
                  <Shield size={14} />
                </div>
                <span className="user-email-text" title={currentUser.email}>
                  {currentUser.email}
                </span>
                {currentUser.is_admin && (
                  <span
                    className="badge badge-critical"
                    style={{ fontSize: '9px', padding: '1px 5px' }}
                  >
                    ADMIN
                  </span>
                )}
              </div>
              <button
                className="topbar-icon-btn"
                onClick={logout}
                title="Log Out"
                aria-label="Log Out"
                type="button"
                style={{ color: 'var(--color-critical)' }}
              >
                <LogOut size={16} />
              </button>
            </div>
          ) : (
            <button className="btn btn-primary btn-sm" onClick={openAuthModal} type="button">
              <UserIcon size={14} />
              <span>Sign In</span>
            </button>
          )}
        </div>
      </header>

      {showAuthModal && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget && !authLoading) setShowAuthModal(false);
          }}
        >
          <div
            className="modal-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="auth-modal-title"
          >
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Shield size={18} color="var(--accent-red)" />
                <h3 id="auth-modal-title" className="modal-title">
                  {authMode === 'login' ? 'Operator Sign In' : 'Register with Invite Code'}
                </h3>
              </div>
              <button
                className="modal-close-btn"
                aria-label="Close sign in dialog"
                onClick={() => setShowAuthModal(false)}
                disabled={authLoading}
                type="button"
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleAuthSubmit}>
              <div className="modal-body">
                <div
                  style={{
                    display: 'flex',
                    gap: '8px',
                    borderBottom: '1px solid var(--border-color)',
                    paddingBottom: '12px',
                  }}
                >
                  <button
                    type="button"
                    disabled={authLoading}
                    className={`pill-tab-btn ${authMode === 'login' ? 'active' : ''}`}
                    onClick={() => {
                      setAuthMode('login');
                      setAuthError(null);
                    }}
                  >
                    Log In
                  </button>
                  <button
                    type="button"
                    disabled={authLoading}
                    className={`pill-tab-btn ${authMode === 'signup' ? 'active' : ''}`}
                    onClick={() => {
                      setAuthMode('signup');
                      setAuthError(null);
                    }}
                  >
                    Register (Invite Code)
                  </button>
                </div>

                {authError && (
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
                    <span>{authError}</span>
                  </div>
                )}

                <div className="form-group">
                  <label className="form-label" htmlFor="auth-email">
                    Email Address
                  </label>
                  <input
                    id="auth-email"
                    type="email"
                    required
                    disabled={authLoading}
                    className="form-input"
                    placeholder="investigator@netscope.local"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="auth-password">
                    Password
                  </label>
                  <input
                    id="auth-password"
                    type="password"
                    required
                    disabled={authLoading}
                    className="form-input"
                    placeholder="••••••••••••"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  {authMode === 'signup' && (
                    <span className="form-hint">
                      Must contain at least 8 characters, 1 letter, and 1 number.
                    </span>
                  )}
                </div>

                {authMode === 'signup' && (
                  <div className="form-group">
                    <label className="form-label" htmlFor="auth-invite-code">
                      Invite Code
                    </label>
                    <input
                      id="auth-invite-code"
                      type="text"
                      required
                      disabled={authLoading}
                      className="form-input mono"
                      placeholder="NETSCOPE-XXXX..."
                      value={inviteCode}
                      onChange={(e) => setInviteCode(e.target.value)}
                    />
                    <span className="form-hint">
                      Required by Netscope AI security policy to initialize authorized operator
                      accounts.
                    </span>
                  </div>
                )}
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={authLoading}
                  onClick={() => setShowAuthModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={authLoading}
                  style={authLoading ? { opacity: 0.7, cursor: 'not-allowed' } : undefined}
                >
                  {authLoading ? (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                      <RefreshCw size={13} className="spin" />
                      <span>{authMode === 'login' ? 'Signing In...' : 'Registering...'}</span>
                    </span>
                  ) : authMode === 'login' ? (
                    'Sign In'
                  ) : (
                    'Create Account'
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
};
