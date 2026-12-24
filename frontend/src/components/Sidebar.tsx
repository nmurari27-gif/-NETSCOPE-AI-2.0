import React, { useEffect } from 'react';
import {
  LayoutDashboard,
  Activity,
  UploadCloud,
  FileText,
  Settings as SettingsIcon,
  Info,
  Shield,
  Radio,
  LucideIcon,
} from 'lucide-react';
import { NavPage } from '../types';
import { api } from '../services/api';

interface SidebarProps {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  apiOnline: boolean;
}

interface NavItem {
  id: NavPage;
  label: string;
  icon: LucideIcon;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'network-monitor', label: 'Network Monitor', icon: Activity },
  { id: 'upload-capture', label: 'Upload Capture', icon: UploadCloud },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: SettingsIcon },
  { id: 'about', label: 'About', icon: Info },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onNavigate,
  mobileOpen,
  onCloseMobile,
  apiOnline,
}) => {
  const hostLabel = api.getBaseHostLabel();

  useEffect(() => {
    if (!mobileOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onCloseMobile();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileOpen, onCloseMobile]);

  const handleNavClick = (pageId: NavPage) => {
    onNavigate(pageId);
    onCloseMobile();
  };

  return (
    <aside className={`app-sidebar ${mobileOpen ? 'mobile-open' : ''}`}>
      {/* Brand Header */}
      <div className="sidebar-brand">
        <div className="brand-logo-icon">
          <Shield size={22} />
        </div>
        <div className="brand-details">
          <div className="brand-name">
            NETSCOPE <span>AI</span>
          </div>
          <span className="brand-tagline">Investigate · Analyze · Secure</span>
        </div>
      </div>

      {/* Main Navigation Items */}
      <nav className="sidebar-nav" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const IconComponent = item.icon;
          const isActive = activePage === item.id;
          return (
            <button
              key={item.id}
              className={`nav-link-btn ${isActive ? 'active' : ''}`}
              aria-current={isActive ? 'page' : undefined}
              onClick={() => handleNavClick(item.id)}
              type="button"
            >
              <IconComponent size={18} className="nav-icon" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Bottom Backend Status Pill */}
      <div className="sidebar-footer">
        <div className="system-status-badge">
          <span className={`status-dot ${apiOnline ? '' : 'offline'}`} />
          <div className="status-info">
            <span className="status-label">
              {apiOnline ? 'System Online' : 'Backend Offline'}
            </span>
            <span className="status-sub">
              {apiOnline ? `${hostLabel} Connected` : `Cannot reach ${hostLabel}`}
            </span>
          </div>
          <Radio
            size={14}
            style={{
              marginLeft: 'auto',
              color: apiOnline ? 'var(--color-success)' : 'var(--text-muted)',
            }}
          />
        </div>
      </div>
    </aside>
  );
};
