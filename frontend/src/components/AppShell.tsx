import React, { useState } from 'react';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';
import { ErrorBoundary } from './ErrorBoundary';
import { NavPage } from '../types';
import { useSettings } from '../context/SettingsContext';

interface AppShellProps {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  searchQuery: string;
  onSearchChange: (query: string) => void;
  apiOnline: boolean;
  onRefreshHealth: () => void;
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({
  activePage,
  onNavigate,
  searchQuery,
  onSearchChange,
  apiOnline,
  onRefreshHealth,
  children,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { settings } = useSettings();

  return (
    <div
      className="app-container"
      data-table-density={settings.tableDensity}
      data-high-contrast-badges={settings.highContrastBadges ? 'true' : 'false'}
    >
      <Sidebar
        activePage={activePage}
        onNavigate={onNavigate}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        apiOnline={apiOnline}
      />

      <div className="main-viewport">
        <Topbar
          onToggleMobile={() => setMobileOpen((prev) => !prev)}
          searchQuery={searchQuery}
          onSearchChange={onSearchChange}
          apiOnline={apiOnline}
          onRefreshHealth={onRefreshHealth}
          onOpenSettings={() => onNavigate('settings')}
        />

        <main className="page-content-wrapper">
          <ErrorBoundary key={activePage}>{children}</ErrorBoundary>
        </main>
      </div>
    </div>
  );
};
