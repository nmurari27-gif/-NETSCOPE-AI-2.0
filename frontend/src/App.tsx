import React, { useState, useEffect, useCallback, useRef } from 'react';
import { AppShell } from './components/AppShell';
import { Dashboard } from './pages/Dashboard';
import { NetworkMonitor } from './pages/NetworkMonitor';
import { UploadCapture } from './pages/UploadCapture';
import { Reports } from './pages/Reports';
import { Settings } from './pages/Settings';
import { About } from './pages/About';
import { HealthResponse, NavPage } from './types';
import { api } from './services/api';
import { NotificationProvider, useNotifications } from './context/NotificationContext';
import { SettingsProvider, useSettings } from './context/SettingsContext';
import { AuthProvider, useAuth } from './context/AuthContext';
import { CaptureProvider } from './context/CaptureContext';

const HASH_MAP: Record<string, NavPage> = {
  '#dashboard': 'dashboard',
  '#network-monitor': 'network-monitor',
  '#upload-capture': 'upload-capture',
  '#reports': 'reports',
  '#settings': 'settings',
  '#about': 'about',
};

const PATH_MAP: Record<string, NavPage> = {
  '/dashboard': 'dashboard',
  '/network-monitor': 'network-monitor',
  '/upload-capture': 'upload-capture',
  '/reports': 'reports',
  '/settings': 'settings',
  '/about': 'about',
};

function readCurrentPage(): NavPage {
  const hash = window.location.hash.toLowerCase();
  if (HASH_MAP[hash]) return HASH_MAP[hash];
  const path = window.location.pathname.toLowerCase().replace(/\/+$/, '');
  return PATH_MAP[path] || 'dashboard';
}

function playAlertChime(): void {
  try {
    const AudioCtor =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtor) return;
    const ctx = new AudioCtor();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.value = 880;
    gain.gain.setValueAtTime(0.0001, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.08, ctx.currentTime + 0.01);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.18);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.2);
    osc.onended = () => {
      void ctx.close().catch(() => {
        // ignore close errors
      });
    };
  } catch {
    // Audio is unavailable in this environment
  }
}

const AppWorkspace: React.FC = () => {
  const { currentUser } = useAuth();
  const { settings } = useSettings();
  const { notifications } = useNotifications();
  const seenNotificationIdsRef = useRef<Set<string> | null>(null);

  const [activePage, setActivePage] = useState<NavPage>(readCurrentPage);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [apiOnline, setApiOnline] = useState<boolean>(false);
  const [healthData, setHealthData] = useState<HealthResponse | null>(null);

  const checkHealth = useCallback(async (signal?: AbortSignal) => {
    try {
      const data = await api.getHealth(signal);
      if (!signal?.aborted) {
        setHealthData(data);
        setApiOnline(true);
      }
    } catch {
      if (!signal?.aborted) {
        setHealthData(null);
        setApiOnline(false);
      }
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void checkHealth(controller.signal);

    const handleRouteChange = () => {
      setActivePage(readCurrentPage());
    };

    window.addEventListener('hashchange', handleRouteChange);
    window.addEventListener('popstate', handleRouteChange);
    return () => {
      controller.abort();
      window.removeEventListener('hashchange', handleRouteChange);
      window.removeEventListener('popstate', handleRouteChange);
    };
  }, [checkHealth]);

  useEffect(() => {
    const seconds = settings.autoRefreshInterval > 0 ? settings.autoRefreshInterval : 0;
    if (seconds === 0) return;
    const interval = setInterval(() => {
      void checkHealth();
    }, Math.max(5, seconds) * 1000);
    return () => clearInterval(interval);
  }, [checkHealth, settings.autoRefreshInterval]);

  // Deliver desktop notifications and optional alert chimes for new system notifications
  useEffect(() => {
    if (seenNotificationIdsRef.current === null) {
      seenNotificationIdsRef.current = new Set(notifications.map((n) => n.id));
      return;
    }
    const fresh = notifications.filter((n) => !seenNotificationIdsRef.current?.has(n.id));
    if (fresh.length === 0) return;
    fresh.forEach((n) => seenNotificationIdsRef.current?.add(n.id));

    const canUseDesktop =
      settings.desktopNotifications &&
      typeof window !== 'undefined' &&
      'Notification' in window &&
      Notification.permission === 'granted';
    if (canUseDesktop) {
      fresh.forEach((n) => {
        try {
          new Notification(n.title, { body: n.message });
        } catch {
          // Ignore browser notification failures
        }
      });
    }

    if (settings.soundAlerts) {
      playAlertChime();
    }
  }, [notifications, settings.desktopNotifications, settings.soundAlerts]);

  const handleNavigate = useCallback((page: NavPage) => {
    setActivePage(page);
    window.location.hash = `#${page}`;
  }, []);

  const handleInspectScan = useCallback(
    (scanId: string) => {
      setSelectedScanId(scanId);
      handleNavigate('network-monitor');
    },
    [handleNavigate]
  );

  const handleClearInitialScanId = useCallback(() => {
    setSelectedScanId(null);
  }, []);

  return (
    <CaptureProvider currentUser={currentUser} apiOnline={apiOnline}>
      <AppShell
        activePage={activePage}
        onNavigate={handleNavigate}
        searchQuery={searchQuery}
        onSearchChange={setSearchQuery}
        apiOnline={apiOnline}
        onRefreshHealth={() => void checkHealth()}
      >
        {activePage === 'dashboard' && (
          <Dashboard
            onNavigate={handleNavigate}
            onInspectScan={handleInspectScan}
            apiOnline={apiOnline}
            healthData={healthData}
            searchQuery={searchQuery}
          />
        )}

        {activePage === 'network-monitor' && (
          <NetworkMonitor
            apiOnline={apiOnline}
            globalSearchQuery={searchQuery}
            initialScanId={selectedScanId}
            onClearInitialScanId={handleClearInitialScanId}
          />
        )}

        {activePage === 'upload-capture' && (
          <UploadCapture apiOnline={apiOnline} globalSearchQuery={searchQuery} />
        )}

        {activePage === 'reports' && (
          <Reports apiOnline={apiOnline} globalSearchQuery={searchQuery} />
        )}

        {activePage === 'settings' && (
          <Settings
            apiOnline={apiOnline}
            healthData={healthData}
            onRefreshHealth={() => void checkHealth()}
          />
        )}

        {activePage === 'about' && <About apiOnline={apiOnline} healthData={healthData} />}
      </AppShell>
    </CaptureProvider>
  );
};

export const App: React.FC = () => {
  return (
    <NotificationProvider>
      <SettingsProvider>
        <AuthProvider>
          <AppWorkspace />
        </AuthProvider>
      </SettingsProvider>
    </NotificationProvider>
  );
};
