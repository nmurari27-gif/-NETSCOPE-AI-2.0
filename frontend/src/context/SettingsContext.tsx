import React, { createContext, useCallback, useContext, useState } from 'react';
import { AppSettings } from '../types';
import { api, SETTINGS_STORAGE_KEY, validateApiBaseUrl } from '../services/api';

interface SettingsContextValue {
  settings: AppSettings;
  updateSettings: (next: AppSettings) => AppSettings;
  resetSettings: () => AppSettings;
}

const SettingsContext = createContext<SettingsContextValue | undefined>(undefined);

function getDefaultSettings(): AppSettings {
  return {
    apiBaseUrl: api.getDefaultBaseUrl(),
    autoRefreshInterval: 5,
    defaultScanTimeout: 1.5,
    tableDensity: 'comfortable',
    desktopNotifications: true,
    soundAlerts: false,
    highContrastBadges: true,
  };
}

function loadSettings(): AppSettings {
  const defaults = getDefaultSettings();
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) {
      return { ...defaults, apiBaseUrl: api.getBaseUrl() };
    }
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    const merged: AppSettings = {
      ...defaults,
      ...parsed,
      apiBaseUrl: api.getBaseUrl(),
    };
    if (
      typeof merged.defaultScanTimeout !== 'number' ||
      Number.isNaN(merged.defaultScanTimeout) ||
      merged.defaultScanTimeout < 0.2 ||
      merged.defaultScanTimeout > 5.0
    ) {
      merged.defaultScanTimeout = 1.5;
    }
    if (typeof merged.autoRefreshInterval !== 'number' || merged.autoRefreshInterval < 0) {
      merged.autoRefreshInterval = 5;
    }
    if (merged.tableDensity !== 'compact' && merged.tableDensity !== 'comfortable') {
      merged.tableDensity = 'comfortable';
    }
    return merged;
  } catch {
    return { ...defaults, apiBaseUrl: api.getBaseUrl() };
  }
}

export const SettingsProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [settings, setSettings] = useState<AppSettings>(loadSettings);

  const updateSettings = useCallback((next: AppSettings): AppSettings => {
    const validatedUrl = validateApiBaseUrl(next.apiBaseUrl);
    const boundedTimeout = Math.min(5.0, Math.max(0.2, Number(next.defaultScanTimeout) || 1.5));
    const boundedRefresh = Math.max(0, Math.floor(Number(next.autoRefreshInterval) || 0));

    const clean: AppSettings = {
      ...next,
      apiBaseUrl: validatedUrl,
      defaultScanTimeout: boundedTimeout,
      autoRefreshInterval: boundedRefresh,
    };

    api.setBaseUrl(validatedUrl);
    try {
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(clean));
    } catch {
      // ignore storage failure
    }
    setSettings(clean);
    return clean;
  }, []);

  const resetSettings = useCallback((): AppSettings => {
    const defaults = getDefaultSettings();
    try {
      localStorage.removeItem(SETTINGS_STORAGE_KEY);
    } catch {
      // ignore storage failure
    }
    api.setBaseUrl(defaults.apiBaseUrl);
    setSettings(defaults);
    return defaults;
  }, []);

  return (
    <SettingsContext.Provider value={{ settings, updateSettings, resetSettings }}>
      {children}
    </SettingsContext.Provider>
  );
};

export function useSettings(): SettingsContextValue {
  const ctx = useContext(SettingsContext);
  if (!ctx) {
    throw new Error('useSettings must be used within a SettingsProvider');
  }
  return ctx;
}
