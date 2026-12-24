import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import {
  CaptureAnalysisResponse,
  CaptureListItem,
  ClearCapturesResponse,
  LiveCaptureStartRequest,
  LiveCaptureStatusResponse,
  NetworkInterfaceInfo,
  UserResponse,
} from '../types';
import { api, ApiError } from '../services/api';

const ACTIVE_CAPTURE_KEY = 'netscope_active_capture_id';

interface CaptureContextValue {
  activeCaptureId: string | null;
  captures: CaptureListItem[];
  activeSummary: CaptureAnalysisResponse | null;
  loadingCaptures: boolean;
  loadingSummary: boolean;
  captureError: string | null;
  interfaces: NetworkInterfaceInfo[];
  loadingInterfaces: boolean;
  interfacesError: string | null;
  liveStatus: LiveCaptureStatusResponse | null;
  isLiveCapturing: boolean;
  liveActionLoading: boolean;
  setActiveCaptureId: (captureId: string | null) => void;
  registerAnalysisResult: (result: CaptureAnalysisResponse) => Promise<void>;
  refreshCaptures: () => Promise<void>;
  refreshActiveSummary: () => Promise<void>;
  refreshInterfaces: () => Promise<void>;
  refreshLiveStatus: () => Promise<LiveCaptureStatusResponse | null>;
  startLiveCapture: (req: LiveCaptureStartRequest) => Promise<LiveCaptureStatusResponse>;
  stopLiveCapture: () => Promise<CaptureAnalysisResponse>;
  clearAllPackets: () => Promise<ClearCapturesResponse>;
  clearActiveCapture: () => void;
}

const CaptureContext = createContext<CaptureContextValue | undefined>(undefined);

interface CaptureProviderProps {
  currentUser: UserResponse | null;
  apiOnline: boolean;
  children: React.ReactNode;
}

function readStoredCaptureId(): string | null {
  try {
    return localStorage.getItem(ACTIVE_CAPTURE_KEY);
  } catch {
    return null;
  }
}

function writeStoredCaptureId(captureId: string | null): void {
  try {
    if (captureId) {
      localStorage.setItem(ACTIVE_CAPTURE_KEY, captureId);
    } else {
      localStorage.removeItem(ACTIVE_CAPTURE_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

export const CaptureProvider: React.FC<CaptureProviderProps> = ({
  currentUser,
  apiOnline,
  children,
}) => {
  const [activeCaptureId, setActiveCaptureIdState] = useState<string | null>(readStoredCaptureId);
  const [captures, setCaptures] = useState<CaptureListItem[]>([]);
  const [activeSummary, setActiveSummary] = useState<CaptureAnalysisResponse | null>(null);
  const [loadingCaptures, setLoadingCaptures] = useState<boolean>(false);
  const [loadingSummary, setLoadingSummary] = useState<boolean>(false);
  const [captureError, setCaptureError] = useState<string | null>(null);

  const [interfaces, setInterfaces] = useState<NetworkInterfaceInfo[]>([]);
  const [loadingInterfaces, setLoadingInterfaces] = useState<boolean>(false);
  const [interfacesError, setInterfacesError] = useState<string | null>(null);
  const [liveStatus, setLiveStatus] = useState<LiveCaptureStatusResponse | null>(null);
  const [liveActionLoading, setLiveActionLoading] = useState<boolean>(false);

  const isPollingRef = useRef<boolean>(false);
  const wasActiveRef = useRef<boolean>(false);
  const mountedRef = useRef<boolean>(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadSummaryById = useCallback(
    async (captureId: string, silent: boolean = false) => {
      if (!currentUser || !apiOnline) return;
      if (!silent && mountedRef.current) {
        setLoadingSummary(true);
      }
      if (mountedRef.current) {
        setCaptureError(null);
      }
      try {
        const summary = await api.getCaptureSummary(captureId);
        if (!mountedRef.current) return;
        setActiveSummary(summary);
      } catch (err: unknown) {
        if (!mountedRef.current) return;
        if (err instanceof ApiError && (err.status === 404 || err.status === 403)) {
          setActiveCaptureIdState(null);
          writeStoredCaptureId(null);
          setActiveSummary(null);
        } else {
          setCaptureError(
            err instanceof Error ? err.message : 'Failed to load stored capture summary.'
          );
        }
      } finally {
        if (!silent && mountedRef.current) {
          setLoadingSummary(false);
        }
      }
    },
    [currentUser, apiOnline]
  );

  const refreshCaptures = useCallback(async () => {
    if (!currentUser || !apiOnline) {
      if (!currentUser && mountedRef.current) {
        setCaptures([]);
        setActiveSummary(null);
        setLiveStatus(null);
      }
      return;
    }

    if (mountedRef.current) {
      setLoadingCaptures(true);
      setCaptureError(null);
    }
    try {
      const list = await api.listCaptures();
      if (!mountedRef.current) return;
      setCaptures(list);

      const storedId = readStoredCaptureId();
      if (storedId && list.some((c) => c.capture_id === storedId)) {
        setActiveCaptureIdState(storedId);
        await loadSummaryById(storedId);
      } else if (list.length > 0) {
        const latestId = list[0].capture_id;
        setActiveCaptureIdState(latestId);
        writeStoredCaptureId(latestId);
        await loadSummaryById(latestId);
      } else {
        setActiveCaptureIdState(null);
        writeStoredCaptureId(null);
        setActiveSummary(null);
      }
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setCaptureError(err instanceof Error ? err.message : 'Failed to load capture list.');
    } finally {
      if (mountedRef.current) {
        setLoadingCaptures(false);
      }
    }
  }, [currentUser, apiOnline, loadSummaryById]);

  const refreshActiveSummary = useCallback(async () => {
    if (!activeCaptureId || !currentUser || !apiOnline) return;
    await loadSummaryById(activeCaptureId, true);
  }, [activeCaptureId, currentUser, apiOnline, loadSummaryById]);

  const refreshInterfaces = useCallback(async () => {
    if (!currentUser || !currentUser.is_admin || !apiOnline) {
      if (mountedRef.current) {
        setInterfaces([]);
        setInterfacesError(null);
      }
      return;
    }
    if (mountedRef.current) {
      setLoadingInterfaces(true);
      setInterfacesError(null);
    }
    try {
      const list = await api.getCaptureInterfaces();
      if (mountedRef.current) {
        setInterfaces(list);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        setInterfacesError(
          err instanceof Error ? err.message : 'Failed to detect network interfaces.'
        );
      }
    } finally {
      if (mountedRef.current) {
        setLoadingInterfaces(false);
      }
    }
  }, [currentUser, apiOnline]);

  const refreshLiveStatus = useCallback(async (): Promise<LiveCaptureStatusResponse | null> => {
    if (!currentUser || !currentUser.is_admin || !apiOnline) {
      if (mountedRef.current) {
        setLiveStatus(null);
      }
      return null;
    }
    try {
      const status = await api.getLiveCaptureStatus();
      if (mountedRef.current) {
        setLiveStatus(status);
      }
      return status;
    } catch {
      return null;
    }
  }, [currentUser, apiOnline]);

  useEffect(() => {
    void refreshCaptures();
    void refreshInterfaces();
    void refreshLiveStatus();
  }, [refreshCaptures, refreshInterfaces, refreshLiveStatus]);

  const isLiveCapturing = Boolean(liveStatus?.active);

  // Overlap-guarded polling while live capture is active
  useEffect(() => {
    if (!currentUser || !apiOnline || !isLiveCapturing) {
      if (wasActiveRef.current && currentUser && apiOnline) {
        wasActiveRef.current = false;
        void refreshCaptures();
      }
      return;
    }

    wasActiveRef.current = true;
    const interval = setInterval(() => {
      if (isPollingRef.current) return;
      isPollingRef.current = true;
      void (async () => {
        try {
          const st = await refreshLiveStatus();
          if (!mountedRef.current) return;
          if (st?.capture_id) {
            await loadSummaryById(st.capture_id, true);
          }
          if (!st?.active && mountedRef.current) {
            wasActiveRef.current = false;
            await refreshCaptures();
          }
        } finally {
          isPollingRef.current = false;
        }
      })();
    }, 1500);

    return () => {
      clearInterval(interval);
    };
  }, [currentUser, apiOnline, isLiveCapturing, refreshLiveStatus, loadSummaryById, refreshCaptures]);

  const setActiveCaptureId = useCallback(
    (captureId: string | null) => {
      setActiveCaptureIdState(captureId);
      writeStoredCaptureId(captureId);
      if (captureId) {
        void loadSummaryById(captureId);
      } else {
        setActiveSummary(null);
      }
    },
    [loadSummaryById]
  );

  const registerAnalysisResult = useCallback(
    async (result: CaptureAnalysisResponse) => {
      setActiveSummary(result);
      setCaptureError(null);
      if (result.capture_id) {
        setActiveCaptureIdState(result.capture_id);
        writeStoredCaptureId(result.capture_id);
      }
      if (currentUser && apiOnline) {
        try {
          const list = await api.listCaptures();
          if (mountedRef.current) {
            setCaptures(list);
          }
        } catch {
          // keep activeSummary displayed even if list refresh fails
        }
      }
    },
    [currentUser, apiOnline]
  );

  const startLiveCapture = useCallback(
    async (req: LiveCaptureStartRequest): Promise<LiveCaptureStatusResponse> => {
      setLiveActionLoading(true);
      setCaptureError(null);
      try {
        const st = await api.startLiveCapture(req);
        if (!mountedRef.current) return st;
        setLiveStatus(st);
        if (st.capture_id) {
          setActiveCaptureIdState(st.capture_id);
          writeStoredCaptureId(st.capture_id);
          await loadSummaryById(st.capture_id, true);
          const list = await api.listCaptures();
          if (mountedRef.current) {
            setCaptures(list);
          }
        }
        return st;
      } catch (err: unknown) {
        if (mountedRef.current) {
          setCaptureError(err instanceof Error ? err.message : 'Failed to start live capture.');
        }
        throw err;
      } finally {
        if (mountedRef.current) {
          setLiveActionLoading(false);
        }
      }
    },
    [loadSummaryById]
  );

  const stopLiveCapture = useCallback(async (): Promise<CaptureAnalysisResponse> => {
    setLiveActionLoading(true);
    setCaptureError(null);
    try {
      const result = await api.stopLiveCapture();
      if (mountedRef.current) {
        setLiveStatus((prev) =>
          prev
            ? { ...prev, active: false }
            : { active: false, packets_captured: 0, bytes_captured: 0, duration_seconds: 0 }
        );
      }
      await registerAnalysisResult(result);
      return result;
    } catch (err: unknown) {
      if (mountedRef.current) {
        setCaptureError(err instanceof Error ? err.message : 'Failed to stop live capture.');
      }
      throw err;
    } finally {
      if (mountedRef.current) {
        setLiveActionLoading(false);
      }
    }
  }, [registerAnalysisResult]);

  const clearAllPackets = useCallback(async (): Promise<ClearCapturesResponse> => {
    setLiveActionLoading(true);
    setCaptureError(null);
    try {
      const res = await api.clearAllCaptures();
      if (mountedRef.current) {
        setActiveCaptureIdState(null);
        writeStoredCaptureId(null);
        setCaptures([]);
        setActiveSummary(null);
        setLiveStatus({
          active: false,
          capture_id: null,
          packets_captured: 0,
          bytes_captured: 0,
          duration_seconds: 0,
        });
      }
      return res;
    } catch (err: unknown) {
      if (mountedRef.current) {
        setCaptureError(err instanceof Error ? err.message : 'Failed to clear captured packets.');
      }
      throw err;
    } finally {
      if (mountedRef.current) {
        setLiveActionLoading(false);
      }
    }
  }, []);

  const clearActiveCapture = useCallback(() => {
    setActiveCaptureIdState(null);
    writeStoredCaptureId(null);
    setActiveSummary(null);
  }, []);

  return (
    <CaptureContext.Provider
      value={{
        activeCaptureId,
        captures,
        activeSummary,
        loadingCaptures,
        loadingSummary,
        captureError,
        interfaces,
        loadingInterfaces,
        interfacesError,
        liveStatus,
        isLiveCapturing,
        liveActionLoading,
        setActiveCaptureId,
        registerAnalysisResult,
        refreshCaptures,
        refreshActiveSummary,
        refreshInterfaces,
        refreshLiveStatus,
        startLiveCapture,
        stopLiveCapture,
        clearAllPackets,
        clearActiveCapture,
      }}
    >
      {children}
    </CaptureContext.Provider>
  );
};

export function useCapture(): CaptureContextValue {
  const ctx = useContext(CaptureContext);
  if (!ctx) {
    throw new Error('useCapture must be used within a CaptureProvider');
  }
  return ctx;
}
