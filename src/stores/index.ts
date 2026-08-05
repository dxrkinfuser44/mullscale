import { create } from 'zustand';
import { subscribeWithSelector } from 'zustand/middleware';
import type { 
  UnifiedVPNStatus, 
  TailscaleStatus, 
  MullvadStatus, 
  ConnectionState, 
  VPNProvider,
  VPNEvent,
  MullScaleConfig,
  HealthCheckResult,
  VersionInfo,
} from '../types';
import { api } from '../services/api';

// Helper to create initial status
const createInitialStatus = (): UnifiedVPNStatus => ({
  tailscale: {
    provider: 'tailscale',
    state: 'disconnected',
    connected: false,
    lastUpdate: Date.now(),
  },
  mullvad: {
    provider: 'mullvad',
    state: 'disconnected',
    connected: false,
    lastUpdate: Date.now(),
  },
  overall: 'disconnected',
  routing: {
    tailscaleRoutes: [],
    mullvadRoutes: [],
    defaultRoute: null,
    conflicts: [],
  },
  dns: {
    tailscaleDNS: [],
    mullvadDNS: [],
    systemDNS: [],
    nrptRules: [],
    conflicts: [],
  },
});

// Compute overall state from individual states
const computeOverallState = (tailscale: TailscaleStatus, mullvad: MullvadStatus): ConnectionState => {
  const states = [tailscale.state, mullvad.state];
  
  if (states.includes('connecting') || states.includes('reconnecting')) {
    return 'connecting';
  }
  if (states.includes('disconnecting')) {
    return 'disconnecting';
  }
  if (states.includes('error')) {
    return 'error';
  }
  if (tailscale.connected && mullvad.connected) {
    return 'connected';
  }
  if (tailscale.connected || mullvad.connected) {
    return 'connected';
  }
  return 'disconnected';
};

// Status store
interface StatusState {
  status: UnifiedVPNStatus;
  events: VPNEvent[];
  maxEvents: number;
  loading: boolean;
  error: string | null;
  
  // Actions
  setStatus: (status: Partial<UnifiedVPNStatus>) => void;
  setTailscaleStatus: (status: Partial<TailscaleStatus>) => void;
  setMullvadStatus: (status: Partial<MullvadStatus>) => void;
  addEvent: (event: VPNEvent) => void;
  clearEvents: () => void;
  setLoading: (loading: boolean) => void;
  setError: (error: string | null) => void;
  refresh: () => Promise<void>;
  startPolling: (interval?: number) => void;
  stopPolling: () => void;
}

let pollingInterval: ReturnType<typeof setInterval> | null = null;

export const useStatusStore = create<StatusState>()(
  subscribeWithSelector((set, get) => ({
    status: createInitialStatus(),
    events: [],
    maxEvents: 100,
    loading: false,
    error: null,
    
    setStatus: (partial) => set((state) => {
      const newStatus = { ...state.status, ...partial };
      // Recompute overall state if individual statuses changed
      if (partial.tailscale || partial.mullvad) {
        const ts = partial.tailscale || state.status.tailscale;
        const mv = partial.mullvad || state.status.mullvad;
        newStatus.overall = computeOverallState(ts, mv);
      }
      return { status: newStatus };
    }),
    
    setTailscaleStatus: (partial) => set((state) => {
      const newTailscale = { ...state.status.tailscale, ...partial };
      return {
        status: {
          ...state.status,
          tailscale: newTailscale,
          overall: computeOverallState(newTailscale, state.status.mullvad),
        },
      };
    }),
    
    setMullvadStatus: (partial) => set((state) => {
      const newMullvad = { ...state.status.mullvad, ...partial };
      return {
        status: {
          ...state.status,
          mullvad: newMullvad,
          overall: computeOverallState(state.status.tailscale, newMullvad),
        },
      };
    }),
    
    addEvent: (event) => set((state) => ({
      events: [...state.events.slice(-state.maxEvents + 1), event],
    })),
    
    clearEvents: () => set({ events: [] }),
    
    setLoading: (loading) => set({ loading }),
    
    setError: (error) => set({ error }),
    
    refresh: async () => {
      set({ loading: true, error: null });
      try {
        const status = await api.status.get();
        set({ status, loading: false });
      } catch (err) {
        set({ error: err instanceof Error ? err.message : 'Failed to refresh status', loading: false });
      }
    },
    
    startPolling: (interval = 5000) => {
      if (pollingInterval) return;
      pollingInterval = setInterval(() => {
        get().refresh();
      }, interval);
    },
    
    stopPolling: () => {
      if (pollingInterval) {
        clearInterval(pollingInterval);
        pollingInterval = null;
      }
    },
  }))
);

// Config store
interface ConfigState {
  config: MullScaleConfig | null;
  loading: boolean;
  saving: boolean;
  error: string | null;
  
  load: () => Promise<void>;
  save: (config: Partial<MullScaleConfig>) => Promise<void>;
  reset: () => Promise<void>;
  updateTailscale: (config: Partial<MullScaleConfig['tailscale']>) => Promise<void>;
  updateMullvad: (config: Partial<MullScaleConfig['mullvad']>) => Promise<void>;
  updateRouting: (config: Partial<MullScaleConfig['routing']>) => Promise<void>;
  updateDNS: (config: Partial<MullScaleConfig['dns']>) => Promise<void>;
  updateUI: (config: Partial<MullScaleConfig['ui']>) => Promise<void>;
  updateAdvanced: (config: Partial<MullScaleConfig['advanced']>) => Promise<void>;
}

export const useConfigStore = create<ConfigState>()(
  subscribeWithSelector((set, get) => ({
    config: null,
    loading: false,
    saving: false,
    error: null,
    
    load: async () => {
      set({ loading: true, error: null });
      try {
        const config = await api.config.get();
        set({ config, loading: false });
      } catch (err) {
        set({ error: err instanceof Error ? err.message : 'Failed to load config', loading: false });
      }
    },
    
    save: async (partial) => {
      set({ saving: true, error: null });
      try {
        const current = get().config;
        const merged = current ? { ...current, ...partial } : partial;
        await api.config.save(merged as MullScaleConfig);
        const config = await api.config.get();
        set({ config, saving: false });
      } catch (err) {
        set({ error: err instanceof Error ? err.message : 'Failed to save config', saving: false });
      }
    },
    
    reset: async () => {
      set({ saving: true, error: null });
      try {
        await api.config.reset();
        const config = await api.config.get();
        set({ config, saving: false });
      } catch (err) {
        set({ error: err instanceof Error ? err.message : 'Failed to reset config', saving: false });
      }
    },
    
    updateTailscale: async (partial) => {
      await get().save({ tailscale: { ...get().config?.tailscale, ...partial } as MullScaleConfig['tailscale'] });
    },
    
    updateMullvad: async (partial) => {
      await get().save({ mullvad: { ...get().config?.mullvad, ...partial } as MullScaleConfig['mullvad'] });
    },
    
    updateRouting: async (partial) => {
      await get().save({ routing: { ...get().config?.routing, ...partial } as MullScaleConfig['routing'] });
    },
    
    updateDNS: async (partial) => {
      await get().save({ dns: { ...get().config?.dns, ...partial } as MullScaleConfig['dns'] });
    },
    
    updateUI: async (partial) => {
      await get().save({ ui: { ...get().config?.ui, ...partial } as MullScaleConfig['ui'] });
    },
    
    updateAdvanced: async (partial) => {
      await get().save({ advanced: { ...get().config?.advanced, ...partial } as MullScaleConfig['advanced'] });
    },
  }))
);

// Connection store
interface ConnectionState {
  connecting: VPNProvider | null;
  disconnecting: VPNProvider | null;
  
  connect: (provider: VPNProvider) => Promise<void>;
  disconnect: (provider: VPNProvider) => Promise<void>;
  connectBoth: () => Promise<void>;
  disconnectBoth: () => Promise<void>;
  toggle: (provider: VPNProvider) => Promise<void>;
}

export const useConnectionStore = create<ConnectionState>()((set, get) => ({
  connecting: null,
  disconnecting: null,
  
  connect: async (provider) => {
    set({ connecting: provider });
    try {
      await api.connection.connect(provider);
    } finally {
      set({ connecting: null });
    }
  },
  
  disconnect: async (provider) => {
    set({ disconnecting: provider });
    try {
      await api.connection.disconnect(provider);
    } finally {
      set({ disconnecting: null });
    }
  },
  
  connectBoth: async () => {
    set({ connecting: 'both' as any });
    try {
      await api.connection.connectBoth();
    } finally {
      set({ connecting: null });
    }
  },
  
  disconnectBoth: async () => {
    set({ disconnecting: 'both' as any });
    try {
      await api.connection.disconnectBoth();
    } finally {
      set({ disconnecting: null });
    }
  },
  
  toggle: async (provider) => {
    const status = useStatusStore.getState().status;
    const providerStatus = status[provider];
    if (providerStatus.connected || providerStatus.state === 'connecting') {
      await get().disconnect(provider);
    } else {
      await get().connect(provider);
    }
  },
}));

// Health store
interface HealthState {
  lastCheck: HealthCheckResult | null;
  checking: boolean;
  error: string | null;
  
  check: () => Promise<void>;
  checkTailscale: () => Promise<void>;
  checkMullvad: () => Promise<void>;
  checkRouting: () => Promise<void>;
  checkDNS: () => Promise<void>;
  runDiagnostics: () => Promise<{ reportId: string; path: string } | null>;
}

export const useHealthStore = create<HealthState>()((set) => ({
  lastCheck: null,
  checking: false,
  error: null,
  
  check: async () => {
    set({ checking: true, error: null });
    try {
      const result = await api.health.check();
      set({ lastCheck: result, checking: false });
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'Health check failed', checking: false });
    }
  },
  
  checkTailscale: async () => {
    try {
      const result = await api.health.checkTailscale();
      set((state) => ({
        lastCheck: state.lastCheck ? { ...state.lastCheck, checks: result.checks } : null,
      }));
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'Tailscale health check failed' });
    }
  },
  
  checkMullvad: async () => {
    try {
      const result = await api.health.checkMullvad();
      set((state) => ({
        lastCheck: state.lastCheck ? { ...state.lastCheck, checks: result.checks } : null,
      }));
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'Mullvad health check failed' });
    }
  },
  
  checkRouting: async () => {
    try {
      const result = await api.health.checkRouting();
      set((state) => ({
        lastCheck: state.lastCheck ? { ...state.lastCheck, checks: result.checks } : null,
      }));
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'Routing health check failed' });
    }
  },
  
  checkDNS: async () => {
    try {
      const result = await api.health.checkDNS();
      set((state) => ({
        lastCheck: state.lastCheck ? { ...state.lastCheck, checks: result.checks } : null,
      }));
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'DNS health check failed' });
    }
  },
  
  runDiagnostics: async () => {
    set({ checking: true, error: null });
    try {
      const result = await api.health.runDiagnostics();
      set({ checking: false });
      return result;
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'Diagnostics failed', checking: false });
      return null;
    }
  },
}));

// Version store
interface VersionState {
  version: VersionInfo | null;
  updateAvailable: boolean;
  updateInfo: { version: string; notes: string } | null;
  checkingUpdate: boolean;
  
  load: () => Promise<void>;
  checkUpdate: () => Promise<void>;
  installUpdate: () => Promise<void>;
};

export const useVersionStore = create<VersionState>()((set) => ({
  version: null,
  updateAvailable: false,
  updateInfo: null,
  checkingUpdate: false,
  
  load: async () => {
    try {
      const version = await api.version.get();
      set({ version });
    } catch (err) {
      console.error('Failed to load version:', err);
    }
  },
  
  checkUpdate: async () => {
    set({ checkingUpdate: true });
    try {
      const result = await api.version.checkUpdates();
      set({ updateAvailable: result.available, updateInfo: result.version ? { version: result.version, notes: result.notes || '' } : null, checkingUpdate: false });
    } catch (err) {
      set({ checkingUpdate: false });
    }
  },
  
  installUpdate: async () => {
    await api.version.update();
  },
}));

// UI store
interface UIState {
  sidebarOpen: boolean;
  compactMode: boolean;
  activeTab: string;
  notifications: Array<{ id: string; type: 'info' | 'success' | 'warning' | 'error'; title: string; message: string; duration?: number }>;
  theme: 'light' | 'dark' | 'system';
  
  toggleSidebar: () => void;
  setSidebarOpen: (open: boolean) => void;
  setCompactMode: (compact: boolean) => void;
  setActiveTab: (tab: string) => void;
  setTheme: (theme: 'light' | 'dark' | 'system') => void;
  addNotification: (notification: Omit<UIState['notifications'][0], 'id'>) => void;
  removeNotification: (id: string) => void;
  clearNotifications: () => void;
}

export const useUIStore = create<UIState>()((set) => ({
  sidebarOpen: true,
  compactMode: false,
  activeTab: 'overview',
  notifications: [],
  theme: 'system',
  
  toggleSidebar: () => set((state) => ({ sidebarOpen: !state.sidebarOpen })),
  setSidebarOpen: (open) => set({ sidebarOpen: open }),
  setCompactMode: (compact) => set({ compactMode: compact }),
  setActiveTab: (tab) => set({ activeTab: tab }),
  setTheme: (theme) => set({ theme }),
  
  addNotification: (notification) => set((state) => ({
    notifications: [...state.notifications, { ...notification, id: crypto.randomUUID() }],
  })),
  
  removeNotification: (id) => set((state) => ({
    notifications: state.notifications.filter((n) => n.id !== id),
  })),
  
  clearNotifications: () => set({ notifications: [] }),
}));

// Combined selector hooks
export const useVPNStatus = () => useStatusStore((state) => state.status);
export const useVPNEvents = () => useStatusStore((state) => state.events);
export const useVPNLoading = () => useStatusStore((state) => state.loading);
export const useVPNError = () => useStatusStore((state) => state.error);

export const useTailscaleStatus = () => useStatusStore((state) => state.status.tailscale);
export const useMullvadStatus = () => useStatusStore((state) => state.status.mullvad);
export const useOverallState = () => useStatusStore((state) => state.status.overall);

export const useConfig = () => useConfigStore((state) => state.config);
export const useConfigLoading = () => useConfigStore((state) => state.loading);
export const useConfigSaving = () => useConfigStore((state) => state.saving);

export const useConnecting = () => useConnectionStore((state) => state.connecting);
export const useDisconnecting = () => useConnectionStore((state) => state.disconnecting);

export const useHealth = () => useHealthStore((state) => state.lastCheck);
export const useHealthChecking = () => useHealthStore((state) => state.checking);

export const useVersion = () => useVersionStore((state) => state.version);
export const useUpdateAvailable = () => useVersionStore((state) => state.updateAvailable);
export const useUpdateInfo = () => useVersionStore((state) => state.updateInfo);

export const useSidebarOpen = () => useUIStore((state) => state.sidebarOpen);
export const useCompactMode = () => useUIStore((state) => state.compactMode);
export const useActiveTab = () => useUIStore((state) => state.activeTab);
export const useTheme = () => useUIStore((state) => state.theme);
export const useNotifications = () => useUIStore((state) => state.notifications);