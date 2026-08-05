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
  TailscaleConfig,
  MullvadConfig,
  RoutingConfig,
  DNSConfig,
  UIConfig,
  AdvancedConfig,
  HealthCheckResult,
  VersionInfo,
} from '../types';

// Initial states
const initialTailscaleStatus: TailscaleStatus = {
  provider: 'tailscale',
  state: 'disconnected',
  connected: false,
  lastUpdate: Date.now(),
};

const initialMullvadStatus: MullvadStatus = {
  provider: 'mullvad',
  state: 'disconnected',
  connected: false,
  lastUpdate: Date.now(),
};

const initialUnifiedStatus: UnifiedVPNStatus = {
  tailscale: initialTailscaleStatus,
  mullvad: initialMullvadStatus,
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
};

const initialConfig: MullScaleConfig = {
  tailscale: {
    autoConnect: true,
    acceptDNS: true,
    acceptRoutes: true,
    advertiseRoutes: [],
    advertiseExitNode: false,
    exitNodeAllowLAN: false,
    shieldsUp: false,
    statefulFiltering: false,
    snatSubnetRoutes: false,
    netfilterMode: 'on',
  },
  mullvad: {
    autoConnect: false,
    accountNumber: '',
    protocol: 'wireguard',
    dns: {
      enabled: true,
      blockAds: true,
      blockTrackers: true,
      blockMalware: true,
    },
    killSwitch: true,
    obfuscation: false,
    splitTunneling: {
      enabled: false,
      mode: 'exclude',
      apps: [],
      ips: [],
    },
    wireguard: {
      mtu: 1420,
      keepalive: 25,
    },
  },
  routing: {
    enablePolicyRouting: true,
    tailscaleMetric: 10,
    mullvadMetric: 20,
    physicalMetric: 30,
    preserveLocalRoutes: true,
    customRoutes: [],
  },
  dns: {
    enableSplitDNS: true,
    tailscaleDNSPriority: 10,
    mullvadDNSPriority: 20,
    fallbackDNS: ['1.1.1.1', '8.8.8.8'],
    nrptRules: [],
  },
  ui: {
    theme: 'system',
    startMinimized: false,
    minimizeToTray: true,
    closeToTray: true,
    showNotifications: true,
    language: 'en',
    compactMode: false,
  },
  advanced: {
    logLevel: 'info',
    enableDebugLogging: false,
    wintunAdapterNames: {
      tailscale: 'Wintun-Tailscale',
      mullvad: 'Wintun-Mullvad',
    },
    healthCheckInterval: 30000,
    reconnectAttempts: 10,
    reconnectDelay: 5000,
  },
};

interface VPNState {
  // Status
  status: UnifiedVPNStatus;
  
  // Config
  config: MullScaleConfig;
  
  // Events
  events: VPNEvent[];
  maxEvents: number;
  
  // Health
  health: HealthCheckResult | null;
  
  // Version
  version: VersionInfo | null;
  
  // Loading states
  loading: {
    status: boolean;
    config: boolean;
    health: boolean;
    version: boolean;
  };
  
  // Error
  error: string | null;
  
  // Actions
  setStatus: (status: Partial<UnifiedVPNStatus>) => void;
  setTailscaleStatus: (status: Partial<TailscaleStatus>) => void;
  setMullvadStatus: (status: Partial<MullvadStatus>) => void;
  setOverallState: (state: ConnectionState) => void;
  
  setConfig: (config: Partial<MullScaleConfig>) => void;
  setTailscaleConfig: (config: Partial<TailscaleConfig>) => void;
  setMullvadConfig: (config: Partial<MullvadConfig>) => void;
  setRoutingConfig: (config: Partial<RoutingConfig>) => void;
  setDNSConfig: (config: Partial<DNSConfig>) => void;
  setUIConfig: (config: Partial<UIConfig>) => void;
  setAdvancedConfig: (config: Partial<AdvancedConfig>) => void;
  
  addEvent: (event: VPNEvent) => void;
  clearEvents: () => void;
  
  setHealth: (health: HealthCheckResult) => void;
  setVersion: (version: VersionInfo) => void;
  
  setLoading: (key: keyof VPNState['loading'], value: boolean) => void;
  setError: (error: string | null) => void;
  
  // Actions to trigger backend commands
  connectTailscale: () => Promise<void>;
  disconnectTailscale: () => Promise<void>;
  connectMullvad: () => Promise<void>;
  disconnectMullvad: () => Promise<void>;
  connectBoth: () => Promise<void>;
  disconnectBoth: () => Promise<void>;
  
  // Config persistence
  saveConfig: () => Promise<void>;
  loadConfig: () => Promise<void>;
  
  // Health check
  runHealthCheck: () => Promise<void>;
  
  // Version
  fetchVersion: () => Promise<void>;
  
  // Reset
  reset: () => void;
}

export const useVPNStore = create<VPNState>()(
  subscribeWithSelector((set, get) => ({
    // Initial state
    status: initialUnifiedStatus,
    config: initialConfig,
    events: [],
    maxEvents: 1000,
    health: null,
    version: null,
    loading: {
      status: false,
      config: false,
      health: false,
      version: false,
    },
    error: null,
    
    // Status actions
    setStatus: (status) => set((state) => ({
      status: { ...state.status, ...status },
    })),
    
    setTailscaleStatus: (status) => set((state) => ({
      status: {
        ...state.status,
        tailscale: { ...state.status.tailscale, ...status, lastUpdate: Date.now() },
      },
    })),
    
    setMullvadStatus: (status) => set((state) => ({
      status: {
        ...state.status,
        mullvad: { ...state.status.mullvad, ...status, lastUpdate: Date.now() },
      },
    })),
    
    setOverallState: (state) => set((s) => ({
      status: { ...s.status, overall: state },
    })),
    
    // Config actions
    setConfig: (config) => set((state) => ({
      config: { ...state.config, ...config },
    })),
    
    setTailscaleConfig: (config) => set((state) => ({
      config: { ...state.config, tailscale: { ...state.config.tailscale, ...config } },
    })),
    
    setMullvadConfig: (config) => set((state) => ({
      config: { ...state.config, mullvad: { ...state.config.mullvad, ...config } },
    })),
    
    setRoutingConfig: (config) => set((state) => ({
      config: { ...state.config, routing: { ...state.config.routing, ...config } },
    })),
    
    setDNSConfig: (config) => set((state) => ({
      config: { ...state.config, dns: { ...state.config.dns, ...config } },
    })),
    
    setUIConfig: (config) => set((state) => ({
      config: { ...state.config, ui: { ...state.config.ui, ...config } },
    })),
    
    setAdvancedConfig: (config) => set((state) => ({
      config: { ...state.config, advanced: { ...state.config.advanced, ...config } },
    })),
    
    // Events
    addEvent: (event) => set((state) => {
      const events = [...state.events, event];
      if (events.length > state.maxEvents) {
        events.shift();
      }
      return { events };
    }),
    
    clearEvents: () => set({ events: [] }),
    
    // Health
    setHealth: (health) => set({ health }),
    
    // Version
    setVersion: (version) => set({ version }),
    
    // Loading
    setLoading: (key, value) => set((state) => ({
      loading: { ...state.loading, [key]: value },
    })),
    
    // Error
    setError: (error) => set({ error }),
    
    // Connection actions
    connectTailscale: async () => {
      set({ loading: { ...get().loading, status: true }, error: null });
      try {
        await window.__TAURI__.invoke('tailscale_connect');
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to connect Tailscale' });
      } finally {
        set({ loading: { ...get().loading, status: false } });
      }
    },
    
    disconnectTailscale: async () => {
      set({ loading: { ...get().loading, status: true }, error: null });
      try {
        await window.__TAURI__.invoke('tailscale_disconnect');
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to disconnect Tailscale' });
      } finally {
        set({ loading: { ...get().loading, status: false } });
      }
    },
    
    connectMullvad: async () => {
      set({ loading: { ...get().loading, status: true }, error: null });
      try {
        await window.__TAURI__.invoke('mullvad_connect');
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to connect Mullvad' });
      } finally {
        set({ loading: { ...get().loading, status: false } });
      }
    },
    
    disconnectMullvad: async () => {
      set({ loading: { ...get().loading, status: true }, error: null });
      try {
        await window.__TAURI__.invoke('mullvad_disconnect');
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to disconnect Mullvad' });
      } finally {
        set({ loading: { ...get().loading, status: false } });
      }
    },
    
    connectBoth: async () => {
      set({ loading: { ...get().loading, status: true }, error: null });
      try {
        await window.__TAURI__.invoke('connect_both');
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to connect both VPNs' });
      } finally {
        set({ loading: { ...get().loading, status: false } });
      }
    },
    
    disconnectBoth: async () => {
      set({ loading: { ...get().loading, status: true }, error: null });
      try {
        await window.__TAURI__.invoke('disconnect_both');
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to disconnect both VPNs' });
      } finally {
        set({ loading: { ...get().loading, status: false } });
      }
    },
    
    // Config persistence
    saveConfig: async () => {
      set({ loading: { ...get().loading, config: true } });
      try {
        await window.__TAURI__.invoke('save_config', { config: get().config });
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to save config' });
      } finally {
        set({ loading: { ...get().loading, config: false } });
      }
    },
    
    loadConfig: async () => {
      set({ loading: { ...get().loading, config: true } });
      try {
        const config = await window.__TAURI__.invoke('load_config');
        set({ config: config as MullScaleConfig });
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to load config' });
      } finally {
        set({ loading: { ...get().loading, config: false } });
      }
    },
    
    // Health check
    runHealthCheck: async () => {
      set({ loading: { ...get().loading, health: true } });
      try {
        const health = await window.__TAURI__.invoke('health_check');
        set({ health: health as HealthCheckResult });
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Health check failed' });
      } finally {
        set({ loading: { ...get().loading, health: false } });
      }
    },
    
    // Version
    fetchVersion: async () => {
      set({ loading: { ...get().loading, version: true } });
      try {
        const version = await window.__TAURI__.invoke('get_version');
        set({ version: version as VersionInfo });
      } catch (e) {
        set({ error: e instanceof Error ? e.message : 'Failed to fetch version' });
      } finally {
        set({ loading: { ...get().loading, version: false } });
      }
    },
    
    // Reset
    reset: () => set({
      status: initialUnifiedStatus,
      config: initialConfig,
      events: [],
      health: null,
      version: null,
      loading: { status: false, config: false, health: false, version: false },
      error: null,
    }),
  }))
);

// Selectors for common use cases
export const useTailscaleStatus = () => useVPNStore((state) => state.status.tailscale);
export const useMullvadStatus = () => useVPNStore((state) => state.status.mullvad);
export const useOverallState = () => useVPNStore((state) => state.status.overall);
export const useVPNConfig = () => useVPNStore((state) => state.config);
export const useVPNEvents = () => useVPNStore((state) => state.events);
export const useVPNHealth = () => useVPNStore((state) => state.health);
export const useVPNVersion = () => useVPNStore((state) => state.version);
export const useVPNLoading = () => useVPNStore((state) => state.loading);
export const useVPNError = () => useVPNStore((state) => state.error);

// Computed selectors
export const useAnyConnected = () => useVPNStore((state) => 
  state.status.tailscale.connected || state.status.mullvad.connected
);

export const useBothConnected = () => useVPNStore((state) => 
  state.status.tailscale.connected && state.status.mullvad.connected
);

export const useConnectionStates = () => useVPNStore((state) => ({
  tailscale: state.status.tailscale.state,
  mullvad: state.status.mullvad.state,
  overall: state.status.overall,
}));