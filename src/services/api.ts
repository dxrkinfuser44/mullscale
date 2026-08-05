/**
 * Service layer for Tauri API calls
 * Provides typed access to backend commands
 */

import type {
  UnifiedVPNStatus,
  TailscaleStatus,
  MullvadStatus,
  MullScaleConfig,
  HealthCheckResult,
  VersionInfo,
  VPNEvent,
  ConnectionState,
  VPNProvider,
  TailscalePeer,
  RouteEntry,
  DNSServer,
  NRPTRule,
  HealthCheck,
} from '../types';

declare const window: any;

async function invoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await window.__TAURI__.invoke<T>(command, args);
  } catch (error) {
    console.error(`Tauri command '${command}' failed:`, error);
    throw error;
  }
}

export const statusService = {
  get: (): Promise<UnifiedVPNStatus> => invoke('get_status'),
  getTailscaleStatus: (): Promise<TailscaleStatus> => invoke('get_tailscale_status'),
  getMullvadStatus: (): Promise<MullvadStatus> => invoke('get_mullvad_status'),
  subscribe: (): Promise<string> => invoke('subscribe_status'),
  onStatusChange: (callback: (event: VPNEvent) => void) =>
    window.__TAURI__.event.listen('vpn_status_changed', (event: any) => callback(event.payload)),
  onError: (callback: (event: VPNEvent) => void) =>
    window.__TAURI__.event.listen('vpn_error', (event: any) => callback(event.payload)),
};

export const connectionService = {
  connectTailscale: (): Promise<string> => invoke('connect_tailscale'),
  disconnectTailscale: (): Promise<string> => invoke('disconnect_tailscale'),
  connectMullvad: (): Promise<string> => invoke('connect_mullvad'),
  disconnectMullvad: (): Promise<string> => invoke('disconnect_mullvad'),
  connectBoth: (): Promise<string> => invoke('connect_both'),
  disconnectBoth: (): Promise<string> => invoke('disconnect_both'),
  setExitNode: (exitNode: string): Promise<string> => invoke('set_tailscale_exit_node', { exitNode }),
  disableExitNode: (): Promise<string> => invoke('disable_tailscale_exit_node'),
  setMullvadLocation: (country: string, city?: string): Promise<string> =>
    invoke('set_mullvad_location', { country, city }),
  setMullvadProtocol: (protocol: string): Promise<string> =>
    invoke('set_mullvad_protocol', { protocol }),
  refreshMullvadAccount: (): Promise<string> => invoke('refresh_mullvad_account'),
  connect: (provider: VPNProvider): Promise<string> =>
    provider === 'tailscale' ? connectionService.connectTailscale() : connectionService.connectMullvad(),
  disconnect: (provider: VPNProvider): Promise<string> =>
    provider === 'tailscale' ? connectionService.disconnectTailscale() : connectionService.disconnectMullvad(),
};

export const configService = {
  get: (): Promise<MullScaleConfig> => invoke('get_config'),
  save: (config: MullScaleConfig): Promise<string> => invoke('save_config', { config }),
  reset: (): Promise<MullScaleConfig> => invoke('reset_config'),
  exportJson: (): Promise<string> => invoke('export_config'),
  importJson: (configJson: string): Promise<MullScaleConfig> => invoke('import_config', { configJson }),
  updateTailscale: (config: any): Promise<string> => invoke('update_tailscale_config', { config }),
  updateMullvad: (config: any): Promise<string> => invoke('update_mullvad_config', { config }),
  updateRouting: (config: any): Promise<string> => invoke('update_routing_config', { config }),
  updateDNS: (config: any): Promise<string> => invoke('update_dns_config', { config }),
  updateUI: (config: any): Promise<string> => invoke('update_ui_config', { config }),
  updateAdvanced: (config: any): Promise<string> => invoke('update_advanced_config', { config }),
};

export const routingService = {
  getRoutes: (): Promise<any> => invoke('get_routes'),
  addCustomRoute: (destination: string, gateway: string, interface_: string, metric: number, description: string): Promise<string> =>
    invoke('add_custom_route', { destination, gateway, interface: interface_, metric, description }),
  removeCustomRoute: (destination: string, interface_: string): Promise<string> =>
    invoke('remove_custom_route', { destination, interface: interface_ }),
  flushRoutes: (): Promise<string> => invoke('flush_routes'),
  repairRoutes: (): Promise<string> => invoke('repair_routes'),
  getConflicts: (): Promise<any[]> => invoke('get_conflicts'),
};

export const dnsService = {
  getStatus: (): Promise<any> => invoke('get_dns_status'),
  flush: (): Promise<string> => invoke('flush_dns'),
  addNrptRule: (namespace: string, dnsServers: string[], provider: string): Promise<string> =>
    invoke('add_nrpt_rule', { namespace, dnsServers, provider }),
  removeNrptRule: (namespace: string): Promise<string> =>
    invoke('remove_nrpt_rule', { namespace }),
  repair: (): Promise<string> => invoke('repair_dns'),
  testDns: (domain: string): Promise<any> => invoke('test_dns', { domain }),
};

export const healthService = {
  check: (): Promise<HealthCheckResult> => invoke('run_health_check'),
  checkTailscale: (): Promise<HealthCheckResult> => invoke('run_tailscale_health_check'),
  checkMullvad: (): Promise<HealthCheckResult> => invoke('run_mullvad_health_check'),
  checkRouting: (): Promise<HealthCheckResult> => invoke('run_routing_health_check'),
  checkDNS: (): Promise<HealthCheckResult> => invoke('run_dns_health_check'),
  runDiagnostics: (): Promise<any> => invoke('run_diagnostics'),
};

export const versionService = {
  get: (): Promise<VersionInfo> => invoke('get_version'),
  checkUpdates: (): Promise<any> => invoke('check_updates'),
  installUpdate: (): Promise<string> => invoke('install_update'),
};

export const systemService = {
  openLogDir: (): Promise<string> => invoke('open_log_dir'),
  openConfigDir: (): Promise<string> => invoke('open_config_dir'),
  restartTailscale: (): Promise<string> => invoke('restart_tailscale'),
  restartMullvad: (): Promise<string> => invoke('restart_mullvad'),
  restartBoth: (): Promise<string> => invoke('restart_both'),
  getLogs: (provider?: string, lines?: number): Promise<string> => invoke('get_logs', { provider, lines }),
  clearLogs: (): Promise<string> => invoke('clear_logs'),
  testConnection: (host: string, port?: number): Promise<any> => invoke('test_connection', { host, port }),
  getAdapterInfo: (): Promise<any[]> => invoke('get_adapter_info'),
  repairAdapters: (): Promise<string> => invoke('repair_adapters'),
};

export const tailscaleService = {
  getPeers: (): Promise<TailscalePeer[]> => invoke('get_peers'),
  getDns: (): Promise<any> => invoke('get_dns'),
  getExitNodes: (): Promise<any[]> => invoke('get_exit_nodes'),
  setExitNode: (exitNode: string): Promise<string> => invoke('set_exit_node', { exitNode }),
  disableExitNode: (): Promise<string> => invoke('disable_exit_node'),
  getSubnetRoutes: (): Promise<any[]> => invoke('get_subnet_routes'),
  setSubnetRoutes: (routes: string[]): Promise<string> => invoke('set_subnet_routes', { routes }),
  getAuthUrl: (): Promise<any> => invoke('get_auth_url'),
  logout: (): Promise<string> => invoke('logout'),
  getPrefs: (): Promise<any> => invoke('get_prefs'),
  setPrefs: (prefs: any): Promise<string> => invoke('set_prefs', { prefs }),
};

export const mullvadService = {
  getAccount: (): Promise<any> => invoke('get_account'),
  getLocations: (): Promise<any[]> => invoke('get_locations'),
  getRelays: (): Promise<any[]> => invoke('get_relays'),
  setLocation: (country: string, city?: string): Promise<string> =>
    invoke('set_location', { country, city }),
  setProtocol: (protocol: string): Promise<string> => invoke('set_protocol', { protocol }),
  setPort: (port: number): Promise<string> => invoke('set_port', { port }),
  setMtu: (mtu: number): Promise<string> => invoke('set_mtu', { mtu }),
  setKillSwitch: (enabled: boolean): Promise<string> => invoke('set_kill_switch', { enabled }),
  setObfuscation: (enabled: boolean): Promise<string> => invoke('set_obfuscation', { enabled }),
  setSplitTunnel: (enabled: boolean, mode: string, apps: string[], ips: string[]): Promise<string> =>
    invoke('set_split_tunnel', { enabled, mode, apps, ips }),
  setDns: (servers: string[]): Promise<string> => invoke('set_dns', { servers }),
  refreshAccount: (): Promise<string> => invoke('refresh_account'),
  getWireguardConfig: (): Promise<any> => invoke('get_wireguard_config'),
};

export const trayService = {
  setMenu: (items: any[]): Promise<string> => invoke('set_menu', { items }),
  updateIcon: (state: string): Promise<string> => invoke('update_icon', { state }),
  showNotification: (title: string, body: string): Promise<string> =>
    invoke('show_notification', { title, body }),
};

export const api = {
  status: statusService,
  connection: connectionService,
  config: configService,
  routing: routingService,
  dns: dnsService,
  health: healthService,
  version: versionService,
  system: systemService,
  tailscale: tailscaleService,
  mullvad: mullvadService,
  tray: trayService,
};

export default api;
