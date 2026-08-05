/**
 * Core type definitions for MullScale
 * Unified types for Tailscale and Mullvad VPN integration
 */

// Connection states
export type ConnectionState = 
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'disconnecting'
  | 'error'
  | 'reconnecting';

// VPN provider types
export type VPNProvider = 'tailscale' | 'mullvad';

// Individual VPN status
export interface VPNStatus {
  provider: VPNProvider;
  state: ConnectionState;
  connected: boolean;
  ip?: string;
  endpoint?: string;
  latency?: number;
  rxBytes?: number;
  txBytes?: number;
  uptime?: number;
  error?: string;
  lastUpdate: number;
}

// Tailscale-specific status
export interface TailscaleStatus extends VPNStatus {
  provider: 'tailscale';
  tailscaleIP?: string;
  magicDNS?: boolean;
  exitNode?: string;
  exitNodeAllowLAN?: boolean;
  shieldsUp?: boolean;
  subnetRoutes?: string[];
  peers?: TailscalePeer[];
  dns?: TailscaleDNS;
}

export interface TailscalePeer {
  id: string;
  name: string;
  hostname: string;
  ip: string;
  allowedIPs: string[];
  online: boolean;
  lastSeen: number;
  rxBytes: number;
  txBytes: number;
  endpoint?: string;
  tags?: string[];
}

export interface TailscaleDNS {
  enabled: boolean;
  servers: string[];
  domains: string[];
  magicDNSSuffix?: string;
}

// Mullvad-specific status
export interface MullvadStatus extends VPNStatus {
  provider: 'mullvad';
  accountNumber?: string;
  accountExpiry?: number;
  country?: string;
  city?: string;
  hostname?: string;
  protocol?: 'wireguard' | 'openvpn';
  port?: number;
  mt?: number;
  dns?: MullvadDNS;
  killSwitch?: boolean;
  obfuscation?: boolean;
  splitTunneling?: MullvadSplitTunnel;
}

export interface MullvadDNS {
  enabled: boolean;
  servers: string[];
  blockAds?: boolean;
  blockTrackers?: boolean;
  blockMalware?: boolean;
}

export interface MullvadSplitTunnel {
  enabled: boolean;
  apps?: string[];
  ips?: string[];
  mode: 'include' | 'exclude';
}

// Unified status
export interface UnifiedVPNStatus {
  tailscale: TailscaleStatus;
  mullvad: MullvadStatus;
  overall: ConnectionState;
  routing: RoutingStatus;
  dns: DNSStatus;
}

// Routing status
export interface RoutingStatus {
  tailscaleRoutes: RouteEntry[];
  mullvadRoutes: RouteEntry[];
  defaultRoute: RouteEntry | null;
  conflicts: RoutingConflict[];
}

export interface RouteEntry {
  destination: string;
  gateway: string;
  interface: string;
  metric: number;
  type: 'unicast' | 'multicast' | 'broadcast' | 'anycast';
  protocol: 'local' | 'static' | 'dhcp' | 'ra' | 'other';
}

export interface RoutingConflict {
  destination: string;
  interfaces: string[];
  severity: 'warning' | 'error';
  description: string;
}

// DNS status
export interface DNSStatus {
  tailscaleDNS: DNSServer[];
  mullvadDNS: DNSServer[];
  systemDNS: DNSServer[];
  nrptRules: NRPTRule[];
  conflicts: DNSConflict[];
}

export interface DNSServer {
  ip: string;
  interface: string;
  priority: number;
}

export interface NRPTRule {
  namespace: string;
  dnsServers: string[];
  directQuery?: boolean;
}

export interface DNSConflict {
  domain: string;
  servers: string[];
  severity: 'warning' | 'error';
}

// Configuration types
export interface MullScaleConfig {
  tailscale: TailscaleConfig;
  mullvad: MullvadConfig;
  routing: RoutingConfig;
  dns: DNSConfig;
  ui: UIConfig;
  advanced: AdvancedConfig;
}

export interface TailscaleConfig {
  autoConnect: boolean;
  acceptDNS: boolean;
  acceptRoutes: boolean;
  advertiseRoutes: string[];
  advertiseExitNode: boolean;
  exitNode?: string;
  exitNodeAllowLAN: boolean;
  shieldsUp: boolean;
  statefulFiltering: boolean;
  snatSubnetRoutes: boolean;
  loginServer?: string;
  authKey?: string;
  hostname?: string;
  netfilterMode: 'on' | 'off' | 'nodivert';
}

export interface MullvadConfig {
  autoConnect: boolean;
  accountNumber: string;
  protocol: 'wireguard' | 'openvpn';
  country?: string;
  city?: string;
  port?: number;
  mt?: number;
  dns: MullvadDNSConfig;
  killSwitch: boolean;
  obfuscation: boolean;
  splitTunneling: MullvadSplitTunnelConfig;
  wireguard: WireGuardConfig;
}

export interface MullvadDNSConfig {
  enabled: boolean;
  blockAds: boolean;
  blockTrackers: boolean;
  blockMalware: boolean;
  customServers?: string[];
}

export interface MullvadSplitTunnelConfig {
  enabled: boolean;
  mode: 'include' | 'exclude';
  apps: string[];
  ips: string[];
}

export interface WireGuardConfig {
  mtu: number;
  keepalive: number;
  privateKey?: string;
  publicKey?: string;
}

export interface RoutingConfig {
  enablePolicyRouting: boolean;
  tailscaleMetric: number;
  mullvadMetric: number;
  physicalMetric: number;
  preserveLocalRoutes: boolean;
  customRoutes: CustomRoute[];
}

export interface CustomRoute {
  destination: string;
  gateway: string;
  interface: 'tailscale' | 'mullvad' | 'physical';
  metric: number;
  description: string;
}

export interface DNSConfig {
  enableSplitDNS: boolean;
  tailscaleDNSPriority: number;
  mullvadDNSPriority: number;
  fallbackDNS: string[];
  nrptRules: NRPTRuleConfig[];
}

export interface NRPTRuleConfig {
  namespace: string;
  dnsServers: string[];
  provider: 'tailscale' | 'mullvad' | 'custom';
  enabled: boolean;
}

export interface UIConfig {
  theme: 'light' | 'dark' | 'system';
  startMinimized: boolean;
  minimizeToTray: boolean;
  closeToTray: boolean;
  showNotifications: boolean;
  language: string;
  compactMode: boolean;
}

export interface AdvancedConfig {
  logLevel: 'debug' | 'info' | 'warn' | 'error';
  enableDebugLogging: boolean;
  tailscaleSocket?: string;
  mullvadDaemonPath?: string;
  wintunAdapterNames: {
    tailscale: string;
    mullvad: string;
  };
  healthCheckInterval: number;
  reconnectAttempts: number;
  reconnectDelay: number;
}

// Event types
export interface VPNEvent {
  type: 'state_change' | 'error' | 'peer_change' | 'route_change' | 'dns_change' | 'stats_update';
  provider: VPNProvider;
  timestamp: number;
  data: Record<string, unknown>;
}

export interface StateChangeEvent extends VPNEvent {
  type: 'state_change';
  data: {
    previousState: ConnectionState;
    newState: ConnectionState;
  };
}

export interface ErrorEvent extends VPNEvent {
  type: 'error';
  data: {
    code: string;
    message: string;
    recoverable: boolean;
  };
}

export interface PeerChangeEvent extends VPNEvent {
  type: 'peer_change';
  data: {
    peer: TailscalePeer;
    action: 'added' | 'removed' | 'updated';
  };
}

// Tray menu types
export interface TrayMenuItem {
  id: string;
  label: string;
  icon?: string;
  enabled: boolean;
  checked?: boolean;
  submenu?: TrayMenuItem[];
  action?: string;
}

// Settings types
export interface SettingsTab {
  id: string;
  label: string;
  icon: string;
  component: React.ComponentType;
}

// Health check
export interface HealthCheckResult {
  healthy: boolean;
  checks: HealthCheck[];
  timestamp: number;
}

export interface HealthCheck {
  name: string;
  status: 'pass' | 'warn' | 'fail';
  message: string;
  duration: number;
}

// Version info
export interface VersionInfo {
  app: string;
  tailscale: string;
  mullvad: string;
  wintun: string;
  tauri: string;
  rust: string;
}