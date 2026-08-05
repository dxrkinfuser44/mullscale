import React, { useEffect, useState } from 'react';
import { useVPNStore, useStatusStore, useConfigStore, useConnectionStore, useUIStore } from './stores';
import { statusService } from './services/api';
import type { UnifiedVPNStatus, TailscaleStatus, MullvadStatus, ConnectionState, VPNEvent, HealthCheckResult, VersionInfo } from './types';

const StatusBadge: React.FC<{ state: ConnectionState }> = ({ state }) => {
  const colors: Record<ConnectionState, string> = {
    connected: 'status-connected',
    disconnected: 'status-disconnected',
    connecting: 'status-connecting',
    disconnecting: 'status-connecting',
    error: 'status-error',
    reconnecting: 'status-connecting',
  };
  return (
    <span className={`status-badge ${colors[state]}`}>
      <span className={`w-2 h-2 rounded-full ${state === 'connected' ? 'bg-green-400 animate-pulse' : state === 'connecting' ? 'bg-yellow-400 animate-pulse' : state === 'error' ? 'bg-red-400' : 'bg-slate-400'}`} />
      {state}
    </span>
  );
};

const Toggle: React.FC<{ enabled: boolean; onChange: (v: boolean) => void; label: string }> = ({ enabled, onChange, label }) => (
  <label className="flex items-center justify-between cursor-pointer">
    <span className="text-sm text-slate-300">{label}</span>
    <button
      type="button"
      onClick={() => onChange(!enabled)}
      className={`toggle-switch ${enabled ? 'bg-blue-600' : 'bg-slate-600'}`}
    >
      <span className={`toggle-switch-knob ${enabled ? 'translate-x-5' : 'translate-x-1'}`} />
    </button>
  </label>
);

const Sidebar: React.FC<{ activeTab: string; onTabChange: (tab: string) => void }> = ({ activeTab, onTabChange }) => {
  const tabs = [
    { id: 'overview', label: 'Overview', icon: '◉' },
    { id: 'tailscale', label: 'Tailscale', icon: '⬡' },
    { id: 'mullvad', label: 'Mullvad', icon: '◈' },
    { id: 'routing', label: 'Routing', icon: '⊞' },
    { id: 'dns', label: 'DNS', icon: '⇄' },
    { id: 'health', label: 'Health', icon: '♡' },
    { id: 'settings', label: 'Settings', icon: '⚙' },
    { id: 'logs', label: 'Logs', icon: '≡' },
  ];

  return (
    <div className="w-56 bg-slate-900 border-r border-slate-700 flex flex-col h-full">
      <div className="p-4 border-b border-slate-700">
        <div className="flex items-center gap-2">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-400 to-orange-400 flex items-center justify-center text-sm font-bold text-white">M</div>
          <div>
            <h1 className="text-sm font-bold text-white">MullScale</h1>
            <p className="text-xs text-slate-400">Unified VPN</p>
          </div>
        </div>
      </div>
      <nav className="flex-1 py-2">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => onTabChange(tab.id)}
            className={`w-full flex items-center gap-3 px-4 py-2.5 text-sm transition-colors ${
              activeTab === tab.id
                ? 'bg-slate-800 text-white border-r-2 border-blue-500'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
            }`}
          >
            <span className="text-base">{tab.icon}</span>
            {tab.label}
          </button>
        ))}
      </nav>
      <div className="p-3 border-t border-slate-700">
        <p className="text-xs text-slate-500 text-center">v0.1.0</p>
      </div>
    </div>
  );
};

const VPNCards: React.FC<{ status: UnifiedVPNStatus; onConnect: (p: string) => void; onDisconnect: (p: string) => void; loading: string | null }> = ({ status, onConnect, onDisconnect, loading }) => (
  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
    <div className="vpn-card">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-cyan-500/20 flex items-center justify-center text-cyan-400 font-bold">T</div>
          <div>
            <h3 className="font-semibold text-white">Tailscale</h3>
            <p className="text-xs text-slate-400">Tailnet connectivity</p>
          </div>
        </div>
        <StatusBadge state={status.tailscale.state} />
      </div>
      <div className="space-y-2 mb-4 text-sm">
        <div className="flex justify-between"><span className="text-slate-400">IP</span><span className="text-slate-200">{status.tailscale.tailscaleIP || '—'}</span></div>
        <div className="flex justify-between"><span className="text-slate-400">Peers</span><span className="text-slate-200">{status.tailscale.peers?.length || 0}</span></div>
        <div className="flex justify-between"><span className="text-slate-400">MagicDNS</span><span className="text-slate-200">{status.tailscale.magicDNS ? 'On' : 'Off'}</span></div>
      </div>
      <button
        onClick={() => status.tailscale.connected ? onDisconnect('tailscale') : onConnect('tailscale')}
        disabled={loading !== null}
        className={status.tailscale.connected ? 'btn-danger w-full' : 'btn-success w-full'}
      >
        {loading === 'tailscale' ? 'Working...' : status.tailscale.connected ? 'Disconnect' : 'Connect'}
      </button>
    </div>
    <div className="vpn-card">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-orange-500/20 flex items-center justify-center text-orange-400 font-bold">M</div>
          <div>
            <h3 className="font-semibold text-white">Mullvad</h3>
            <p className="text-xs text-slate-400">Privacy & anonymity</p>
          </div>
        </div>
        <StatusBadge state={status.mullvad.state} />
      </div>
      <div className="space-y-2 mb-4 text-sm">
        <div className="flex justify-between"><span className="text-slate-400">Location</span><span className="text-slate-200">{status.mullvad.country ? `${status.mullvad.city || ''}, ${status.mullvad.country}` : '—'}</span></div>
        <div className="flex justify-between"><span className="text-slate-400">Protocol</span><span className="text-slate-200 capitalize">{status.mullvad.protocol || '—'}</span></div>
        <div className="flex justify-between"><span className="text-slate-400">Kill Switch</span><span className="text-slate-200">{status.mullvad.killSwitch ? 'On' : 'Off'}</span></div>
      </div>
      <button
        onClick={() => status.mullvad.connected ? onDisconnect('mullvad') : onConnect('mullvad')}
        disabled={loading !== null}
        className={status.mullvad.connected ? 'btn-danger w-full' : 'btn-success w-full'}
      >
        {loading === 'mullvad' ? 'Working...' : status.mullvad.connected ? 'Disconnect' : 'Connect'}
      </button>
    </div>
  </div>
);

const Overview: React.FC = () => {
  const status = useVPNStore((s) => s.status);
  const loading = useVPNStore((s) => s.loading.status);
  const connectTailscale = useVPNStore((s) => s.connectTailscale);
  const disconnectTailscale = useVPNStore((s) => s.disconnectTailscale);
  const connectMullvad = useVPNStore((s) => s.connectMullvad);
  const disconnectMullvad = useVPNStore((s) => s.disconnectMullvad);
  const connectBoth = useVPNStore((s) => s.connectBoth);
  const disconnectBoth = useVPNStore((s) => s.disconnectBoth);

  const handleConnect = (p: string) => { p === 'tailscale' ? connectTailscale() : connectMullvad(); };
  const handleDisconnect = (p: string) => { p === 'tailscale' ? disconnectTailscale() : disconnectMullvad(); };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-white">Dashboard</h2>
          <p className="text-sm text-slate-400">Monitor and control both VPNs</p>
        </div>
        <div className="flex gap-2">
          {status.tailscale.connected && status.mullvad.connected ? (
            <button onClick={disconnectBoth} className="btn-danger">Disconnect All</button>
          ) : (
            <button onClick={connectBoth} className="btn-success">Connect All</button>
          )}
        </div>
      </div>
      <VPNCards status={status} onConnect={handleConnect} onDisconnect={handleDisconnect} loading={loading} />
      <div className="vpn-card">
        <h3 className="font-semibold text-white mb-3">Quick Status</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-center">
          <div>
            <p className="text-xs text-slate-400">Overall</p>
            <StatusBadge state={status.overall} />
          </div>
          <div>
            <p className="text-xs text-slate-400">Routes</p>
            <p className="text-sm text-white">{status.routing.tailscaleRoutes.length + status.routing.mullvadRoutes.length} active</p>
          </div>
          <div>
            <p className="text-xs text-slate-400">NRPT Rules</p>
            <p className="text-sm text-white">{status.dns.nrptRules.length} rules</p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Conflicts</p>
            <p className={`text-sm ${status.routing.conflicts.length > 0 ? 'text-yellow-400' : 'text-green-400'}`}>
              {status.routing.conflicts.length} issues
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};

const TailscalePanel: React.FC = () => {
  const status = useVPNStore((s) => s.status.tailscale);
  const [peers, setPeers] = useState<any[]>([]);

  return (
    <div className="space-y-6">
      <h2 className="text-xl font-bold text-white">Tailscale</h2>
      <div className="vpn-card">
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-semibold text-white">Connection</h3>
          <StatusBadge state={status.state} />
        </div>
        <div className="grid grid-cols-2 gap-4 text-sm">
          <div><span className="text-slate-400">Tailnet IP</span><p className="text-white mt-1">{status.tailscaleIP || 'Not connected'}</p></div>
          <div><span className="text-slate-400">MagicDNS</span><p className="text-white mt-1">{status.magicDNS ? 'Enabled' : 'Disabled'}</p></div>
          <div><span className="text-slate-400">Exit Node</span><p className="text-white mt-1">{status.exitNode || 'None'}</p></div>
          <div><span className="text-slate-400">Shields Up</span><p className="text-white mt-1">{status.shieldsUp ? 'Active' : 'Inactive'}</p></div>
        </div>
      </div>
      <div className="vpn-card">
        <h3 className="font-semibold text-white mb-3">Peers ({peers.length})</h3>
        {peers.length === 0 ? (
          <p className="text-sm text-slate-400">No peers found</p>
        ) : (
          <div className="space-y-2">
            {peers.map((peer) => (
              <div key={peer.id} className="flex items-center justify-between p-2 bg-slate-700/30 rounded-lg">
                <div className="flex items-center gap-2">
                  <span className={`w-2 h-2 rounded-full ${peer.online ? 'bg-green-400' : 'bg-slate-400'}`} />
                  <span className="text-sm text-white">{peer.name || peer.hostname}</span>
                </div>
                <span className="text-xs text-slate-400">{peer.ip}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

const MullvadPanel: React.FC = () => {
  const status = useVPNStore((s) => s.status.mullvad);
  return (
    <div className="space-y-6">
      <h2 className="text-xl font-bold text-white">Mullvad</h2>
      <div className="vpn-card">
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-semibold text-white">Connection</h3>
          <StatusBadge state={status.state} />
        </div>
        <div className="grid grid-cols-2 gap-4 text-sm">
          <div><span className="text-slate-400">Location</span><p className="text-white mt-1">{status.country ? `${status.city || ''}, ${status.country}` : 'Not connected'}</p></div>
          <div><span className="text-slate-400">Server</span><p className="text-white mt-1">{status.hostname || '—'}</p></div>
          <div><span className="text-slate-400">Protocol</span><p className="text-white mt-1 capitalize">{status.protocol || 'wireguard'}</p></div>
          <div><span className="text-slate-400">Public IP</span><p className="text-white mt-1">{status.ip || '—'}</p></div>
          <div><span className="text-slate-400">Kill Switch</span><p className="text-white mt-1">{status.killSwitch ? 'Enabled' : 'Disabled'}</p></div>
          <div><span className="text-slate-400">Obfuscation</span><p className="text-white mt-1">{status.obfuscation ? 'Enabled' : 'Disabled'}</p></div>
        </div>
      </div>
      <div className="vpn-card">
        <h3 className="font-semibold text-white mb-3">Account</h3>
        <div className="grid grid-cols-2 gap-4 text-sm">
          <div><span className="text-slate-400">Account</span><p className="text-white mt-1">{status.accountNumber || 'Not logged in'}</p></div>
          <div><span className="text-slate-400">Expiry</span><p className="text-white mt-1">{status.accountExpiry ? new Date(status.accountExpiry).toLocaleDateString() : '—'}</p></div>
        </div>
      </div>
    </div>
  );
};

const RoutingPanel: React.FC = () => {
  const status = useVPNStore((s) => s.status);
  return (
    <div className="space-y-6">
      <h2 className="text-xl font-bold text-white">Routing</h2>
      <div className="vpn-card">
        <h3 className="font-semibold text-white mb-3">Tailscale Routes</h3>
        {status.routing.tailscaleRoutes.length === 0 ? (
          <p className="text-sm text-slate-400">No Tailscale routes</p>
        ) : (
          <div className="space-y-1">
            {status.routing.tailscaleRoutes.map((r, i) => (
              <div key={i} className="flex items-center justify-between p-2 bg-slate-700/30 rounded text-sm">
                <span className="text-cyan-400">{r.destination}</span>
                <span className="text-slate-400">metric {r.metric}</span>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="vpn-card">
        <h3 className="font-semibold text-white mb-3">Mullvad Routes</h3>
        {status.routing.mullvadRoutes.length === 0 ? (
          <p className="text-sm text-slate-400">No Mullvad routes</p>
        ) : (
          <div className="space-y-1">
            {status.routing.mullvadRoutes.map((r, i) => (
              <div key={i} className="flex items-center justify-between p-2 bg-slate-700/30 rounded text-sm">
                <span className="text-orange-400">{r.destination}</span>
                <span className="text-slate-400">metric {r.metric}</span>
              </div>
            ))}
          </div>
        )}
      </div>
      {status.routing.conflicts.length > 0 && (
        <div className="vpn-card border-yellow-500/50">
          <h3 className="font-semibold text-yellow-400 mb-3">Conflicts</h3>
          <div className="space-y-2">
            {status.routing.conflicts.map((c, i) => (
              <div key={i} className="p-2 bg-yellow-500/10 rounded text-sm">
                <p className="text-yellow-300">{c.description}</p>
                <p className="text-xs text-slate-400 mt-1">{c.interfaces.join(', ')}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

const DNSPanel: React.FC = () => {
  const status = useVPNStore((s) => s.status);
  return (
    <div className="space-y-6">
      <h2 className="text-xl font-bold text-white">DNS</h2>
      <div className="vpn-card">
        <h3 className="font-semibold text-white mb-3">NRPT Rules</h3>
        {status.dns.nrptRules.length === 0 ? (
          <p className="text-sm text-slate-400">No NRPT rules configured</p>
        ) : (
          <div className="space-y-2">
            {status.dns.nrptRules.map((rule, i) => (
              <div key={i} className="p-3 bg-slate-700/30 rounded-lg text-sm">
                <div className="flex justify-between">
                  <span className="text-white font-mono">{rule.namespace}</span>
                  <span className="text-slate-400">{rule.dnsServers.join(', ')}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="vpn-card">
        <h3 className="font-semibold text-white mb-3">DNS Servers</h3>
        <div className="grid grid-cols-3 gap-4 text-sm">
          <div>
            <p className="text-cyan-400 mb-2">Tailscale</p>
            {status.dns.tailscaleDNS.map((s, i) => <p key={i} className="text-slate-200">{s.ip}</p>)}
            {status.dns.tailscaleDNS.length === 0 && <p className="text-slate-400">—</p>}
          </div>
          <div>
            <p className="text-orange-400 mb-2">Mullvad</p>
            {status.dns.mullvadDNS.map((s, i) => <p key={i} className="text-slate-200">{s.ip}</p>)}
            {status.dns.mullvadDNS.length === 0 && <p className="text-slate-400">—</p>}
          </div>
          <div>
            <p className="text-slate-400 mb-2">System</p>
            {status.dns.systemDNS.map((s, i) => <p key={i} className="text-slate-200">{s.ip}</p>)}
            {status.dns.systemDNS.length === 0 && <p className="text-slate-400">—</p>}
          </div>
        </div>
      </div>
    </div>
  );
};

const HealthPanel: React.FC = () => {
  const [health, setHealth] = useState<HealthCheckResult | null>(null);
  const [checking, setChecking] = useState(false);

  const runCheck = async () => {
    setChecking(true);
    try {
      const result = await window.__TAURI__.invoke<HealthCheckResult>('run_health_check');
      setHealth(result);
    } catch (e) {
      console.error('Health check failed:', e);
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-xl font-bold text-white">Health</h2>
        <button onClick={runCheck} disabled={checking} className="btn-primary">
          {checking ? 'Checking...' : 'Run Health Check'}
        </button>
      </div>
      {health && (
        <div className="vpn-card">
          <div className="flex items-center gap-2 mb-4">
            <span className={`w-3 h-3 rounded-full ${health.healthy ? 'bg-green-400' : 'bg-red-400'}`} />
            <span className="font-semibold text-white">{health.healthy ? 'All systems operational' : 'Issues detected'}</span>
          </div>
          <div className="space-y-2">
            {health.checks.map((check, i) => (
              <div key={i} className="flex items-center justify-between p-3 bg-slate-700/30 rounded-lg">
                <div className="flex items-center gap-3">
                  <span className={`w-2 h-2 rounded-full ${check.status === 'pass' ? 'bg-green-400' : check.status === 'warn' ? 'bg-yellow-400' : 'bg-red-400'}`} />
                  <span className="text-sm text-white">{check.name}</span>
                </div>
                <span className="text-xs text-slate-400">{check.message}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

const SettingsPanel: React.FC = () => {
  const config = useVPNStore((s) => s.config);
  const saveConfig = useVPNStore((s) => s.saveConfig);
  const [localConfig, setLocalConfig] = useState(config);

  const handleSave = async () => {
    useVPNStore.setState({ config: localConfig });
    await saveConfig();
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-xl font-bold text-white">Settings</h2>
        <button onClick={handleSave} className="btn-primary">Save Changes</button>
      </div>
      <div className="vpn-card space-y-4">
        <h3 className="font-semibold text-white">Routing</h3>
        <Toggle enabled={localConfig.routing.enablePolicyRouting} onChange={(v) => setLocalConfig({ ...localConfig, routing: { ...localConfig.routing, enablePolicyRouting: v } })} label="Enable Policy Routing" />
        <div className="grid grid-cols-3 gap-4">
          <div>
            <label className="text-xs text-slate-400">Tailscale Metric</label>
            <input type="number" value={localConfig.routing.tailscaleMetric} onChange={(e) => setLocalConfig({ ...localConfig, routing: { ...localConfig.routing, tailscaleMetric: Number(e.target.value) } })} className="input-field mt-1" />
          </div>
          <div>
            <label className="text-xs text-slate-400">Mullvad Metric</label>
            <input type="number" value={localConfig.routing.mullvadMetric} onChange={(e) => setLocalConfig({ ...localConfig, routing: { ...localConfig.routing, mullvadMetric: Number(e.target.value) } })} className="input-field mt-1" />
          </div>
          <div>
            <label className="text-xs text-slate-400">Physical Metric</label>
            <input type="number" value={localConfig.routing.physicalMetric} onChange={(e) => setLocalConfig({ ...localConfig, routing: { ...localConfig.routing, physicalMetric: Number(e.target.value) } })} className="input-field mt-1" />
          </div>
        </div>
      </div>
      <div className="vpn-card space-y-4">
        <h3 className="font-semibold text-white">DNS</h3>
        <Toggle enabled={localConfig.dns.enableSplitDNS} onChange={(v) => setLocalConfig({ ...localConfig, dns: { ...localConfig.dns, enableSplitDNS: v } })} label="Enable Split DNS" />
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="text-xs text-slate-400">Tailscale DNS Priority</label>
            <input type="number" value={localConfig.dns.tailscaleDNSPriority} onChange={(e) => setLocalConfig({ ...localConfig, dns: { ...localConfig.dns, tailscaleDNSPriority: Number(e.target.value) } })} className="input-field mt-1" />
          </div>
          <div>
            <label className="text-xs text-slate-400">Mullvad DNS Priority</label>
            <input type="number" value={localConfig.dns.mullvadDNSPriority} onChange={(e) => setLocalConfig({ ...localConfig, dns: { ...localConfig.dns, mullvadDNSPriority: Number(e.target.value) } })} className="input-field mt-1" />
          </div>
        </div>
      </div>
      <div className="vpn-card space-y-4">
        <h3 className="font-semibold text-white">UI</h3>
        <Toggle enabled={localConfig.ui.closeToTray} onChange={(v) => setLocalConfig({ ...localConfig, ui: { ...localConfig.ui, closeToTray: v } })} label="Close to Tray" />
        <Toggle enabled={localConfig.ui.minimizeToTray} onChange={(v) => setLocalConfig({ ...localConfig, ui: { ...localConfig.ui, minimizeToTray: v } })} label="Minimize to Tray" />
        <Toggle enabled={localConfig.ui.startMinimized} onChange={(v) => setLocalConfig({ ...localConfig, ui: { ...localConfig.ui, startMinimized: v } })} label="Start Minimized" />
        <Toggle enabled={localConfig.ui.showNotifications} onChange={(v) => setLocalConfig({ ...localConfig, ui: { ...localConfig.ui, showNotifications: v } })} label="Show Notifications" />
      </div>
    </div>
  );
};

const LogsPanel: React.FC = () => {
  const [logs, setLogs] = useState('');
  const [loading, setLoading] = useState(false);

  const loadLogs = async () => {
    setLoading(true);
    try {
      const content = await window.__TAURI__.invoke<string>('get_logs', {});
      setLogs(content || 'No logs available');
    } catch (e) {
      setLogs('Failed to load logs');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-xl font-bold text-white">Logs</h2>
        <button onClick={loadLogs} disabled={loading} className="btn-primary">
          {loading ? 'Loading...' : 'Refresh Logs'}
        </button>
      </div>
      <div className="vpn-card">
        <pre className="text-xs text-slate-300 font-mono whitespace-pre-wrap max-h-[600px] overflow-y-auto">
          {logs || 'Click "Refresh Logs" to load'}
        </pre>
      </div>
    </div>
  );
};

export default function App() {
  const { activeTab, setActiveTab } = useUIStore();
  const setStatus = useVPNStore((s) => s.setStatus);

  useEffect(() => {
    const loadInitial = async () => {
      try {
        const status = await window.__TAURI__.invoke<UnifiedVPNStatus>('get_status');
        setStatus(status);
      } catch (e) {
        console.error('Failed to load initial status:', e);
      }
    };
    loadInitial();

    const interval = setInterval(loadInitial, 5000);
    return () => clearInterval(interval);
  }, []);

  const renderPanel = () => {
    switch (activeTab) {
      case 'overview': return <Overview />;
      case 'tailscale': return <TailscalePanel />;
      case 'mullvad': return <MullvadPanel />;
      case 'routing': return <RoutingPanel />;
      case 'dns': return <DNSPanel />;
      case 'health': return <HealthPanel />;
      case 'settings': return <SettingsPanel />;
      case 'logs': return <LogsPanel />;
      default: return <Overview />;
    }
  };

  return (
    <div className="flex h-screen bg-slate-900">
      <Sidebar activeTab={activeTab} onTabChange={setActiveTab} />
      <main className="flex-1 overflow-y-auto p-6">
        {renderPanel()}
      </main>
    </div>
  );
}
