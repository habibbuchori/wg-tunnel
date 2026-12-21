import { useState } from 'react';
import {
  Activity,
  Cable,
  Check,
  Copy,
  Plus,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { TopologyMap } from '../components/TopologyMap';
import { formatBytes } from '../generators/networkUtils';
import { generateVPSFirewallCommands } from '../generators/wireguardConf';
import type { NodeItem } from '../types/vault';
import type { NavTab } from '../components/Layout';

interface DashboardPageProps {
  onNavigate: (tab: NavTab) => void;
  onExportNode: (node: NodeItem) => void;
}

export function DashboardPage({ onNavigate, onExportNode }: DashboardPageProps) {
  const { vault, relays, portRange, status } = useApp();
  const [showFw, setShowFw] = useState(false);
  const [copiedFw, setCopiedFw] = useState(false);

  if (!vault) return null;

  const relayMap = new Map(relays.map((r) => [r.id, r]));
  const hubsCount = vault.nodes.filter((n) => n.role === 'hub').length;
  const branchCount = vault.nodes.filter((n) => n.role === 'branch').length;
  const clientCount = vault.nodes.filter((n) => n.role === 'client').length;

  let activeBoth = 0;
  let totalTrafficBytes = 0;
  for (const t of vault.tunnels) {
    const r = relayMap.get(t.relayId);
    if (!r) continue;
    if (r.enabled && r.stats.sideAConnected && r.stats.sideBConnected) {
      activeBoth++;
    }
    totalTrafficBytes += r.stats.sideARxBytes + r.stats.sideBRxBytes;
  }

  const fwScript = generateVPSFirewallCommands(portRange.min, portRange.max, 8443);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Dashboard & Topologi Jaringan</h2>
          <p className="text-sm text-slate-400">
            Ringkasan node MikroTik, server pusat, client, dan trafik terenkripsi Blind UDP Relay.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => onNavigate('nodes')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 cursor-pointer"
          >
            <Plus className="w-4 h-4 text-emerald-400" />
            Kelola Nodes
          </button>
          <button
            onClick={() => onNavigate('tunnels')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
          >
            <Cable className="w-4 h-4" />
            Buat Tunnel Relay
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Total Nodes</span>
            <Server className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{vault.nodes.length}</div>
          <div className="mt-1 text-xs text-slate-500">
            {hubsCount} Pusat · {branchCount} Cabang · {clientCount} Client
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Tunnel Aktif (2 Sisi)</span>
            <Cable className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-400">
            {activeBoth} <span className="text-sm font-normal text-slate-500">/ {vault.tunnels.length}</span>
          </div>
          <div className="mt-1 text-xs text-slate-500">
            UDP Port Pool: {portRange.min}–{portRange.max}
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Trafik Terenkripsi Relayed</span>
            <Activity className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{formatBytes(totalTrafficBytes)}</div>
          <div className="mt-1 text-xs text-slate-500">
            Statistik RAM sementara (tidak disimpan ke disk)
          </div>
        </div>

        <div className="bg-slate-900/70 border border-emerald-500/25 rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-emerald-300">Status Zero-Knowledge</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-lg font-bold text-emerald-300">VPS 100% Blind</div>
          <div className="mt-1 text-xs text-slate-400">
            0 WG Keys di VPS · TLS 1.3 · {status?.security.blockLocalhost ? 'Localhost Blocked' : 'Dev Mode'}
          </div>
        </div>
      </div>

      {/* Topology Map */}
      <TopologyMap
        nodes={vault.nodes}
        tunnels={vault.tunnels}
        relays={relays}
        vpsPublicHost={vault.settings.vpsPublicHost}
        onSelectNode={onExportNode}
      />

      {/* VPS Firewall Helper */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-100">Firewall VPS Publik (UFW / iptables)</h3>
              <p className="text-xs text-slate-400">
                Buka port HTTPS panel dan rentang UDP Blind Relay pada VPS publik Anda.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShowFw((v) => !v)}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
          >
            {showFw ? 'Sembunyikan' : 'Tampilkan Perintah'}
          </button>
        </div>

        {showFw && (
          <div className="mt-3 relative">
            <pre className="p-4 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto">
              {fwScript}
            </pre>
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(fwScript);
                setCopiedFw(true);
                window.setTimeout(() => setCopiedFw(false), 2000);
              }}
              className="absolute top-2.5 right-2.5 inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
            >
              {copiedFw ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedFw ? 'Copied' : 'Copy'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
