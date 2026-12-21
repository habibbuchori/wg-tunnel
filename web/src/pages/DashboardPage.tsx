import { useState } from 'react';
import {
  Activity,
  ArrowDownUp,
  Cable,
  Check,
  Copy,
  Plus,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { ConnectionProbeModal } from '../components/ConnectionProbeModal';
import { LiveTrafficChart } from '../components/LiveTrafficChart';
import { TopologyMap } from '../components/TopologyMap';
import {
  evaluateTunnelDiagnosis,
  formatRelativeTime,
  formatRttMs,
} from '../generators/connectionStatus';
import { formatBitrateOrBps, formatBytes } from '../generators/networkUtils';
import { generateVPSFirewallCommands } from '../generators/wireguardConf';
import type { NodeItem, TunnelItem } from '../types/vault';
import type { NavTab } from '../components/Layout';

interface DashboardPageProps {
  onNavigate: (tab: NavTab) => void;
  onExportNode: (node: NodeItem) => void;
}

export function DashboardPage({ onNavigate, onExportNode }: DashboardPageProps) {
  const {
    vault,
    relays,
    liveRates,
    trafficHistory,
    trafficEvents,
    clearTrafficEvents,
    refreshRelays,
    portRange,
    status,
  } = useApp();
  const [showFw, setShowFw] = useState(false);
  const [copiedFw, setCopiedFw] = useState(false);
  const [probingTunnel, setProbingTunnel] = useState<TunnelItem | null>(null);

  if (!vault) return null;

  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const relayMap = new Map(relays.map((r) => [r.id, r]));
  const tunnelByRelayId = new Map(vault.tunnels.map((t) => [t.relayId, t]));

  const hubsCount = vault.nodes.filter((n) => n.role === 'hub').length;
  const branchCount = vault.nodes.filter((n) => n.role === 'branch').length;
  const clientCount = vault.nodes.filter((n) => n.role === 'client').length;

  let activeBoth = 0;
  let totalTrafficBytes = 0;
  let totalPackets = 0;
  let currentTotalBps = 0;

  for (const t of vault.tunnels) {
    const r = relayMap.get(t.relayId);
    const rate = liveRates[t.relayId];
    if (rate) {
      currentTotalBps += rate.totalBps;
    }
    if (!r) continue;
    if (r.enabled && r.stats.diagnosis === 'CONNECTED_E2EE') {
      activeBoth++;
    }
    totalTrafficBytes += r.stats.sideARxBytes + r.stats.sideBRxBytes;
    totalPackets += r.stats.sideAPackets + r.stats.sideBPackets;
  }

  const fwScript = generateVPSFirewallCommands(portRange.min, portRange.max, 8443);

  const formatClock = (iso: string) => {
    try {
      return new Date(iso).toLocaleTimeString('id-ID', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return iso.slice(11, 19);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Dashboard & Topologi Jaringan</h2>
          <p className="text-sm text-slate-400">
            Pantau animasi aliran trafik terenkripsi, kecepatan live (B/s), dan total byte tercatat per koneksi secara real-time.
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
            <span className="text-xs font-medium text-slate-400">Tunnel Aktif (E2EE)</span>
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
            <span className="text-xs font-medium text-slate-400">Trafik Terenkripsi Tercatat</span>
            <Activity className={`w-4 h-4 ${currentTotalBps > 0 ? 'text-emerald-400 animate-pulse' : 'text-indigo-400'}`} />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-100">{formatBytes(totalTrafficBytes)}</span>
            <span
              className={`text-xs font-mono px-1.5 py-0.5 rounded ${
                currentTotalBps > 0
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                  : 'text-slate-500'
              }`}
            >
              {formatBitrateOrBps(currentTotalBps)}
            </span>
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {totalPackets.toLocaleString('id-ID')} paket WG (tercatat di RAM sejak VPS aktif)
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

      {/* Animated Topology Map */}
      <TopologyMap
        nodes={vault.nodes}
        tunnels={vault.tunnels}
        relays={relays}
        liveRates={liveRates}
        vpsPublicHost={vault.settings.vpsPublicHost}
        onSelectNode={onExportNode}
      />

      {/* Live Throughput Chart + Per-Tunnel Recorded Bytes + Live Activity Feed */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 space-y-5">
          <LiveTrafficChart
            history={trafficHistory}
            currentBps={currentTotalBps}
            totalBytes={totalTrafficBytes}
          />

          {/* Per-Tunnel Recorded Bytes Table */}
          <div className="bg-slate-900/70 border border-slate-800 rounded-2xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ArrowDownUp className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  Trafik & Byte Tercatat per Koneksi
                </h3>
              </div>
              <span className="text-[11px] text-slate-500 font-mono">
                Update otomatis tiap 2 detik
              </span>
            </div>

            {vault.tunnels.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                Belum ada tunnel aktif. Buat tunnel terlebih dahulu untuk melihat catatan byte koneksi.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-900 text-[11px] uppercase text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="px-4 py-2.5">Koneksi & Status</th>
                      <th className="px-4 py-2.5">Kecepatan Live</th>
                      <th className="px-4 py-2.5">Tercatat (A→B / B→A)</th>
                      <th className="px-4 py-2.5">Total & Paket</th>
                      <th className="px-4 py-2.5 text-right">Cek</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {vault.tunnels.map((tun) => {
                      const nA = nodeMap.get(tun.nodeAId);
                      const nB = nodeMap.get(tun.nodeBId);
                      const rel = relayMap.get(tun.relayId);
                      const rate = liveRates[tun.relayId];
                      const stats = rel?.stats;
                      const isRunning = Boolean(tun.enabled && rel?.enabled);
                      const diag = evaluateTunnelDiagnosis(tun, stats, nA, nB, isRunning);
                      const rtt = formatRttMs(stats?.handshakeRttMs);
                      const bytesA = stats?.sideARxBytes ?? 0;
                      const bytesB = stats?.sideBRxBytes ?? 0;
                      const total = bytesA + bytesB;
                      const pkts = (stats?.sideAPackets ?? 0) + (stats?.sideBPackets ?? 0);
                      const speedPct = rate && rate.totalBps > 0
                        ? Math.min(100, Math.max(12, Math.log10(rate.totalBps + 10) * 18))
                        : 0;

                      return (
                        <tr key={tun.id} className="hover:bg-slate-800/30">
                          <td className="px-4 py-3">
                            <div className="font-semibold text-slate-100">
                              {nA?.name ?? 'A'} ↔ {nB?.name ?? 'B'}
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5 mt-1">
                              <span
                                className={`inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full border font-semibold ${
                                  diag.severity === 'ok'
                                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                                    : diag.severity === 'warn'
                                    ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                                    : diag.severity === 'error'
                                    ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                                    : 'bg-slate-800 text-slate-400 border-slate-700'
                                }`}
                              >
                                {diag.badgeLabel}
                              </span>
                              {rtt && <span className="text-[10px] font-mono text-slate-400">RTT {rtt}</span>}
                              {stats?.lastHandshakeAt && (
                                <span className="text-[10px] text-slate-500">
                                  HS {formatRelativeTime(stats.lastHandshakeAt)}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono">
                            <div className={rate && rate.totalBps > 0 ? 'text-emerald-300 font-semibold' : 'text-slate-500'}>
                              {formatBitrateOrBps(rate?.totalBps ?? 0)}
                            </div>
                            <div className="w-24 h-1.5 rounded-full bg-slate-800 mt-1.5 overflow-hidden">
                              <div
                                className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-cyan-400 transition-all duration-500"
                                style={{ width: `${speedPct}%` }}
                              />
                            </div>
                            <div className="text-[10px] text-slate-500 mt-1">
                              ↑{formatBitrateOrBps(rate?.aToBBps ?? 0)} · ↓{formatBitrateOrBps(rate?.bToABps ?? 0)}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-300">
                            <div>
                              <span className="text-emerald-400">A→B:</span> {formatBytes(bytesA)}
                            </div>
                            <div className="mt-0.5">
                              <span className="text-sky-400">B→A:</span> {formatBytes(bytesB)}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono">
                            <div className="font-semibold text-cyan-300">{formatBytes(total)}</div>
                            <div className="text-[10px] text-slate-500 mt-0.5">
                              {pkts.toLocaleString('id-ID')} pkt
                            </div>
                          </td>
                          <td className="px-4 py-3 text-right">
                            <button
                              type="button"
                              onClick={() => setProbingTunnel(tun)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 cursor-pointer"
                            >
                              <Activity className="w-3 h-3" />
                              Cek
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Live Recorded Connection & Traffic Activity Feed */}
        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl flex flex-col overflow-hidden max-h-[500px]">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">Catatan Aktivitas Trafik</h3>
              <p className="text-[11px] text-slate-400">Log byte & handshake real-time di RAM browser</p>
            </div>
            {trafficEvents.length > 0 && (
              <button
                type="button"
                onClick={clearTrafficEvents}
                title="Bersihkan catatan log sesi ini"
                className="p-1.5 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-slate-800/60">
            {trafficEvents.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500 leading-relaxed">
                Menunggu aktivitas trafik...
                <br />
                Saat ada paket WireGuard atau handshake baru lewat VPS, jumlah byte dan waktunya akan tercatat otomatis di sini.
              </div>
            ) : (
              trafficEvents.map((ev) => {
                const tun = tunnelByRelayId.get(ev.relayId);
                const label = tun
                  ? `${nodeMap.get(tun.nodeAId)?.name ?? 'A'} ↔ ${nodeMap.get(tun.nodeBId)?.name ?? 'B'}`
                  : `Relay ${ev.relayId.slice(0, 8)}`;

                return (
                  <div key={ev.id} className="px-4 py-2.5 text-xs hover:bg-slate-800/30">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-200 truncate">{label}</span>
                      <span className="font-mono text-[10px] text-slate-500 shrink-0">
                        {formatClock(ev.timeIso)}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px]">
                      {ev.kind === 'connected' ? (
                        <span className="text-emerald-400 font-semibold">
                          ● Terhubung E2EE{ev.rttMs !== undefined ? ` (${formatRttMs(ev.rttMs)})` : ''}
                        </span>
                      ) : ev.kind === 'handshake' ? (
                        <span className="text-cyan-300 font-semibold">
                          ✦ Handshake OK{ev.rttMs !== undefined ? ` · ${formatRttMs(ev.rttMs)}` : ''}
                        </span>
                      ) : (
                        <span className="text-emerald-300">
                          +{formatBytes(ev.deltaBytes)} ({ev.deltaPackets} pkt)
                        </span>
                      )}
                      <span className="text-slate-400">Total {formatBytes(ev.totalBytes)}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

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

      {probingTunnel && (
        <ConnectionProbeModal
          tunnels={[probingTunnel]}
          initialTunnelId={probingTunnel.id}
          vault={vault}
          relays={relays}
          onClose={() => setProbingTunnel(null)}
          onRefreshRelays={refreshRelays}
        />
      )}
    </div>
  );
}
