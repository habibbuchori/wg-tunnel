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
  onOpenMonitoring?: (nodeId?: string) => void;
}

export function DashboardPage({ onNavigate, onExportNode, onOpenMonitoring }: DashboardPageProps) {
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
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100">Dashboard</h2>
          <p className="text-sm text-zinc-400 mt-0.5">
            Ringkasan topologi WireGuard, aliran trafik real-time, dan total byte tercatat.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => (onOpenMonitoring ? onOpenMonitoring() : onNavigate('monitoring'))}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
          >
            <Activity className="w-3.5 h-3.5 text-sky-400" />
            Monitoring Node
          </button>
          <button
            onClick={() => onNavigate('nodes')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-zinc-400" />
            Kelola Nodes
          </button>
          <button
            onClick={() => onNavigate('tunnels')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer"
          >
            <Cable className="w-3.5 h-3.5" />
            Buat Tunnel
          </button>
        </div>
      </div>

      {/* Calm Minimal KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Total Nodes</span>
            <Server className="w-4 h-4 text-zinc-500" />
          </div>
          <div className="mt-2 text-2xl font-semibold text-zinc-100 tabular-nums">{vault.nodes.length}</div>
          <div className="mt-1 text-xs text-zinc-500">
            {hubsCount} Pusat · {branchCount} Cabang · {clientCount} Client
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Tunnel Aktif (E2EE)</span>
            <Cable className="w-4 h-4 text-zinc-500" />
          </div>
          <div className="mt-2 text-2xl font-semibold text-zinc-100 tabular-nums">
            <span className={activeBoth > 0 ? 'text-emerald-400' : 'text-zinc-100'}>{activeBoth}</span>
            <span className="text-sm font-normal text-zinc-500"> / {vault.tunnels.length}</span>
          </div>
          <div className="mt-1 text-xs text-zinc-500 font-mono">
            UDP {portRange.min}–{portRange.max}
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Trafik Tercatat</span>
            <Activity className={`w-4 h-4 ${currentTotalBps > 0 ? 'text-emerald-400' : 'text-zinc-500'}`} />
          </div>
          <div className="mt-2 flex items-baseline gap-2 tabular-nums">
            <span className="text-2xl font-semibold text-zinc-100">{formatBytes(totalTrafficBytes)}</span>
            <span
              className={`text-xs font-mono ${
                currentTotalBps > 0 ? 'text-emerald-400' : 'text-zinc-500'
              }`}
            >
              {formatBitrateOrBps(currentTotalBps)}
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500 tabular-nums">
            {totalPackets.toLocaleString('id-ID')} paket WG (sejak VPS aktif)
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Zero-Knowledge VPS</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-lg font-semibold text-zinc-100">Blind UDP Relay</div>
          <div className="mt-1 text-xs text-zinc-500">
            0 WG Keys · TLS 1.3 · {status?.security.blockLocalhost ? 'Anti-Localhost' : 'Dev Mode'}
          </div>
        </div>
      </div>

      {/* Wide Animated Topology Map */}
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

          <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-zinc-800/80 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ArrowDownUp className="w-4 h-4 text-zinc-400" />
                <h3 className="text-sm font-medium text-zinc-100">
                  Trafik & Byte Tercatat per Koneksi
                </h3>
              </div>
              <span className="text-[11px] text-zinc-500 font-mono">Polling 2 dtk</span>
            </div>

            {vault.tunnels.length === 0 ? (
              <div className="p-8 text-center text-xs text-zinc-500">
                Belum ada tunnel aktif. Buat tunnel terlebih dahulu untuk melihat catatan byte koneksi.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-zinc-900/80 text-[11px] text-zinc-500 border-b border-zinc-800/80">
                    <tr>
                      <th className="px-5 py-2.5 font-medium">Koneksi & Status</th>
                      <th className="px-4 py-2.5 font-medium">Kecepatan Live</th>
                      <th className="px-4 py-2.5 font-medium">Arah (A→B / B→A)</th>
                      <th className="px-4 py-2.5 font-medium">Total & Paket</th>
                      <th className="px-5 py-2.5 text-right font-medium">Aksi</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60 tabular-nums">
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
                        <tr key={tun.id} className="hover:bg-zinc-800/25 transition-colors">
                          <td className="px-5 py-3">
                            <div className="font-medium text-zinc-100">
                              {nA?.name ?? 'A'} ↔ {nB?.name ?? 'B'}
                            </div>
                            <div className="flex flex-wrap items-center gap-2 mt-1">
                              <span
                                className={`inline-flex items-center gap-1.5 text-[10px] font-medium ${
                                  diag.severity === 'ok'
                                    ? 'text-emerald-400'
                                    : diag.severity === 'warn'
                                    ? 'text-amber-400'
                                    : diag.severity === 'error'
                                    ? 'text-rose-400'
                                    : 'text-zinc-500'
                                }`}
                              >
                                <span
                                  className={`w-1.5 h-1.5 rounded-full ${
                                    diag.severity === 'ok'
                                      ? 'bg-emerald-400'
                                      : diag.severity === 'warn'
                                      ? 'bg-amber-400'
                                      : diag.severity === 'error'
                                      ? 'bg-rose-400'
                                      : 'bg-zinc-600'
                                  }`}
                                />
                                {diag.badgeLabel}
                              </span>
                              {rtt && <span className="text-[10px] font-mono text-zinc-500">{rtt}</span>}
                              {stats?.lastHandshakeAt && (
                                <span className="text-[10px] text-zinc-500">
                                  HS {formatRelativeTime(stats.lastHandshakeAt)}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono">
                            <div className={rate && rate.totalBps > 0 ? 'text-emerald-400 font-medium' : 'text-zinc-500'}>
                              {formatBitrateOrBps(rate?.totalBps ?? 0)}
                            </div>
                            <div className="w-24 h-1 rounded-full bg-zinc-800 mt-1.5 overflow-hidden">
                              <div
                                className="h-full rounded-full bg-emerald-400 transition-all duration-500"
                                style={{ width: `${speedPct}%` }}
                              />
                            </div>
                            <div className="text-[10px] text-zinc-500 mt-1">
                              ↑{formatBitrateOrBps(rate?.aToBBps ?? 0)} · ↓{formatBitrateOrBps(rate?.bToABps ?? 0)}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-zinc-300">
                            <div>
                              <span className="text-zinc-500">A→B</span> {formatBytes(bytesA)}
                            </div>
                            <div className="mt-0.5">
                              <span className="text-zinc-500">B→A</span> {formatBytes(bytesB)}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono">
                            <div className="font-medium text-zinc-100">{formatBytes(total)}</div>
                            <div className="text-[10px] text-zinc-500 mt-0.5">
                              {pkts.toLocaleString('id-ID')} pkt
                            </div>
                          </td>
                          <td className="px-5 py-3 text-right">
                            <button
                              type="button"
                              onClick={() => setProbingTunnel(tun)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium bg-zinc-800/80 hover:bg-zinc-800 text-zinc-200 border border-zinc-700/70 transition-colors cursor-pointer"
                            >
                              <Activity className="w-3 h-3 text-emerald-400" />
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
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl flex flex-col overflow-hidden max-h-[500px]">
          <div className="px-4 py-3.5 border-b border-zinc-800/80 flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-medium text-zinc-100">Catatan Aktivitas Trafik</h3>
              <p className="text-[11px] text-zinc-500">Log byte & handshake real-time (RAM lokal)</p>
            </div>
            {trafficEvents.length > 0 && (
              <button
                type="button"
                onClick={clearTrafficEvents}
                title="Bersihkan catatan log sesi ini"
                className="p-1.5 rounded-lg text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-zinc-800/60">
            {trafficEvents.length === 0 ? (
              <div className="p-6 text-center text-xs text-zinc-500 leading-relaxed">
                Menunggu aktivitas trafik...
                <br />
                Saat paket WireGuard atau handshake baru lewat VPS, jumlah byte dan waktunya akan tercatat otomatis di sini.
              </div>
            ) : (
              trafficEvents.map((ev) => {
                const tun = tunnelByRelayId.get(ev.relayId);
                const label = tun
                  ? `${nodeMap.get(tun.nodeAId)?.name ?? 'A'} ↔ ${nodeMap.get(tun.nodeBId)?.name ?? 'B'}`
                  : `Relay ${ev.relayId.slice(0, 8)}`;

                return (
                  <div key={ev.id} className="px-4 py-2.5 text-xs hover:bg-zinc-800/25">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-zinc-200 truncate">{label}</span>
                      <span className="font-mono text-[10px] text-zinc-500 shrink-0 tabular-nums">
                        {formatClock(ev.timeIso)}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] tabular-nums">
                      {ev.kind === 'connected' ? (
                        <span className="text-emerald-400">
                          ● Terhubung{ev.rttMs !== undefined ? ` (${formatRttMs(ev.rttMs)})` : ''}
                        </span>
                      ) : ev.kind === 'handshake' ? (
                        <span className="text-zinc-200">
                          ✦ Handshake OK{ev.rttMs !== undefined ? ` · ${formatRttMs(ev.rttMs)}` : ''}
                        </span>
                      ) : (
                        <span className="text-emerald-400/90">
                          +{formatBytes(ev.deltaBytes)} ({ev.deltaPackets} pkt)
                        </span>
                      )}
                      <span className="text-zinc-500">Total {formatBytes(ev.totalBytes)}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* Quiet Collapsible VPS Firewall Helper */}
      <div className="bg-zinc-900/40 border border-zinc-800/70 rounded-xl p-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Terminal className="w-4 h-4 text-zinc-400" />
            <div>
              <h3 className="text-sm font-medium text-zinc-200">Firewall VPS Publik (UFW / iptables)</h3>
              <p className="text-xs text-zinc-500">
                Perintah buka port HTTPS panel & rentang UDP Blind Relay pada VPS publik.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShowFw((v) => !v)}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 cursor-pointer"
          >
            {showFw ? 'Sembunyikan' : 'Tampilkan'}
          </button>
        </div>

        {showFw && (
          <div className="mt-3 relative min-w-0">
            <pre className="w-full max-w-full p-4 pr-20 rounded-lg bg-zinc-950 border border-zinc-800/80 text-xs font-mono text-zinc-300 overflow-x-auto">
              {fwScript}
            </pre>
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(fwScript);
                setCopiedFw(true);
                window.setTimeout(() => setCopiedFw(false), 2000);
              }}
              className="absolute top-2.5 right-2.5 inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs bg-zinc-800 hover:bg-zinc-700 text-zinc-200 cursor-pointer"
            >
              {copiedFw ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedFw ? 'Tersalin' : 'Copy'}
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
