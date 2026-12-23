import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  Clock,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { ConnectionProbeModal } from '../components/ConnectionProbeModal';
import { NodeQualityChart } from '../components/NodeQualityChart';
import { TrafficFlowsView } from '../components/TrafficFlowsView';
import { useApp } from '../context/AppContext';
import { formatRelativeTime } from '../generators/connectionStatus';
import {
  aggregateMonitoringReport,
  formatDurationCompact,
  formatLossPct,
  type NodeHealthSummary,
  type QualityGrade,
} from '../generators/nodeMonitoring';
import type {
  MonitoringHealthResponse,
  MonitoringRange,
  NodeRole,
  TunnelItem,
} from '../types/vault';

interface MonitoringPageProps {
  initialNodeId?: string | null;
  onClearInitialNode?: () => void;
}

type SortMode = 'worst' | 'uptime_asc' | 'rtt_desc' | 'loss_desc' | 'name_asc';

const RANGE_OPTIONS: Array<{ value: MonitoringRange; label: string }> = [
  { value: '1h', label: '1 Jam' },
  { value: '6h', label: '6 Jam' },
  { value: '24h', label: '24 Jam' },
  { value: '7d', label: '7 Hari' },
];

function formatUnixDateTime(tsSec: number): string {
  if (!tsSec) return '—';
  try {
    return new Date(tsSec * 1000).toLocaleString('id-ID', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return String(tsSec);
  }
}

function qualityBadgeClasses(grade: QualityGrade): string {
  switch (grade) {
    case 'excellent':
      return 'bg-emerald-500/12 text-emerald-300 border-emerald-500/30';
    case 'good':
      return 'bg-teal-500/12 text-teal-300 border-teal-500/30';
    case 'fair':
      return 'bg-amber-500/12 text-amber-300 border-amber-500/30';
    case 'poor':
      return 'bg-rose-500/12 text-rose-300 border-rose-500/30';
    default:
      return 'bg-zinc-800/80 text-zinc-400 border-zinc-700/80';
  }
}

function roleBadgeClasses(role: NodeRole): string {
  if (role === 'hub') return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20';
  if (role === 'branch') return 'bg-sky-500/10 text-sky-300 border-sky-500/20';
  return 'bg-zinc-800 text-zinc-300 border-zinc-700/80';
}

export function MonitoringPage({ initialNodeId, onClearInitialNode }: MonitoringPageProps) {
  const { vault, relays, refreshRelays } = useApp();
  const [viewMode, setViewMode] = useState<'health' | 'flows'>('health');
  const [range, setRange] = useState<MonitoringRange>('24h');
  const [report, setReport] = useState<MonitoringHealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | NodeRole>('all');
  const [sortMode, setSortMode] = useState<SortMode>('worst');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(initialNodeId ?? null);
  const [outageScope, setOutageScope] = useState<'all' | 'selected'>('all');
  const [probeContext, setProbeContext] = useState<{ tunnels: TunnelItem[]; initialId: string } | null>(null);

  useEffect(() => {
    if (initialNodeId) {
      setSelectedNodeId(initialNodeId);
      onClearInitialNode?.();
    }
  }, [initialNodeId, onClearInitialNode]);

  const fetchReport = useCallback(
    async (silent = false) => {
      if (silent) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const res = await apiClient.getMonitoringHealth(range);
        setReport(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Gagal memuat data monitoring VPS.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [range],
  );

  useEffect(() => {
    void fetchReport(false);
    const timer = window.setInterval(() => {
      void fetchReport(true);
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [fetchReport]);

  const aggregate = useMemo(() => {
    if (!vault || !report) return null;
    return aggregateMonitoringReport(vault, report);
  }, [vault, report]);

  const sortedFilteredNodes = useMemo(() => {
    if (!aggregate) return [];
    const q = search.trim().toLowerCase();
    const list = aggregate.nodes.filter((item) => {
      if (roleFilter !== 'all' && item.node.role !== roleFilter) return false;
      if (!q) return true;
      return (
        item.node.name.toLowerCase().includes(q) ||
        item.node.tunnelIp.includes(q) ||
        item.node.notes.toLowerCase().includes(q)
      );
    });

    const compare = (a: NodeHealthSummary, b: NodeHealthSummary): number => {
      switch (sortMode) {
        case 'uptime_asc': {
          const ua = a.uptimePct ?? 999;
          const ub = b.uptimePct ?? 999;
          if (ua !== ub) return ua - ub;
          return b.outageCount - a.outageCount;
        }
        case 'rtt_desc': {
          const ra = a.avgRttMs ?? -1;
          const rb = b.avgRttMs ?? -1;
          return rb - ra;
        }
        case 'loss_desc': {
          const la = a.lossPct ?? -1;
          const lb = b.lossPct ?? -1;
          return lb - la;
        }
        case 'name_asc':
          return a.node.name.localeCompare(b.node.name);
        case 'worst':
        default: {
          // Currently offline (previously seen) always at top
          const offA = a.state === 'offline' ? 1 : 0;
          const offB = b.state === 'offline' ? 1 : 0;
          if (offA !== offB) return offB - offA;
          // Higher outage count first
          if (a.outageCount !== b.outageCount) return b.outageCount - a.outageCount;
          // Lower quality score first (unknown placed after observed)
          const qa = a.quality.score ?? 101;
          const qb = b.quality.score ?? 101;
          if (qa !== qb) return qa - qb;
          // Lower uptime first
          const ua = a.uptimePct ?? 101;
          const ub = b.uptimePct ?? 101;
          if (ua !== ub) return ua - ub;
          return a.node.name.localeCompare(b.node.name);
        }
      }
    };

    return [...list].sort(compare);
  }, [aggregate, search, roleFilter, sortMode]);

  const activeNode: NodeHealthSummary | null = useMemo(() => {
    if (!aggregate || aggregate.nodes.length === 0) return null;
    if (selectedNodeId) {
      const found = aggregate.nodes.find((n) => n.node.id === selectedNodeId);
      if (found) return found;
    }
    return sortedFilteredNodes[0] ?? aggregate.nodes[0] ?? null;
  }, [aggregate, selectedNodeId, sortedFilteredNodes]);

  if (!vault) return null;

  const visibleOutages =
    outageScope === 'selected' && activeNode
      ? activeNode.outages
      : aggregate?.allOutages ?? [];

  const rangeLabel = RANGE_OPTIONS.find((o) => o.value === range)?.label ?? '24 Jam';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100">
            Monitoring Koneksi Node
          </h2>
          <p className="text-sm text-zinc-400 mt-0.5">
            Kualitas jaringan setiap node ke VPS (latensi, jitter, packet loss) &amp; riwayat down 24/7 secara Zero-Knowledge.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-1 rounded-lg bg-zinc-900 border border-zinc-800/90">
            <button
              type="button"
              onClick={() => setViewMode('health')}
              className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                viewMode === 'health'
                  ? 'bg-zinc-800 text-emerald-300'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Kualitas &amp; Uptime Node
            </button>
            <button
              type="button"
              onClick={() => setViewMode('flows')}
              className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                viewMode === 'flows'
                  ? 'bg-zinc-800 text-sky-300'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Traffic Flows (IP &amp; Port)
            </button>
          </div>

          {viewMode === 'health' && (
            <>
              <div className="inline-flex p-1 rounded-lg bg-zinc-900 border border-zinc-800/90">
                {RANGE_OPTIONS.map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setRange(opt.value)}
                    className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                      range === opt.value
                        ? 'bg-zinc-800 text-zinc-100'
                        : 'text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                disabled={loading || refreshing}
                onClick={() => void fetchReport(true)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-zinc-400 ${refreshing || loading ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            </>
          )}
        </div>
      </div>

      {viewMode === 'flows' ? (
        <TrafficFlowsView vault={vault} />
      ) : (
      <>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/25 text-sm text-rose-300">
          {error}
        </div>
      )}

      {/* Top 4 KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Node Online ke VPS</span>
            <Server className="w-4 h-4 text-zinc-500" />
          </div>
          <div className="mt-2 text-2xl font-semibold text-zinc-100 tabular-nums">
            <span className={(aggregate?.summary.onlineCount ?? 0) > 0 ? 'text-emerald-400' : 'text-zinc-100'}>
              {aggregate?.summary.onlineCount ?? 0}
            </span>
            <span className="text-sm font-normal text-zinc-500">
              {' '}/ {aggregate?.summary.totalNodes ?? vault.nodes.length}
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            {(aggregate?.summary.offlineCount ?? 0) > 0 ? (
              <span className="text-rose-400 font-medium">
                {aggregate?.summary.offlineCount} node sedang down
              </span>
            ) : (
              <span>{aggregate?.summary.observedCount ?? 0} node terpantau aktif</span>
            )}
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Rata-rata Uptime ({rangeLabel})</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400/80" />
          </div>
          <div className="mt-2 text-2xl font-semibold text-zinc-100 tabular-nums">
            {aggregate?.summary.avgUptimePct !== null && aggregate?.summary.avgUptimePct !== undefined
              ? `${aggregate.summary.avgUptimePct.toFixed(1)}%`
              : '—'}
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            Batas deteksi down: {report?.onlineThresholdSec ?? 90} dtk tanpa paket
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Kejadian Down ({rangeLabel})</span>
            {(aggregate?.summary.totalOutages ?? 0) > 0 ? (
              <AlertTriangle className="w-4 h-4 text-rose-400" />
            ) : (
              <WifiOff className="w-4 h-4 text-zinc-500" />
            )}
          </div>
          <div className="mt-2 text-2xl font-semibold tabular-nums">
            <span className={(aggregate?.summary.totalOutages ?? 0) > 0 ? 'text-rose-400' : 'text-zinc-100'}>
              {aggregate?.summary.totalOutages ?? 0}x
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500 truncate">
            {aggregate?.summary.worstNode ? (
              <span>
                Perlu perhatian:{' '}
                <button
                  type="button"
                  onClick={() => setSelectedNodeId(aggregate.summary.worstNode!.node.id)}
                  className="text-amber-300 hover:underline font-medium cursor-pointer"
                >
                  {aggregate.summary.worstNode.node.name}
                </button>
                {aggregate.summary.worstNode.outageCount > 0
                  ? ` (${aggregate.summary.worstNode.outageCount}x)`
                  : ' (offline)'}
              </span>
            ) : (
              <span>Semua node terpantau stabil</span>
            )}
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Rata-rata Latensi &amp; Loss</span>
            <Activity className="w-4 h-4 text-sky-400/80" />
          </div>
          <div className="mt-2 flex items-baseline gap-2 tabular-nums">
            <span className="text-2xl font-semibold text-zinc-100">
              {aggregate?.summary.avgRttMs !== null && aggregate?.summary.avgRttMs !== undefined
                ? `${aggregate.summary.avgRttMs.toFixed(1)} ms`
                : '—'}
            </span>
            <span className="text-xs font-mono text-zinc-400">
              Loss {formatLossPct(aggregate?.summary.avgLossPct)}
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            RTT Node ↔ VPS &amp; loss uplink WG
          </div>
        </div>
      </div>

      {/* Filter & Sort Bar */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Cari nama node atau Tunnel IP..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-zinc-900/70 border border-zinc-800 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600"
          />
        </div>

        <div className="inline-flex p-1 rounded-lg bg-zinc-900 border border-zinc-800/80">
          {(['all', 'hub', 'branch', 'client'] as const).map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setRoleFilter(r)}
              className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                roleFilter === r
                  ? 'bg-zinc-800 text-zinc-100'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {r === 'all' ? 'Semua' : r === 'hub' ? 'Pusat' : r === 'branch' ? 'Cabang' : 'Client'}
            </button>
          ))}
        </div>

        <div className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800/80 text-xs text-zinc-400">
          <ArrowUpDown className="w-3.5 h-3.5 text-zinc-500" />
          <select
            value={sortMode}
            onChange={(e) => setSortMode(e.target.value as SortMode)}
            className="bg-transparent text-zinc-200 focus:outline-none cursor-pointer"
          >
            <option value="worst" className="bg-zinc-900">Sering Down / Terburuk</option>
            <option value="uptime_asc" className="bg-zinc-900">Uptime Terendah</option>
            <option value="rtt_desc" className="bg-zinc-900">Latensi Tertinggi</option>
            <option value="loss_desc" className="bg-zinc-900">Packet Loss Tertinggi</option>
            <option value="name_asc" className="bg-zinc-900">Nama Node (A–Z)</option>
          </select>
        </div>
      </div>

      {/* Main Per-Node Quality & Uptime Table */}
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-zinc-800/80 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-medium text-zinc-100">
            Kesehatan &amp; Kualitas Jaringan per Node ({rangeLabel})
          </h3>
          <span className="text-[11px] text-zinc-500">
            Klik baris node untuk melihat grafik detail &amp; rincian link · Auto-refresh 15 dtk
          </span>
        </div>

        {loading && !aggregate ? (
          <div className="p-10 text-center text-xs text-zinc-500">
            Memuat data monitoring koneksi...
          </div>
        ) : sortedFilteredNodes.length === 0 ? (
          <div className="p-10 text-center text-xs text-zinc-500">
            {vault.nodes.length === 0
              ? 'Belum ada node VPN terdaftar. Tambahkan node di menu Nodes terlebih dahulu.'
              : 'Tidak ada node yang cocok dengan filter pencarian.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-800/80 text-[11px] text-zinc-500 bg-zinc-900/80">
                  <th className="px-5 py-2.5 font-medium">Node &amp; Status</th>
                  <th className="px-4 py-2.5 font-medium">Kualitas</th>
                  <th className="px-4 py-2.5 font-medium">Uptime &amp; Timeline ({rangeLabel})</th>
                  <th className="px-4 py-2.5 font-medium">Frekuensi Down</th>
                  <th className="px-4 py-2.5 font-medium">Latensi ↔ VPS</th>
                  <th className="px-4 py-2.5 font-medium">Loss &amp; Roam IP</th>
                  <th className="px-5 py-2.5 text-right font-medium">Aksi</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60 tabular-nums">
                {sortedFilteredNodes.map((item) => {
                  const isSelected = activeNode?.node.id === item.node.id;
                  const attachedTunnels = vault.tunnels.filter(
                    (t) => t.nodeAId === item.node.id || t.nodeBId === item.node.id,
                  );

                  return (
                    <tr
                      key={item.node.id}
                      onClick={() => setSelectedNodeId(item.node.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-zinc-800/55'
                          : 'hover:bg-zinc-800/25'
                      }`}
                    >
                      {/* Node & Status */}
                      <td className="px-5 py-3.5">
                        <div className="flex items-center gap-2">
                          <span
                            className={`w-2 h-2 rounded-full shrink-0 ${
                              item.state === 'online'
                                ? 'bg-emerald-400 animate-pulse'
                                : item.state === 'offline'
                                ? 'bg-rose-500 animate-pulse'
                                : 'bg-zinc-600'
                            }`}
                          />
                          <span className="font-medium text-zinc-100 text-sm">{item.node.name}</span>
                          <span
                            className={`text-[10px] px-1.5 py-0.5 rounded border font-medium uppercase ${roleBadgeClasses(item.node.role)}`}
                          >
                            {item.node.role}
                          </span>
                        </div>
                        <div className="mt-1 flex items-center gap-2 text-[11px] text-zinc-500 font-mono pl-4">
                          <span>{item.node.tunnelIp}</span>
                          <span>·</span>
                          <span
                            className={
                              item.state === 'online'
                                ? 'text-emerald-400/90'
                                : item.state === 'offline'
                                ? 'text-rose-400 font-medium'
                                : 'text-zinc-500'
                            }
                          >
                            {item.state === 'online'
                              ? 'ONLINE'
                              : item.state === 'offline'
                              ? 'DOWN'
                              : item.state === 'unlinked'
                              ? 'TANPA TUNNEL'
                              : 'BELUM AKTIF'}
                          </span>
                          {item.lastSeen && (
                            <>
                              <span>·</span>
                              <span className="font-sans">{formatRelativeTime(item.lastSeen)}</span>
                            </>
                          )}
                        </div>
                      </td>

                      {/* Quality Badge */}
                      <td className="px-4 py-3.5">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] font-medium ${qualityBadgeClasses(item.quality.grade)}`}
                          title={item.quality.reasons.join(' · ')}
                        >
                          <span>{item.quality.label}</span>
                          {item.quality.score !== null && (
                            <span className="font-mono opacity-90">{item.quality.score}</span>
                          )}
                        </span>
                      </td>

                      {/* Uptime % + Aligned Mini Timeline Strip */}
                      <td className="px-4 py-3.5 min-w-[200px]">
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span
                            className={`font-mono font-semibold ${
                              item.uptimePct === null
                                ? 'text-zinc-500'
                                : item.uptimePct >= 99
                                ? 'text-emerald-400'
                                : item.uptimePct >= 95
                                ? 'text-amber-300'
                                : 'text-rose-400'
                            }`}
                          >
                            {item.uptimePct !== null ? `${item.uptimePct.toFixed(1)}%` : '—'}
                          </span>
                          <span className="text-[10px] text-zinc-500">
                            {item.links.length} link
                          </span>
                        </div>
                        <div className="flex items-center gap-[2px] h-4">
                          {item.timeline.slice(-48).map((slot, idx) => {
                            const bg =
                              slot.status === 'up'
                                ? 'bg-emerald-500/85'
                                : slot.status === 'degraded'
                                ? 'bg-amber-400/90'
                                : slot.status === 'down'
                                ? 'bg-rose-500/90'
                                : 'bg-zinc-800';
                            const title = `${formatUnixDateTime(slot.startTs)} · Uptime ${
                              slot.uptimePct !== null ? `${slot.uptimePct.toFixed(0)}%` : '—'
                            }${slot.avgRttMs !== null ? ` · RTT ${slot.avgRttMs.toFixed(1)} ms` : ''}${
                              slot.lossPct !== null ? ` · Loss ${formatLossPct(slot.lossPct)}` : ''
                            }`;
                            return (
                              <div
                                key={idx}
                                title={title}
                                className={`flex-1 h-full rounded-[1.5px] ${bg}`}
                              />
                            );
                          })}
                        </div>
                      </td>

                      {/* Outage Frequency & Downtime */}
                      <td className="px-4 py-3.5">
                        <div
                          className={`font-mono font-medium ${
                            item.outageCount > 0 || item.ongoingOutageSec > 0
                              ? 'text-rose-400'
                              : 'text-zinc-400'
                          }`}
                        >
                          {item.outageCount}x down
                        </div>
                        <div className="text-[11px] text-zinc-500 mt-0.5 font-mono">
                          {item.ongoingOutageSec > 0 ? (
                            <span className="text-rose-400 animate-pulse">
                              Sedang down {formatDurationCompact(item.ongoingOutageSec)}
                            </span>
                          ) : item.totalDowntimeSec > 0 ? (
                            <span>Total {formatDurationCompact(item.totalDowntimeSec)}</span>
                          ) : (
                            <span>0 dtk</span>
                          )}
                        </div>
                      </td>

                      {/* Latency & Jitter */}
                      <td className="px-4 py-3.5 font-mono">
                        <div className="text-zinc-200">
                          {item.avgRttMs !== null ? `${item.avgRttMs.toFixed(1)} ms` : '—'}
                        </div>
                        <div className="text-[10px] text-zinc-500 mt-0.5">
                          {item.avgJitterMs !== null
                            ? `Jitter ±${item.avgJitterMs.toFixed(1)} ms`
                            : item.minRttMs !== null && item.maxRttMs !== null && item.minRttMs !== item.maxRttMs
                            ? `${item.minRttMs.toFixed(0)}–${item.maxRttMs.toFixed(0)} ms`
                            : 'Menunggu handshake'}
                        </div>
                      </td>

                      {/* Packet Loss & Roam IP */}
                      <td className="px-4 py-3.5 font-mono">
                        <div
                          className={
                            item.lossPct !== null && item.lossPct >= 2
                              ? 'text-rose-400 font-medium'
                              : item.lossPct !== null && item.lossPct > 0
                              ? 'text-amber-300'
                              : 'text-zinc-300'
                          }
                        >
                          {formatLossPct(item.lossPct)}
                        </div>
                        <div className="text-[10px] text-zinc-500 mt-0.5">
                          {item.roamCount > 0 ? `${item.roamCount}x ganti IP` : 'IP stabil'}
                        </div>
                      </td>

                      {/* Actions */}
                      <td className="px-5 py-3.5 text-right" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setSelectedNodeId(item.node.id)}
                            className={`px-2.5 py-1 rounded-md text-[11px] font-medium border transition-colors cursor-pointer ${
                              isSelected
                                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                                : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border-zinc-800'
                            }`}
                          >
                            Detail
                          </button>
                          {attachedTunnels.length > 0 && (
                            <button
                              type="button"
                              onClick={() =>
                                setProbeContext({
                                  tunnels: attachedTunnels,
                                  initialId: attachedTunnels[0].id,
                                })
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
                            >
                              <Activity className="w-3 h-3 text-emerald-400" />
                              Cek
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Selected Node Detail Panel: Trend Charts + Per-Link Breakdown */}
      {activeNode && (
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-800/80 pb-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-base font-semibold text-zinc-100">
                  Detail Kualitas: {activeNode.node.name}
                </h3>
                <span
                  className={`text-[10px] px-2 py-0.5 rounded border font-medium uppercase ${roleBadgeClasses(activeNode.node.role)}`}
                >
                  {activeNode.node.role}
                </span>
                <span
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium ${qualityBadgeClasses(activeNode.quality.grade)}`}
                >
                  {activeNode.quality.label}
                  {activeNode.quality.score !== null && (
                    <span className="font-mono">({activeNode.quality.score}/100)</span>
                  )}
                </span>
              </div>
              <p className="text-xs text-zinc-400 mt-1">
                {activeNode.quality.reasons.join(' · ')}
              </p>
            </div>

            <div className="flex items-center gap-2">
              {activeNode.links.length > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    setProbeContext({
                      tunnels: activeNode.links.map((l) => l.tunnel),
                      initialId: activeNode.links[0].tunnel.id,
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer"
                >
                  <Activity className="w-3.5 h-3.5" />
                  Uji Live (Probe)
                </button>
              )}
            </div>
          </div>

          {/* Mini Detail Metrics Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3 text-xs tabular-nums">
            <div className="p-3 rounded-lg bg-zinc-950/90 border border-zinc-800/80">
              <div className="text-zinc-500">Uptime ({rangeLabel})</div>
              <div className="mt-1 font-mono font-semibold text-zinc-100">
                {activeNode.uptimePct !== null ? `${activeNode.uptimePct.toFixed(2)}%` : '—'}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-zinc-950/90 border border-zinc-800/80">
              <div className="text-zinc-500">RTT Min / Avg / Maks</div>
              <div className="mt-1 font-mono font-semibold text-sky-300">
                {activeNode.avgRttMs !== null
                  ? `${activeNode.minRttMs?.toFixed(0) ?? '-'} / ${activeNode.avgRttMs.toFixed(1)} / ${activeNode.maxRttMs?.toFixed(0) ?? '-'} ms`
                  : '—'}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-zinc-950/90 border border-zinc-800/80">
              <div className="text-zinc-500">Jitter Rata-rata</div>
              <div className="mt-1 font-mono font-semibold text-zinc-100">
                {activeNode.avgJitterMs !== null ? `±${activeNode.avgJitterMs.toFixed(1)} ms` : '—'}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-zinc-950/90 border border-zinc-800/80">
              <div className="text-zinc-500">Packet Loss Uplink</div>
              <div className="mt-1 font-mono font-semibold text-zinc-100">
                {formatLossPct(activeNode.lossPct)}
                {activeNode.lostPkts > 0 && (
                  <span className="text-[10px] text-zinc-500 font-normal ml-1">
                    ({activeNode.lostPkts} hilang)
                  </span>
                )}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-zinc-950/90 border border-zinc-800/80">
              <div className="text-zinc-500">Total Down / Terlama</div>
              <div className="mt-1 font-mono font-semibold text-zinc-100">
                {activeNode.outageCount}x · {formatDurationCompact(activeNode.longestOutageSec)}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-zinc-950/90 border border-zinc-800/80">
              <div className="text-zinc-500">Perubahan IP (Roam)</div>
              <div className="mt-1 font-mono font-semibold text-zinc-100">
                {activeNode.roamCount}x
              </div>
            </div>
          </div>

          <NodeQualityChart
            timeline={activeNode.timeline}
            range={range}
            nodeName={activeNode.node.name}
          />

          {/* Per-Link Tunnel Breakdown */}
          {activeNode.links.length > 0 && (
            <div className="space-y-2">
              <h4 className="text-xs font-medium text-zinc-300">
                Rincian Link Tunnel ({activeNode.links.length})
              </h4>
              <div className="rounded-lg border border-zinc-800/80 overflow-x-auto">
                <table className="w-full text-left text-xs tabular-nums">
                  <thead className="bg-zinc-950/90 text-[11px] text-zinc-500 border-b border-zinc-800/80">
                    <tr>
                      <th className="px-4 py-2 font-medium">Lawan Tunnel &amp; Port VPS</th>
                      <th className="px-3 py-2 font-medium">Status Sisi Ini</th>
                      <th className="px-3 py-2 font-medium">Uptime</th>
                      <th className="px-3 py-2 font-medium">Latensi Live</th>
                      <th className="px-3 py-2 font-medium">Loss (60d)</th>
                      <th className="px-3 py-2 font-medium">Down / Roam</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60 bg-zinc-950/40">
                    {activeNode.links.map((lk) => (
                      <tr key={lk.tunnel.id}>
                        <td className="px-4 py-2.5">
                          <span className="text-zinc-200 font-medium">↔ {lk.peerName}</span>
                          <span className="ml-2 font-mono text-[11px] text-zinc-500">
                            Sisi {lk.side} · UDP:{lk.port}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-flex items-center gap-1.5 font-medium ${
                              !lk.enabled
                                ? 'text-zinc-500'
                                : lk.online
                                ? 'text-emerald-400'
                                : lk.everSeen
                                ? 'text-rose-400'
                                : 'text-zinc-400'
                            }`}
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                !lk.enabled
                                  ? 'bg-zinc-600'
                                  : lk.online
                                  ? 'bg-emerald-400'
                                  : lk.everSeen
                                  ? 'bg-rose-500'
                                  : 'bg-zinc-600'
                              }`}
                            />
                            {!lk.enabled
                              ? 'Nonaktif'
                              : lk.online
                              ? 'Online'
                              : lk.everSeen
                              ? 'Down'
                              : 'Belum aktif'}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 font-mono text-zinc-300">
                          {lk.uptimePct !== null ? `${lk.uptimePct.toFixed(1)}%` : '—'}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-sky-300">
                          {lk.currentRttMs !== null ? `${lk.currentRttMs.toFixed(1)} ms` : '—'}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-zinc-300">
                          {formatLossPct(lk.currentLossPct)}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-zinc-400">
                          {lk.outageCount}x down · {lk.roamCount}x roam
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Chronological Outage History Table */}
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-zinc-800/80 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-zinc-400" />
            <h3 className="text-sm font-medium text-zinc-100">
              Riwayat Kejadian Down ({rangeLabel})
            </h3>
          </div>
          <div className="inline-flex p-0.5 rounded-lg bg-zinc-950 border border-zinc-800 text-[11px]">
            <button
              type="button"
              onClick={() => setOutageScope('all')}
              className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                outageScope === 'all' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Semua Node ({aggregate?.allOutages.length ?? 0})
            </button>
            {activeNode && (
              <button
                type="button"
                onClick={() => setOutageScope('selected')}
                className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                  outageScope === 'selected' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {activeNode.node.name} ({activeNode.outages.length})
              </button>
            )}
          </div>
        </div>

        {visibleOutages.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-500">
            Belum ada kejadian down tercatat pada rentang waktu {rangeLabel} ini.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-zinc-900/80 text-[11px] text-zinc-500 border-b border-zinc-800/80">
                <tr>
                  <th className="px-5 py-2.5 font-medium">Node</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Mulai Down</th>
                  <th className="px-4 py-2.5 font-medium">Pulih Kembali</th>
                  <th className="px-4 py-2.5 font-medium">Durasi</th>
                  <th className="px-5 py-2.5 font-medium">Link</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {visibleOutages.map((ev) => (
                  <tr
                    key={ev.key}
                    onClick={() => setSelectedNodeId(ev.nodeId)}
                    className="hover:bg-zinc-800/25 cursor-pointer"
                  >
                    <td className="px-5 py-2.5">
                      <span className="font-medium text-zinc-100">{ev.nodeName}</span>
                      <span
                        className={`ml-2 text-[10px] px-1.5 py-0.5 rounded border uppercase ${roleBadgeClasses(ev.nodeRole)}`}
                      >
                        {ev.nodeRole}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      {ev.ongoing ? (
                        <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-medium bg-rose-500/15 text-rose-300 border border-rose-500/30">
                          <span className="w-1.5 h-1.5 rounded-full bg-rose-400 animate-pulse" />
                          Sedang Down
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-medium bg-zinc-800 text-zinc-300 border border-zinc-700/80">
                          Pulih
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-zinc-300">
                      {formatUnixDateTime(ev.startedAt)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-zinc-400">
                      {ev.ongoing ? 'Belum pulih' : formatUnixDateTime(ev.endedAt)}
                    </td>
                    <td className="px-4 py-2.5 font-mono font-medium text-zinc-200">
                      {formatDurationCompact(ev.durationSec)}
                    </td>
                    <td className="px-5 py-2.5 text-zinc-400 font-mono text-[11px]">
                      {ev.linkLabel}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Zero-Knowledge Measurement Note */}
      <div className="p-3.5 rounded-xl bg-zinc-900/40 border border-zinc-800/70 text-[11px] text-zinc-400 flex items-start gap-2.5 leading-relaxed">
        <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
        <span>
          <strong>Monitoring Zero-Knowledge 24/7:</strong> VPS mengukur latensi (RTT Node ↔ VPS) dari timing handshake WireGuard, packet loss uplink dari sequence counter header WireGuard, dan downtime dari keepalive (&le;{report?.onlineThresholdSec ?? 90} dtk). Database VPS hanya menyimpan statistik anonim per <code className="font-mono text-zinc-300">relay_id</code> — tanpa nama node, tanpa IP publik peer, dan tanpa kunci WireGuard.
        </span>
      </div>

      {probeContext && (
        <ConnectionProbeModal
          tunnels={probeContext.tunnels}
          initialTunnelId={probeContext.initialId}
          vault={vault}
          relays={relays}
          onClose={() => setProbeContext(null)}
          onRefreshRelays={refreshRelays}
        />
      )}
      </>
      )}
    </div>
  );
}
