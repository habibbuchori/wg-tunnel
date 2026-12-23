import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Ban,
  Check,
  Copy,
  ExternalLink,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useApp } from '../context/AppContext';
import { formatRelativeTime } from '../generators/connectionStatus';
import { formatBytes } from '../generators/networkUtils';
import {
  collectVpnFilterCidrs,
  getServicePortLabel,
  resolveIpOwner,
  summarizeTopTalkers,
} from '../generators/trafficFlows';
import type {
  HubFlowsResponse,
  MikroTikConnectionsResponse,
  MonitoringRange,
  VaultData,
} from '../types/vault';

interface TrafficFlowsViewProps {
  vault: VaultData;
}

const RANGE_OPTIONS: Array<{ value: MonitoringRange; label: string }> = [
  { value: '1h', label: '1 Jam' },
  { value: '6h', label: '6 Jam' },
  { value: '24h', label: '24 Jam' },
  { value: '7d', label: '7 Hari' },
];

function formatUnixClock(tsSec: number): string {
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

export function TrafficFlowsView({ vault }: TrafficFlowsViewProps) {
  const { architectureMode, runtime, status } = useApp();

  if (architectureMode === 'vps_hub') {
    return <VpsHubFlowsPanel vault={vault} />;
  }
  return <MikroTikLiveFlowsPanel vault={vault} isLocalUI={runtime.mode === 'local-ui'} runtimeBasePath={runtime.basePath} certPin={status?.security.certFingerprintSha256} />;
}

function VpsHubFlowsPanel({ vault }: { vault: VaultData }) {
  const [range, setRange] = useState<MonitoringRange>('24h');
  const [protoFilter, setProtoFilter] = useState<'all' | 'tcp' | 'udp' | 'icmp'>('all');
  const [blockedFilter, setBlockedFilter] = useState<'all' | 'allowed' | 'blocked'>('all');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<'bytes' | 'recent'>('bytes');
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [data, setData] = useState<HubFlowsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchFlows = useCallback(
    async (silent = false) => {
      if (silent) setRefreshing(true);
      else setLoading(true);
      setError(null);
      try {
        const res = await apiClient.getHubFlows({
          range,
          proto: protoFilter,
          blocked: blockedFilter,
          limit: 300,
        });
        setData(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Gagal memuat riwayat traffic flows VPS Hub.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [range, protoFilter, blockedFilter],
  );

  useEffect(() => {
    void fetchFlows(false);
  }, [fetchFlows]);

  useEffect(() => {
    if (!autoRefresh) return;
    const t = window.setInterval(() => {
      void fetchFlows(true);
    }, 10_000);
    return () => window.clearInterval(t);
  }, [autoRefresh, fetchFlows]);

  const enrichedFlows = useMemo(() => {
    const raw = data?.flows ?? [];
    const q = search.trim().toLowerCase();
    const mapped = raw.map((f) => {
      const srcOwner = resolveIpOwner(f.srcIp, vault);
      const dstOwner = resolveIpOwner(f.dstIp, vault);
      const service = getServicePortLabel(f.protocol, f.dstPort);
      return { ...f, srcOwner, dstOwner, service };
    });

    const filtered = !q
      ? mapped
      : mapped.filter(
          (f) =>
            f.srcIp.includes(q) ||
            f.dstIp.includes(q) ||
            String(f.dstPort).includes(q) ||
            f.protocol.includes(q) ||
            f.service.toLowerCase().includes(q) ||
            f.srcOwner.label.toLowerCase().includes(q) ||
            f.dstOwner.label.toLowerCase().includes(q),
        );

    return filtered.sort((a, b) =>
      sortBy === 'recent' ? b.lastSeen - a.lastSeen : b.totalBytes - a.totalBytes,
    );
  }, [data, vault, search, sortBy]);

  const topTalkers = useMemo(() => summarizeTopTalkers(enrichedFlows), [enrichedFlows]);
  const maxBytes = useMemo(
    () => enrichedFlows.reduce((acc, f) => Math.max(acc, f.totalBytes), 0),
    [enrichedFlows],
  );
  const rangeLabel = RANGE_OPTIONS.find((r) => r.value === range)?.label ?? '24 Jam';

  return (
    <div className="space-y-5">
      {/* Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-zinc-400">
          <Server className="w-4 h-4 text-sky-400" />
          <span>
            Sumber Data: <strong className="text-zinc-200">VPS Hub WireGuard (24/7)</strong> · Retensi 7 hari (bucket 1 jam)
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-1 rounded-lg bg-zinc-900 border border-zinc-800/90">
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => setRange(opt.value)}
                className={`px-3 py-1 rounded-md text-xs font-medium cursor-pointer ${
                  range === opt.value ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <label className="inline-flex items-center gap-1.5 text-xs text-zinc-400 px-2.5 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 cursor-pointer">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="accent-emerald-500"
            />
            Auto 10 dtk
          </label>

          <button
            type="button"
            disabled={loading || refreshing}
            onClick={() => void fetchFlows(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing || loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/25 text-sm text-rose-300">
          {error}
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <span className="text-xs text-zinc-400">Total Trafik Tercatat ({rangeLabel})</span>
          <div className="mt-2 text-2xl font-semibold text-zinc-100 tabular-nums">
            {formatBytes(data?.totalBytes ?? 0)}
          </div>
          <div className="mt-1 text-xs text-zinc-500 tabular-nums">
            {(data?.totalPackets ?? 0).toLocaleString('id-ID')} paket L3/L4
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <span className="text-xs text-zinc-400">Jumlah Flow IP:Port</span>
          <div className="mt-2 text-2xl font-semibold text-zinc-100 tabular-nums">
            {enrichedFlows.length}
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            Dari {data?.totalFlows ?? 0} pasangan aktif
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <span className="text-xs text-zinc-400">Top Pengakses (Source IP)</span>
          <div className="mt-2 text-base font-mono font-semibold text-emerald-400 truncate">
            {topTalkers.topSource ? topTalkers.topSource.ip : '—'}
          </div>
          <div className="mt-1 text-xs text-zinc-500 truncate">
            {topTalkers.topSource
              ? `${resolveIpOwner(topTalkers.topSource.ip, vault).label} · ${formatBytes(topTalkers.topSource.totalBytes)}`
              : 'Belum ada trafik'}
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-zinc-400">Akses Diblokir ACL</span>
            <Ban className={`w-4 h-4 ${(data?.blockedFlows ?? 0) > 0 ? 'text-rose-400' : 'text-zinc-500'}`} />
          </div>
          <div className="mt-2 text-2xl font-semibold tabular-nums">
            <span className={(data?.blockedFlows ?? 0) > 0 ? 'text-rose-400' : 'text-zinc-100'}>
              {data?.blockedFlows ?? 0}
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            {topTalkers.topDest
              ? `Top tujuan: ${topTalkers.topDest.endpoint}`
              : 'Ditolak oleh Firewall Hub'}
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Cari IP asal, IP tujuan, port (mis. 443, 8291), atau nama node..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-zinc-900/70 border border-zinc-800 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600"
          />
        </div>

        <div className="inline-flex p-1 rounded-lg bg-zinc-900 border border-zinc-800/80 text-xs">
          {(['all', 'tcp', 'udp', 'icmp'] as const).map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => setProtoFilter(p)}
              className={`px-2.5 py-1 rounded-md font-medium uppercase cursor-pointer ${
                protoFilter === p ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {p === 'all' ? 'Semua' : p}
            </button>
          ))}
        </div>

        <div className="inline-flex p-1 rounded-lg bg-zinc-900 border border-zinc-800/80 text-xs">
          {([
            ['all', 'Semua Status'],
            ['allowed', 'Diizinkan'],
            ['blocked', 'Diblokir'],
          ] as const).map(([val, lbl]) => (
            <button
              key={val}
              type="button"
              onClick={() => setBlockedFilter(val)}
              className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                blockedFilter === val
                  ? val === 'blocked'
                    ? 'bg-rose-500/20 text-rose-300'
                    : 'bg-zinc-800 text-zinc-100'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>

        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as 'bytes' | 'recent')}
          className="px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-800 text-xs text-zinc-200 cursor-pointer"
        >
          <option value="bytes">Urut: Byte Terbesar</option>
          <option value="recent">Urut: Terbaru</option>
        </select>
      </div>

      {/* Flow Table */}
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl overflow-hidden">
        {loading && !data ? (
          <div className="p-10 text-center text-xs text-zinc-500">Memuat catatan traffic flows...</div>
        ) : enrichedFlows.length === 0 ? (
          <div className="p-10 text-center text-xs text-zinc-500">
            Belum ada aliran trafik tercatat pada rentang {rangeLabel} ini. Lakukan akses/ping antar node untuk melihat pasangan IP:Port dan byte.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-zinc-900/80 text-[11px] text-zinc-500 border-b border-zinc-800/80">
                <tr>
                  <th className="px-5 py-2.5 font-medium">IP Asal (Pengakses)</th>
                  <th className="px-4 py-2.5 font-medium">Tujuan IP : Port &amp; Layanan</th>
                  <th className="px-3 py-2.5 font-medium">Protokol &amp; Status</th>
                  <th className="px-4 py-2.5 font-medium">Upload (↑) / Download (↓)</th>
                  <th className="px-4 py-2.5 font-medium">Total Byte</th>
                  <th className="px-5 py-2.5 text-right font-medium">Terakhir Aktif</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {enrichedFlows.map((f, idx) => {
                  const pct = maxBytes > 0 ? Math.max(4, Math.round((f.totalBytes / maxBytes) * 100)) : 0;
                  return (
                    <tr key={`${f.srcIp}-${f.dstIp}-${f.proto}-${f.dstPort}-${f.blocked}-${idx}`} className="hover:bg-zinc-800/25">
                      <td className="px-5 py-3">
                        <div className="font-mono font-medium text-zinc-100">{f.srcIp}</div>
                        <div className="text-[11px] text-zinc-500 mt-0.5">{f.srcOwner.label}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-1.5 font-mono text-zinc-100">
                          <ArrowRight className="w-3 h-3 text-zinc-600 shrink-0" />
                          <span>
                            {f.dstIp}
                            {f.dstPort > 0 && <span className="text-sky-300">:{f.dstPort}</span>}
                          </span>
                          {f.service && (
                            <span className="text-[10px] font-sans px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-300 border border-zinc-700/80">
                              {f.service}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-zinc-500 mt-0.5 pl-4">{f.dstOwner.label}</div>
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono uppercase text-[10px] px-1.5 py-0.5 rounded bg-zinc-950 border border-zinc-800 text-zinc-300">
                            {f.protocol}
                          </span>
                          {f.blocked ? (
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 font-medium">
                              Diblokir ACL
                            </span>
                          ) : (
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/12 text-emerald-300 border border-emerald-500/25 font-medium">
                              Diizinkan
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-zinc-300">
                        <div>↑ {formatBytes(f.txBytes)} <span className="text-zinc-500">({f.txPackets})</span></div>
                        <div className="mt-0.5">↓ {formatBytes(f.rxBytes)} <span className="text-zinc-500">({f.rxPackets})</span></div>
                      </td>
                      <td className="px-4 py-3 font-mono">
                        <div className="font-semibold text-zinc-100">{formatBytes(f.totalBytes)}</div>
                        <div className="w-24 h-1 rounded-full bg-zinc-800 mt-1 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${f.blocked ? 'bg-rose-500' : 'bg-emerald-400'}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </td>
                      <td className="px-5 py-3 text-right font-mono text-[11px] text-zinc-400">
                        <div>{formatRelativeTime(new Date(f.lastSeen * 1000).toISOString())}</div>
                        <div className="text-[10px] text-zinc-600">{formatUnixClock(f.lastSeen)}</div>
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
  );
}

function MikroTikLiveFlowsPanel({
  vault,
  isLocalUI,
  runtimeBasePath,
  certPin,
}: {
  vault: VaultData;
  isLocalUI: boolean;
  runtimeBasePath: string;
  certPin?: string;
}) {
  const mkNodes = useMemo(() => vault.nodes.filter((n) => n.platform === 'mikrotik_v7'), [vault.nodes]);
  const defaultNode = mkNodes.find((n) => n.role === 'hub') ?? mkNodes[0] ?? null;

  const [selectedNodeId, setSelectedNodeId] = useState(defaultNode?.id ?? '');
  const [url, setUrl] = useState(defaultNode?.mikrotikApi?.url ?? '');
  const [username, setUsername] = useState(defaultNode?.mikrotikApi?.username ?? 'admin');
  const [password, setPassword] = useState(defaultNode?.mikrotikApi?.password ?? '');
  const [insecureTls, setInsecureTls] = useState(defaultNode?.mikrotikApi?.insecureTls ?? true);
  const [includeAll, setIncludeAll] = useState(false);
  const [aggregateByService, setAggregateByService] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [search, setSearch] = useState('');

  const [result, setResult] = useState<MikroTikConnectionsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const handleSelectNode = (nodeId: string) => {
    setSelectedNodeId(nodeId);
    const n = mkNodes.find((x) => x.id === nodeId);
    if (n) {
      setUrl(n.mikrotikApi?.url ?? '');
      setUsername(n.mikrotikApi?.username ?? 'admin');
      setPassword(n.mikrotikApi?.password ?? '');
      setInsecureTls(n.mikrotikApi?.insecureTls ?? true);
    }
  };

  const filterCidrs = useMemo(() => collectVpnFilterCidrs(vault), [vault]);

  const fetchLive = useCallback(async () => {
    if (!url.trim() || !username.trim()) {
      setError('Isi alamat IP/URL MikroTik dan username terlebih dahulu.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.localFetchMikroTikConnections({
        target: {
          url: url.trim(),
          username: username.trim(),
          password,
          insecureTls,
        },
        filterCidrs,
        includeAll,
        aggregateByService,
        limit: 300,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal membaca koneksi live dari MikroTik.');
    } finally {
      setLoading(false);
    }
  }, [url, username, password, insecureTls, filterCidrs, includeAll, aggregateByService]);

  useEffect(() => {
    if (!isLocalUI || !autoRefresh || !url.trim() || !username.trim()) return;
    const t = window.setInterval(() => {
      void fetchLive();
    }, 5000);
    return () => window.clearInterval(t);
  }, [isLocalUI, autoRefresh, url, username, fetchLive]);

  const enrichedConns = useMemo(() => {
    const raw = result?.connections ?? [];
    const q = search.trim().toLowerCase();
    const mapped = raw.map((c) => ({
      ...c,
      srcOwner: resolveIpOwner(c.srcIp, vault),
      dstOwner: resolveIpOwner(c.dstIp, vault),
      service: getServicePortLabel(c.protocol, c.dstPort),
    }));
    if (!q) return mapped;
    return mapped.filter(
      (c) =>
        c.srcIp.includes(q) ||
        c.dstIp.includes(q) ||
        String(c.dstPort).includes(q) ||
        c.protocol.includes(q) ||
        c.service.toLowerCase().includes(q) ||
        c.srcOwner.label.toLowerCase().includes(q) ||
        c.dstOwner.label.toLowerCase().includes(q),
    );
  }, [result, vault, search]);

  const topTalkers = useMemo(() => summarizeTopTalkers(enrichedConns), [enrichedConns]);
  const maxBytes = useMemo(
    () => enrichedConns.reduce((acc, c) => Math.max(acc, c.totalBytes), 0),
    [enrichedConns],
  );
  const localUICmd = `wg-panel local-ui --remote https://${vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>'}:8443${runtimeBasePath} --pin-sha256 ${certPin ?? '<SHA256_PIN>'}`;

  return (
    <div className="space-y-5">
      <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-100 flex items-start gap-2.5 leading-relaxed">
        <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
        <span>
          <strong>Mode Zero-Knowledge Aktif:</strong> Karena trafik di dalam tunnel terenkripsi E2EE, VPS tidak dapat melihat IP asal/tujuan maupun port di dalamnya. Gunakan panel ini lewat <strong>Local UI (<code>127.0.0.1</code>)</strong> untuk menarik daftar koneksi aktif &amp; jumlah byte langsung dari <strong>MikroTik Pusat (<code>/ip/firewall/connection</code>)</strong> — 0 data pernah dikirim ke VPS.
        </span>
      </div>

      {!isLocalUI && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2.5 text-xs text-amber-100">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-amber-200">
                Jalankan Local UI di PC Admin untuk membaca koneksi live MikroTik
              </p>
              <p className="text-amber-200/80 mt-1">
                (Atau jika Anda membutuhkan riwayat trafik IP &amp; Port 24/7 otomatis langsung dari VPS tanpa Local UI, Anda dapat beralih ke mode <strong>VPS Hub</strong> di menu <strong>Pengaturan</strong>.)
              </p>
            </div>
          </div>
          <div className="p-2.5 rounded-lg bg-zinc-950/90 border border-zinc-800 flex items-center justify-between gap-2">
            <code className="text-[11px] font-mono text-zinc-200 break-all select-all">{localUICmd}</code>
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(localUICmd);
                setCopiedCmd(true);
                window.setTimeout(() => setCopiedCmd(false), 2000);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-zinc-800 hover:bg-zinc-700 text-zinc-200 shrink-0 cursor-pointer"
            >
              {copiedCmd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedCmd ? 'Tersalin' : 'Copy'}
            </button>
          </div>
          <div className="flex justify-end">
            <a
              href="https://github.com/habibbuchori/wg-tunnel/releases/latest"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-amber-500/20 hover:bg-amber-500/30 text-amber-100 border border-amber-400/30 font-medium text-[11px]"
            >
              <ExternalLink className="w-3 h-3" />
              Download .exe (GitHub Releases)
            </a>
          </div>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/25 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Router Selector & Query Options */}
      <div className="p-4 rounded-xl bg-zinc-900/50 border border-zinc-800/80 space-y-3 text-xs">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div>
            <label className="block text-zinc-400 mb-1">Pilih Node MikroTik</label>
            <select
              value={selectedNodeId}
              onChange={(e) => handleSelectNode(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-zinc-100"
            >
              {mkNodes.length === 0 && <option value="">(Manual)</option>}
              {mkNodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.name} ({n.tunnelIp})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">URL / IP MikroTik</label>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="http://192.168.0.1 atau https://10.100.0.1"
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-zinc-100"
            />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Username RouterOS</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-zinc-100"
            />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Password RouterOS</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-zinc-100"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-zinc-800/80">
          <div className="flex flex-wrap items-center gap-4 text-zinc-300">
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={!includeAll}
                onChange={(e) => setIncludeAll(!e.target.checked)}
                className="accent-emerald-500"
              />
              Hanya Trafik VPN ({filterCidrs.length} subnet)
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={aggregateByService}
                onChange={(e) => setAggregateByService(e.target.checked)}
                className="accent-emerald-500"
              />
              Gabungkan Port Ephemeral
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={insecureTls}
                onChange={(e) => setInsecureTls(e.target.checked)}
                className="accent-emerald-500"
              />
              SSL self-signed
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
                className="accent-emerald-500"
              />
              Auto 5 dtk
            </label>
          </div>

          <button
            type="button"
            disabled={!isLocalUI || loading}
            onClick={() => void fetchLive()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-40"
          >
            {loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Wifi className="w-3.5 h-3.5" />}
            {loading ? 'Mengambil Data...' : 'Ambil Trafik Live'}
          </button>
        </div>
      </div>

      {/* Live Result KPIs & Table */}
      {result && (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
              <span className="text-xs text-zinc-400">Total Byte Koneksi Aktif</span>
              <div className="mt-1.5 text-2xl font-semibold text-zinc-100 tabular-nums">
                {formatBytes(result.totalBytes)}
              </div>
              <div className="text-xs text-zinc-500 mt-0.5">
                {result.routerIdentity} (ROS {result.routerVersion})
              </div>
            </div>
            <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
              <span className="text-xs text-zinc-400">Koneksi VPN Cocok</span>
              <div className="mt-1.5 text-2xl font-semibold text-zinc-100 tabular-nums">
                {result.matchedCount}
                <span className="text-sm font-normal text-zinc-500"> / {result.totalRawCount}</span>
              </div>
              <div className="text-xs text-zinc-500 mt-0.5">
                {enrichedConns.length} baris ditampilkan
              </div>
            </div>
            <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-4">
              <span className="text-xs text-zinc-400">Top Pengakses / Tujuan</span>
              <div className="mt-1.5 font-mono text-sm font-semibold text-emerald-400 truncate">
                {topTalkers.topSource?.ip ?? '—'}
              </div>
              <div className="text-xs text-zinc-500 font-mono truncate mt-0.5">
                → {topTalkers.topDest?.endpoint ?? '—'}
              </div>
            </div>
          </div>

          <div className="relative">
            <Search className="w-4 h-4 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP, port, protokol, atau nama node..."
              className="w-full pl-9 pr-3 py-2 rounded-lg bg-zinc-900/70 border border-zinc-800 text-sm text-zinc-100 placeholder:text-zinc-500"
            />
          </div>

          <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl overflow-hidden">
            {enrichedConns.length === 0 ? (
              <div className="p-8 text-center text-xs text-zinc-500">
                <Activity className="w-6 h-6 text-zinc-600 mx-auto mb-2" />
                Tidak ada koneksi aktif yang cocok pada MikroTik saat ini.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs tabular-nums">
                  <thead className="bg-zinc-900/80 text-[11px] text-zinc-500 border-b border-zinc-800/80">
                    <tr>
                      <th className="px-5 py-2.5 font-medium">IP Asal (Lokal/Cabang)</th>
                      <th className="px-4 py-2.5 font-medium">Tujuan IP : Port &amp; Layanan</th>
                      <th className="px-3 py-2.5 font-medium">Protokol &amp; State</th>
                      <th className="px-4 py-2.5 font-medium">Upload (↑) / Download (↓)</th>
                      <th className="px-5 py-2.5 text-right font-medium">Total Byte</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {enrichedConns.map((c, idx) => {
                      const pct = maxBytes > 0 ? Math.max(4, Math.round((c.totalBytes / maxBytes) * 100)) : 0;
                      return (
                        <tr key={`${c.srcIp}-${c.dstIp}-${c.protocol}-${c.dstPort}-${idx}`} className="hover:bg-zinc-800/25">
                          <td className="px-5 py-3">
                            <div className="font-mono font-medium text-zinc-100">{c.srcIp}</div>
                            <div className="text-[11px] text-zinc-500 mt-0.5">{c.srcOwner.label}</div>
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-1.5 font-mono text-zinc-100">
                              <ArrowRight className="w-3 h-3 text-zinc-600 shrink-0" />
                              <span>
                                {c.dstIp}
                                {c.dstPort > 0 && <span className="text-sky-300">:{c.dstPort}</span>}
                              </span>
                              {c.service && (
                                <span className="text-[10px] font-sans px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-300 border border-zinc-700/80">
                                  {c.service}
                                </span>
                              )}
                              {c.connectionCount > 1 && (
                                <span className="text-[10px] text-zinc-500">({c.connectionCount} conn)</span>
                              )}
                            </div>
                            <div className="text-[11px] text-zinc-500 mt-0.5 pl-4">{c.dstOwner.label}</div>
                          </td>
                          <td className="px-3 py-3 font-mono text-[11px]">
                            <span className="uppercase px-1.5 py-0.5 rounded bg-zinc-950 border border-zinc-800 text-zinc-300">
                              {c.protocol}
                            </span>
                            {c.tcpState && <span className="ml-1.5 text-zinc-500">{c.tcpState}</span>}
                          </td>
                          <td className="px-4 py-3 font-mono text-[11px] text-zinc-300">
                            <div>↑ {formatBytes(c.origBytes)} <span className="text-zinc-500">({c.origPackets})</span></div>
                            <div className="mt-0.5">↓ {formatBytes(c.replBytes)} <span className="text-zinc-500">({c.replPackets})</span></div>
                          </td>
                          <td className="px-5 py-3 text-right font-mono">
                            <div className="font-semibold text-zinc-100">{formatBytes(c.totalBytes)}</div>
                            <div className="w-24 h-1 rounded-full bg-zinc-800 mt-1 ml-auto overflow-hidden">
                              <div className="h-full rounded-full bg-emerald-400" style={{ width: `${pct}%` }} />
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
        </>
      )}
    </div>
  );
}
