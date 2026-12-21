import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Radio,
  RefreshCw,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import { apiClient } from '../api/client';
import {
  evaluateTunnelDiagnosis,
  formatRelativeTime,
  formatRttMs,
} from '../generators/connectionStatus';
import { formatBytes } from '../generators/networkUtils';
import type { RelayInfo, RelayProbeResult, TunnelItem, VaultData } from '../types/vault';

interface ConnectionProbeModalProps {
  tunnels: TunnelItem[];
  initialTunnelId: string | null;
  vault: VaultData;
  relays: RelayInfo[];
  onClose: () => void;
  onRefreshRelays: () => Promise<void>;
}

export function ConnectionProbeModal({
  tunnels,
  initialTunnelId,
  vault,
  relays,
  onClose,
  onRefreshRelays,
}: ConnectionProbeModalProps) {
  const [selectedId, setSelectedId] = useState<string>(initialTunnelId ?? tunnels[0]?.id ?? '');
  const [probing, setProbing] = useState(false);
  const [probe, setProbe] = useState<RelayProbeResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialTunnelId) {
      setSelectedId(initialTunnelId);
    } else if (tunnels[0]) {
      setSelectedId(tunnels[0].id);
    }
  }, [initialTunnelId, tunnels]);

  const activeTunnel = tunnels.find((t) => t.id === selectedId) ?? tunnels[0] ?? null;

  const runProbe = useCallback(
    async (relayId: string) => {
      setProbing(true);
      setError(null);
      try {
        const res = await apiClient.probeRelay(relayId);
        setProbe(res);
        await onRefreshRelays();
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Gagal menjalankan probe koneksi.');
      } finally {
        setProbing(false);
      }
    },
    [onRefreshRelays],
  );

  useEffect(() => {
    if (!activeTunnel) return;
    setProbe(null);
    void runProbe(activeTunnel.relayId);
  }, [activeTunnel?.relayId, runProbe]);

  if (!activeTunnel) return null;

  const nodeA = vault.nodes.find((n) => n.id === activeTunnel.nodeAId);
  const nodeB = vault.nodes.find((n) => n.id === activeTunnel.nodeBId);
  const fallbackRelay = relays.find((r) => r.id === activeTunnel.relayId);
  const stats = probe?.stats ?? fallbackRelay?.stats;
  const diag = evaluateTunnelDiagnosis(
    activeTunnel,
    stats,
    nodeA,
    nodeB,
    probe?.enabled ?? fallbackRelay?.enabled ?? activeTunnel.enabled,
  );
  const rttLabel = formatRttMs(stats?.handshakeRttMs);

  const severityStyles = {
    ok: 'bg-emerald-500/10 border-emerald-500/35 text-emerald-200',
    warn: 'bg-amber-500/10 border-amber-500/35 text-amber-200',
    error: 'bg-rose-500/10 border-rose-500/35 text-rose-200',
    idle: 'bg-slate-800/70 border-slate-700 text-slate-200',
  }[diag.severity];

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-2xl w-full p-6 shadow-2xl my-8 space-y-5">
        {/* Header */}
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0">
              <Radio className={`w-5 h-5 text-emerald-400 ${probing ? 'animate-pulse' : ''}`} />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Uji & Diagnostik Koneksi Tunnel
              </h2>
              <p className="text-xs text-slate-400">
                {nodeA?.name ?? 'Sisi A'} ({nodeA?.tunnelIp}) ↔ {nodeB?.name ?? 'Sisi B'} ({nodeB?.tunnelIp}) · VPS UDP{' '}
                <span className="font-mono text-cyan-300">
                  {activeTunnel.portA}↔{activeTunnel.portB}
                </span>
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Optional tunnel selector when opened from a Hub with multiple tunnels */}
        {tunnels.length > 1 && (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400">Pilih Tunnel:</span>
            <select
              value={activeTunnel.id}
              onChange={(e) => setSelectedId(e.target.value)}
              className="flex-1 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
            >
              {tunnels.map((t) => {
                const a = vault.nodes.find((n) => n.id === t.nodeAId);
                const b = vault.nodes.find((n) => n.id === t.nodeBId);
                return (
                  <option key={t.id} value={t.id}>
                    {a?.name ?? 'A'} ↔ {b?.name ?? 'B'} (UDP {t.portA}↔{t.portB})
                  </option>
                );
              })}
            </select>
          </div>
        )}

        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
            {error}
          </div>
        )}

        {/* Verdict Banner */}
        <div className={`p-4 rounded-xl border space-y-2.5 ${severityStyles}`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-sm">
              {diag.severity === 'ok' && <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />}
              {diag.severity === 'warn' && <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" />}
              {diag.severity === 'error' && <XCircle className="w-5 h-5 text-rose-400 shrink-0" />}
              {diag.severity === 'idle' && <Clock className="w-5 h-5 text-slate-400 shrink-0" />}
              <span>{diag.headline}</span>
            </div>
            {rttLabel && (
              <span className="font-mono text-xs px-2.5 py-0.5 rounded-full bg-emerald-500/20 border border-emerald-400/40 text-emerald-200">
                RTT {rttLabel}
              </span>
            )}
          </div>
          <ul className="list-disc pl-5 text-xs space-y-1 opacity-90 leading-relaxed">
            {diag.guidance.map((g, idx) => (
              <li key={idx}>{g}</li>
            ))}
          </ul>
        </div>

        {/* Live Probe Summary Bar */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
          <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-slate-500">Socket VPS</div>
            <div className={`mt-1 font-semibold ${stats?.listening ? 'text-emerald-400' : 'text-rose-400'}`}>
              {stats?.listening ? 'LISTENING' : 'STOPPED'}
            </div>
          </div>
          <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-slate-500">Handshake Terverifikasi</div>
            <div className={`mt-1 font-semibold ${stats?.handshakeVerified ? 'text-emerald-400' : 'text-amber-300'}`}>
              {stats?.handshakeCount ?? 0}x {stats?.lastHandshakeAt ? `(${formatRelativeTime(stats.lastHandshakeAt)})` : ''}
            </div>
          </div>
          <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-slate-500">Latensi Handshake</div>
            <div className="mt-1 font-mono font-semibold text-cyan-300">
              {rttLabel ?? 'belum terukur'}
            </div>
          </div>
          <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-slate-500">Aktivitas Probe ({probe ? `${(probe.probeDurationMs / 1000).toFixed(1)}s` : '2.0s'})</div>
            <div className="mt-1 font-mono text-slate-200">
              {probing
                ? 'Mengamati...'
                : probe
                ? `A:+${probe.deltaSideAPackets} · B:+${probe.deltaSideBPackets} pkt`
                : '—'}
            </div>
          </div>
        </div>

        {/* Per-side Packet Framing Breakdown */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-100">{nodeA?.name ?? 'Sisi A'}</span>
              <span
                className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                  stats?.sideAConnected
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                    : 'bg-slate-800 text-slate-400 border border-slate-700'
                }`}
              >
                {stats?.sideAConnected ? 'ONLINE' : 'OFFLINE'}
              </span>
            </div>
            <div className="font-mono text-[11px] text-slate-400">
              {nodeA?.tunnelIp} → VPS UDP:{activeTunnel.portA}
            </div>
            <div className="grid grid-cols-2 gap-y-1 text-[11px] text-slate-400 pt-1 border-t border-slate-800/80">
              <span>Handshake Init (T1):</span>
              <span className="text-right font-mono text-slate-200">{stats?.sideAInitPackets ?? 0}</span>
              <span>Handshake Resp (T2):</span>
              <span className="text-right font-mono text-slate-200">{stats?.sideARespPackets ?? 0}</span>
              <span>Data Terenkripsi (T4):</span>
              <span className="text-right font-mono text-emerald-300">{stats?.sideADataPackets ?? 0}</span>
              <span>Drop / Non-WG:</span>
              <span className="text-right font-mono text-amber-300">{stats?.sideADroppedPackets ?? 0}</span>
              <span>RX / TX:</span>
              <span className="text-right font-mono text-slate-300">
                {formatBytes(stats?.sideARxBytes ?? 0)} / {formatBytes(stats?.sideATxBytes ?? 0)}
              </span>
              <span>Terakhir Terlihat:</span>
              <span className="text-right text-slate-300">{formatRelativeTime(stats?.sideALastSeen)}</span>
            </div>
          </div>

          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-100">{nodeB?.name ?? 'Sisi B'}</span>
              <span
                className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                  stats?.sideBConnected
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                    : 'bg-slate-800 text-slate-400 border border-slate-700'
                }`}
              >
                {stats?.sideBConnected ? 'ONLINE' : 'OFFLINE'}
              </span>
            </div>
            <div className="font-mono text-[11px] text-slate-400">
              {nodeB?.tunnelIp} → VPS UDP:{activeTunnel.portB}
            </div>
            <div className="grid grid-cols-2 gap-y-1 text-[11px] text-slate-400 pt-1 border-t border-slate-800/80">
              <span>Handshake Init (T1):</span>
              <span className="text-right font-mono text-slate-200">{stats?.sideBInitPackets ?? 0}</span>
              <span>Handshake Resp (T2):</span>
              <span className="text-right font-mono text-slate-200">{stats?.sideBRespPackets ?? 0}</span>
              <span>Data Terenkripsi (T4):</span>
              <span className="text-right font-mono text-emerald-300">{stats?.sideBDataPackets ?? 0}</span>
              <span>Drop / Non-WG:</span>
              <span className="text-right font-mono text-amber-300">{stats?.sideBDroppedPackets ?? 0}</span>
              <span>RX / TX:</span>
              <span className="text-right font-mono text-slate-300">
                {formatBytes(stats?.sideBRxBytes ?? 0)} / {formatBytes(stats?.sideBTxBytes ?? 0)}
              </span>
              <span>Terakhir Terlihat:</span>
              <span className="text-right text-slate-300">{formatRelativeTime(stats?.sideBLastSeen)}</span>
            </div>
          </div>
        </div>

        {/* Zero-Knowledge Note */}
        <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 text-[11px] text-slate-400 flex items-start gap-2 leading-relaxed">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>
            <strong>Zero-Knowledge Check:</strong> VPS tidak memiliki kunci WireGuard sehingga tidak dapat mengirim ICMP ping ke dalam tunnel. Status di atas diverifikasi langsung dari pertukaran Handshake WireGuard asli (Type 1 → Type 2) dan lalu lintas paket terenkripsi (Type 4) yang melewati Blind UDP Relay.
          </span>
        </div>

        {/* Footer Actions */}
        <div className="flex items-center justify-between pt-1">
          <span className="text-[11px] text-slate-500 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5" />
            Tip: Lakukan ping dari HP/MikroTik lalu klik Uji Ulang untuk melihat paket masuk secara live.
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={probing}
              onClick={() => void runProbe(activeTunnel.relayId)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${probing ? 'animate-spin' : ''}`} />
              {probing ? 'Menguji (2 dtk)...' : 'Uji Ulang (Probe)'}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
            >
              Tutup
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
