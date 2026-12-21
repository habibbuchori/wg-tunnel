import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  Cable,
  Edit3,
  Plus,
  Power,
  RefreshCw,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useApp } from '../context/AppContext';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { ConnectionProbeModal } from '../components/ConnectionProbeModal';
import { TunnelConfigModal } from '../components/TunnelConfigModal';
import { TunnelModal, type TunnelFormInput } from '../components/TunnelModal';
import {
  evaluateTunnelDiagnosis,
  formatRelativeTime,
  formatRttMs,
} from '../generators/connectionStatus';
import { formatBytes } from '../generators/networkUtils';
import type { TunnelItem } from '../types/vault';

export function TunnelsPage() {
  const { vault, relays, portRange, saveVault, refreshRelays } = useApp();
  const [modalOpen, setModalOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<TunnelItem | null>(null);
  const [deletingTunnel, setDeletingTunnel] = useState<TunnelItem | null>(null);
  const [probingTunnel, setProbingTunnel] = useState<TunnelItem | null>(null);
  const [configTunnel, setConfigTunnel] = useState<TunnelItem | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!vault) return null;

  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const relayMap = new Map(relays.map((r) => [r.id, r]));

  const handleSaveTunnel = async (input: TunnelFormInput, existing?: TunnelItem) => {
    setError(null);
    if (existing) {
      await saveVault((draft) => {
        const idx = draft.tunnels.findIndex((t) => t.id === existing.id);
        if (idx >= 0) {
          draft.tunnels[idx] = {
            ...draft.tunnels[idx],
            presharedKey: input.presharedKey,
            allowALanToB: input.allowALanToB,
            allowBLanToA: input.allowBLanToA,
            allowSpokeRoutingViaA: input.allowSpokeRoutingViaA,
            customAllowedAtoB: input.customAllowedAtoB,
            customAllowedBtoA: input.customAllowedBtoA,
            keepalive: input.keepalive,
            description: input.description,
          };
        }
        return draft;
      });
      return;
    }

    // 1. Allocate opaque UDP port pair on VPS first
    const createdRelay = await apiClient.createRelay({
      portA: input.customPortA,
      portB: input.customPortB,
      enabled: true,
    });

    // 2. Store tunnel metadata & PSK inside client-side E2EE Vault
    const createdTunnel: TunnelItem = {
      id: crypto.randomUUID(),
      relayId: createdRelay.id,
      nodeAId: input.nodeAId,
      nodeBId: input.nodeBId,
      portA: createdRelay.portA,
      portB: createdRelay.portB,
      presharedKey: input.presharedKey,
      allowALanToB: input.allowALanToB,
      allowBLanToA: input.allowBLanToA,
      allowSpokeRoutingViaA: input.allowSpokeRoutingViaA,
      customAllowedAtoB: input.customAllowedAtoB,
      customAllowedBtoA: input.customAllowedBtoA,
      keepalive: input.keepalive,
      enabled: true,
      description: input.description,
      createdAt: new Date().toISOString(),
    };
    try {
      await saveVault((draft) => {
        draft.tunnels.push(createdTunnel);
        return draft;
      });
      await refreshRelays();
      setConfigTunnel(createdTunnel);
    } catch (err) {
      // Rollback relay allocation if vault save failed
      await apiClient.deleteRelay(createdRelay.id).catch(() => {});
      throw err;
    }
  };

  const handleToggleEnabled = async (tun: TunnelItem) => {
    setBusyId(tun.id);
    setError(null);
    try {
      const nextEnabled = !tun.enabled;
      await apiClient.patchRelay(tun.relayId, { enabled: nextEnabled });
      await saveVault((draft) => {
        const target = draft.tunnels.find((t) => t.id === tun.id);
        if (target) target.enabled = nextEnabled;
        return draft;
      });
      await refreshRelays();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal mengubah status relay.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deletingTunnel) return;
    setBusyId(deletingTunnel.id);
    setError(null);
    try {
      await apiClient.deleteRelay(deletingTunnel.relayId).catch(() => {});
      await saveVault((draft) => {
        draft.tunnels = draft.tunnels.filter((t) => t.id !== deletingTunnel.id);
        return draft;
      });
      await refreshRelays();
      setDeletingTunnel(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menghapus tunnel.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Tunnels & Blind UDP Relay</h2>
          <p className="text-sm text-slate-400">
            Hubungkan Pusat ↔ Cabang (MikroTik) atau Pusat ↔ Client melalui pasangan port UDP anonim di VPS.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void refreshRelays()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh Status
          </button>
          <button
            type="button"
            disabled={vault.nodes.length < 2}
            onClick={() => {
              setEditingTunnel(null);
              setModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-40"
          >
            <Plus className="w-4 h-4" />
            Buat Tunnel Baru
          </button>
        </div>
      </div>

      {vault.nodes.length < 2 && (
        <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200">
          Tambahkan minimal <strong>2 Node</strong> di menu Nodes (misal: 1 MikroTik Pusat + 1 Cabang/Client) sebelum membuat tunnel.
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
          {error}
        </div>
      )}

      {vault.tunnels.length === 0 ? (
        <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-12 text-center">
          <Cable className="w-10 h-10 text-slate-600 mx-auto mb-3" />
          <p className="text-slate-300 font-medium">Belum ada Tunnel Blind UDP Relay</p>
          <p className="text-xs text-slate-500 mt-1">
            Setiap tunnel mengalokasikan sepasang port UDP di VPS (misal 40000 ↔ 45000) untuk meneruskan paket WireGuard terenkripsi E2EE.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {vault.tunnels.map((tun) => {
            const nodeA = nodeMap.get(tun.nodeAId);
            const nodeB = nodeMap.get(tun.nodeBId);
            const rel = relayMap.get(tun.relayId);
            const stats = rel?.stats;
            const isRunning = Boolean(tun.enabled && rel?.enabled);
            const sideAUp = Boolean(isRunning && stats?.sideAConnected);
            const sideBUp = Boolean(isRunning && stats?.sideBConnected);
            const diag = evaluateTunnelDiagnosis(tun, stats, nodeA, nodeB, isRunning);
            const rttLabel = formatRttMs(stats?.handshakeRttMs);

            const badgeClass =
              diag.severity === 'ok'
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : diag.severity === 'warn'
                ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                : diag.severity === 'error'
                ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                : 'bg-slate-800 text-slate-300 border-slate-700';

            const dotClass =
              diag.severity === 'ok'
                ? 'bg-emerald-400 animate-pulse'
                : diag.severity === 'warn'
                ? 'bg-amber-400'
                : diag.severity === 'error'
                ? 'bg-rose-400'
                : 'bg-slate-500';

            return (
              <div
                key={tun.id}
                className="bg-slate-900/70 border border-slate-800 rounded-2xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
              >
                <div className="space-y-2.5 flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex items-center gap-1.5 text-[11px] px-2.5 py-0.5 rounded-full font-semibold border ${badgeClass}`}
                    >
                      <span className={`w-1.5 h-1.5 rounded-full ${dotClass}`} />
                      {diag.badgeLabel}
                    </span>
                    <span className="font-mono text-xs text-cyan-300 bg-cyan-500/10 border border-cyan-500/20 px-2 py-0.5 rounded">
                      VPS UDP {tun.portA} ↔ {tun.portB}
                    </span>
                    {stats?.lastHandshakeAt && (
                      <span className="text-[11px] text-emerald-300/90 font-mono">
                        Handshake: {formatRelativeTime(stats.lastHandshakeAt)}
                        {rttLabel ? ` (${rttLabel})` : ''}
                      </span>
                    )}
                    {tun.allowSpokeRoutingViaA && (
                      <span className="text-[10px] px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/25">
                        Inter-Branch Hub
                      </span>
                    )}
                    {tun.description && (
                      <span className="text-xs text-slate-400 truncate">{tun.description}</span>
                    )}
                  </div>

                  {/* Inline Diagnostic Hint when not fully connected */}
                  {isRunning && diag.severity !== 'ok' && (
                    <div
                      className={`px-3 py-2 rounded-lg text-xs flex items-start gap-2 border ${
                        diag.severity === 'error'
                          ? 'bg-rose-500/10 border-rose-500/30 text-rose-200'
                          : 'bg-amber-500/10 border-amber-500/25 text-amber-200'
                      }`}
                    >
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>{diag.headline}</span>
                    </div>
                  )}

                  {/* Side A <-> Side B live telemetry */}
                  <div className="grid grid-cols-1 md:grid-cols-11 gap-2 items-center">
                    <div className="md:col-span-5 p-3 rounded-xl bg-slate-950/80 border border-slate-800">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold text-slate-100">
                          {nodeA?.name ?? '(Node Dihapus)'}
                        </span>
                        <span className={`text-[10px] font-mono ${sideAUp ? 'text-emerald-400' : 'text-slate-500'}`}>
                          {sideAUp ? 'ONLINE' : 'OFFLINE'}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-1">
                        {nodeA?.tunnelIp} → VPS:{tun.portA}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1 flex justify-between">
                        <span>RX {formatBytes(stats?.sideARxBytes ?? 0)} / TX {formatBytes(stats?.sideATxBytes ?? 0)}</span>
                        <span>{formatRelativeTime(stats?.sideALastSeen)}</span>
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 mt-1">
                        Init:{stats?.sideAInitPackets ?? 0} · Resp:{stats?.sideARespPackets ?? 0} · Data:{stats?.sideADataPackets ?? 0}
                        {(stats?.sideADroppedPackets ?? 0) > 0 ? ` · Drop:${stats?.sideADroppedPackets}` : ''}
                      </div>
                    </div>

                    <div className="md:col-span-1 flex justify-center">
                      <ArrowLeftRight className="w-4 h-4 text-slate-500" />
                    </div>

                    <div className="md:col-span-5 p-3 rounded-xl bg-slate-950/80 border border-slate-800">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold text-slate-100">
                          {nodeB?.name ?? '(Node Dihapus)'}
                        </span>
                        <span className={`text-[10px] font-mono ${sideBUp ? 'text-emerald-400' : 'text-slate-500'}`}>
                          {sideBUp ? 'ONLINE' : 'OFFLINE'}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-1">
                        {nodeB?.tunnelIp} → VPS:{tun.portB}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1 flex justify-between">
                        <span>RX {formatBytes(stats?.sideBRxBytes ?? 0)} / TX {formatBytes(stats?.sideBTxBytes ?? 0)}</span>
                        <span>{formatRelativeTime(stats?.sideBLastSeen)}</span>
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 mt-1">
                        Init:{stats?.sideBInitPackets ?? 0} · Resp:{stats?.sideBRespPackets ?? 0} · Data:{stats?.sideBDataPackets ?? 0}
                        {(stats?.sideBDroppedPackets ?? 0) > 0 ? ` · Drop:${stats?.sideBDroppedPackets}` : ''}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Controls */}
                <div className="flex lg:flex-col items-center justify-end gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setConfigTunnel(tun)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-300 border border-indigo-500/30 cursor-pointer"
                  >
                    <Terminal className="w-3.5 h-3.5" />
                    Config A & B
                  </button>
                  <button
                    type="button"
                    onClick={() => setProbingTunnel(tun)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 cursor-pointer"
                  >
                    <Activity className="w-3.5 h-3.5" />
                    Cek Koneksi
                  </button>
                  <button
                    type="button"
                    disabled={busyId === tun.id}
                    onClick={() => void handleToggleEnabled(tun)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer disabled:opacity-50 ${
                      tun.enabled
                        ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/30'
                        : 'bg-slate-800 hover:bg-slate-700 text-slate-300 border-slate-700'
                    }`}
                  >
                    <Power className="w-3.5 h-3.5" />
                    {tun.enabled ? 'Aktif' : 'Nonaktif'}
                  </button>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setEditingTunnel(tun);
                        setModalOpen(true);
                      }}
                      title="Edit Policy"
                      className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
                    >
                      <Edit3 className="w-4 h-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeletingTunnel(tun)}
                      title="Hapus Tunnel"
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <TunnelModal
        open={modalOpen}
        editingTunnel={editingTunnel}
        vault={vault}
        portRange={portRange}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveTunnel}
      />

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

      <TunnelConfigModal
        tunnel={configTunnel}
        vault={vault}
        onClose={() => setConfigTunnel(null)}
      />

      <ConfirmDialog
        open={Boolean(deletingTunnel)}
        title="Hapus Tunnel Blind UDP Relay?"
        message={`Socket UDP ${deletingTunnel?.portA} ↔ ${deletingTunnel?.portB} di VPS akan langsung ditutup dan koneksi WireGuard pada tunnel ini akan terputus.`}
        confirmLabel="Hapus Tunnel"
        danger
        loading={busyId === deletingTunnel?.id}
        onCancel={() => setDeletingTunnel(null)}
        onConfirm={() => void handleDeleteConfirm()}
      />
    </div>
  );
}
