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
  const { vault, relays, architectureMode, hubStatus, portRange, saveVault, refreshRelays, refreshHubStatus } = useApp();
  const [modalOpen, setModalOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<TunnelItem | null>(null);
  const [deletingTunnel, setDeletingTunnel] = useState<TunnelItem | null>(null);
  const [probingTunnel, setProbingTunnel] = useState<TunnelItem | null>(null);
  const [configTunnel, setConfigTunnel] = useState<TunnelItem | null>(null);
  const [hubFilter, setHubFilter] = useState<string>('all');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!vault) return null;

  const hubs = vault.nodes.filter((n) => n.role === 'hub');
  const activeHubFilter = hubFilter !== 'all' && hubs.some((h) => h.id === hubFilter) ? hubFilter : 'all';
  const filteredTunnels =
    activeHubFilter === 'all'
      ? vault.tunnels
      : vault.tunnels.filter(
          (t) => t.nodeAId === activeHubFilter || t.nodeBId === activeHubFilter,
        );
  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const relayMap = new Map(relays.map((r) => [r.id, r]));
  const groupMap = new Map((vault.groups ?? []).map((g) => [g.id, g]));

  const handleSaveTunnel = async (input: TunnelFormInput, existing?: TunnelItem) => {
    setError(null);
    if (existing) {
      await saveVault((draft) => {
        const idx = draft.tunnels.findIndex((t) => t.id === existing.id);
        if (idx >= 0) {
          draft.tunnels[idx] = {
            ...draft.tunnels[idx],
            groupId: input.groupId,
            presharedKey: input.presharedKey,
            allowALanToB: input.allowALanToB,
            allowBLanToA: input.allowBLanToA,
            allowSpokeRoutingViaA: input.allowSpokeRoutingViaA,
            customAllowedAtoB: input.customAllowedAtoB,
            customAllowedBtoA: input.customAllowedBtoA,
            enforceFirewallAcl: input.enforceFirewallAcl,
            enableNatToLan: input.enableNatToLan,
            keepalive: input.keepalive,
            description: input.description,
          };
        }
        return draft;
      });
      return;
    }

    let relayId: string = crypto.randomUUID();
    let portA = vault.settings.hub?.listenPort || hubStatus?.hub.listenPort || portRange.min || 40000;
    let portB = portA;
    let allocatedOnVPS = false;

    if (architectureMode === 'zero_knowledge') {
      const createdRelay = await apiClient.createRelay({
        portA: input.customPortA,
        portB: input.customPortB,
        enabled: true,
      });
      relayId = createdRelay.id;
      portA = createdRelay.portA;
      portB = createdRelay.portB;
      allocatedOnVPS = true;
    }

    const createdTunnel: TunnelItem = {
      id: crypto.randomUUID(),
      relayId,
      groupId: input.groupId,
      nodeAId: input.nodeAId,
      nodeBId: input.nodeBId,
      portA,
      portB,
      presharedKey: input.presharedKey,
      allowALanToB: input.allowALanToB,
      allowBLanToA: input.allowBLanToA,
      allowSpokeRoutingViaA: input.allowSpokeRoutingViaA,
      customAllowedAtoB: input.customAllowedAtoB,
      customAllowedBtoA: input.customAllowedBtoA,
      enforceFirewallAcl: input.enforceFirewallAcl,
      enableNatToLan: input.enableNatToLan,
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
      if (allocatedOnVPS) {
        await refreshRelays();
      }
      setConfigTunnel(createdTunnel);
    } catch (err) {
      if (allocatedOnVPS) {
        await apiClient.deleteRelay(relayId).catch(() => {});
      }
      throw err;
    }
  };

  const handleToggleEnabled = async (tun: TunnelItem) => {
    setBusyId(tun.id);
    setError(null);
    try {
      const nextEnabled = !tun.enabled;
      if (architectureMode === 'zero_knowledge') {
        await apiClient.patchRelay(tun.relayId, { enabled: nextEnabled });
      }
      await saveVault((draft) => {
        const target = draft.tunnels.find((t) => t.id === tun.id);
        if (target) target.enabled = nextEnabled;
        return draft;
      });
      if (architectureMode === 'vps_hub') {
        await refreshHubStatus();
      } else {
        await refreshRelays();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal mengubah status tunnel.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deletingTunnel) return;
    setBusyId(deletingTunnel.id);
    setError(null);
    try {
      if (architectureMode === 'zero_knowledge') {
        await apiClient.deleteRelay(deletingTunnel.relayId).catch(() => {});
      }
      await saveVault((draft) => {
        draft.tunnels = draft.tunnels.filter((t) => t.id !== deletingTunnel.id);
        return draft;
      });
      if (architectureMode === 'vps_hub') {
        await refreshHubStatus();
      } else {
        await refreshRelays();
      }
      setDeletingTunnel(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menghapus tunnel.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100">Tunnels & Blind Relay</h2>
          <p className="text-sm text-zinc-400 mt-0.5">
            Hubungkan Pusat ↔ Cabang atau Client lewat pasangan port UDP anonim di VPS.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void refreshRelays()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <button
            type="button"
            disabled={vault.nodes.length < 2}
            onClick={() => {
              setEditingTunnel(null);
              setModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer disabled:opacity-40"
          >
            <Plus className="w-3.5 h-3.5" />
            Buat Tunnel
          </button>
        </div>
      </div>

      {vault.nodes.length < 2 && (
        <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-xs text-amber-200/90">
          Tambahkan minimal <strong>2 Node</strong> di menu Nodes (misal: 1 MikroTik Pusat + 1 Cabang/Client) sebelum membuat tunnel.
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/25 text-sm text-rose-300">
          {error}
        </div>
      )}

      {hubs.length > 1 && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-zinc-500">Filter Gateway:</span>
          <div className="inline-flex flex-wrap p-1 rounded-lg bg-zinc-900 border border-zinc-800/80 gap-1">
            <button
              type="button"
              onClick={() => setHubFilter('all')}
              className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                activeHubFilter === 'all'
                  ? 'bg-zinc-800 text-zinc-100'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Semua Gateway ({vault.tunnels.length})
            </button>
            {hubs.map((h) => {
              const count = vault.tunnels.filter(
                (t) => t.nodeAId === h.id || t.nodeBId === h.id,
              ).length;
              return (
                <button
                  key={h.id}
                  type="button"
                  onClick={() => setHubFilter(h.id)}
                  className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                    activeHubFilter === h.id
                      ? 'bg-zinc-800 text-emerald-300'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {h.name} ({count})
                </button>
              );
            })}
          </div>
        </div>
      )}

      {vault.tunnels.length === 0 ? (
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-12 text-center">
          <Cable className="w-8 h-8 text-zinc-600 mx-auto mb-3" />
          <p className="text-zinc-300 font-medium text-sm">Belum ada Tunnel Blind UDP Relay</p>
          <p className="text-xs text-zinc-500 mt-1">
            Setiap tunnel mengalokasikan sepasang port UDP di VPS untuk meneruskan paket WireGuard terenkripsi E2EE.
          </p>
        </div>
      ) : filteredTunnels.length === 0 ? (
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-10 text-center">
          <Cable className="w-7 h-7 text-zinc-600 mx-auto mb-2.5" />
          <p className="text-zinc-300 font-medium text-sm">
            Belum ada tunnel terhubung ke {nodeMap.get(activeHubFilter)?.name ?? 'gateway ini'}
          </p>
          <p className="text-xs text-zinc-500 mt-1">
            Klik <strong>Buat Tunnel</strong> untuk menghubungkan Cabang atau Client ke gateway ini.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {filteredTunnels.map((tun) => {
            const nodeA = nodeMap.get(tun.nodeAId);
            const nodeB = nodeMap.get(tun.nodeBId);
            const rel = relayMap.get(tun.relayId);
            const stats = rel?.stats;
            const isRunning = Boolean(tun.enabled && rel?.enabled);
            const sideAUp = Boolean(isRunning && stats?.sideAConnected);
            const sideBUp = Boolean(isRunning && stats?.sideBConnected);
            const diag = evaluateTunnelDiagnosis(tun, stats, nodeA, nodeB, isRunning);
            const rttLabel = formatRttMs(stats?.handshakeRttMs);

            const statusColor =
              diag.severity === 'ok'
                ? 'text-emerald-400'
                : diag.severity === 'warn'
                ? 'text-amber-400'
                : diag.severity === 'error'
                ? 'text-rose-400'
                : 'text-zinc-500';

            const dotClass =
              diag.severity === 'ok'
                ? 'bg-emerald-400 animate-pulse'
                : diag.severity === 'warn'
                ? 'bg-amber-400'
                : diag.severity === 'error'
                ? 'bg-rose-400'
                : 'bg-zinc-600';

            return (
              <div
                key={tun.id}
                className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-4"
              >
                {/* Top Row: Status + Metadata + Clean Action Bar */}
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                    <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${statusColor}`}>
                      <span className={`w-2 h-2 rounded-full ${dotClass}`} />
                      {diag.badgeLabel}
                    </span>
                    <span className="text-zinc-700">·</span>
                    <span className="font-mono text-xs text-zinc-300 bg-zinc-950 border border-zinc-800 px-2 py-0.5 rounded">
                      UDP {tun.portA} ↔ {tun.portB}
                    </span>
                    {stats?.lastHandshakeAt && (
                      <span className="text-xs text-zinc-500 font-mono">
                        HS {formatRelativeTime(stats.lastHandshakeAt)}
                        {rttLabel ? ` · ${rttLabel}` : ''}
                      </span>
                    )}
                    {tun.groupId && groupMap.get(tun.groupId) && (
                      <span className="text-[11px] px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/25 font-medium">
                        Grup: {groupMap.get(tun.groupId)?.name}
                      </span>
                    )}
                    {tun.allowSpokeRoutingViaA && !tun.groupId && (
                      <span className="text-[11px] px-2 py-0.5 rounded bg-zinc-800 text-zinc-300 border border-zinc-700/70">
                        Inter-Branch
                      </span>
                    )}
                    {tun.description && (
                      <span className="text-xs text-zinc-500 truncate">{tun.description}</span>
                    )}
                  </div>

                  {/* Clean Restrained Action Bar */}
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setConfigTunnel(tun)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
                    >
                      <Terminal className="w-3.5 h-3.5 text-zinc-400" />
                      Config A & B
                    </button>
                    <button
                      type="button"
                      onClick={() => setProbingTunnel(tun)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
                    >
                      <Activity className="w-3.5 h-3.5 text-emerald-400" />
                      Cek Koneksi
                    </button>
                    <button
                      type="button"
                      disabled={busyId === tun.id}
                      onClick={() => void handleToggleEnabled(tun)}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium border transition-colors cursor-pointer disabled:opacity-50 ${
                        tun.enabled
                          ? 'bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border-emerald-500/25'
                          : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-400 border-zinc-800'
                      }`}
                    >
                      <Power className="w-3.5 h-3.5" />
                      {tun.enabled ? 'Aktif' : 'Nonaktif'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setEditingTunnel(tun);
                        setModalOpen(true);
                      }}
                      title="Edit Policy"
                      className="p-1.5 rounded-md text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                    >
                      <Edit3 className="w-4 h-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeletingTunnel(tun)}
                      title="Hapus Tunnel"
                      className="p-1.5 rounded-md text-zinc-500 hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                {/* Inline Diagnostic Strip when not fully connected */}
                {isRunning && diag.severity !== 'ok' && (
                  <div
                    className={`px-3.5 py-2 rounded-lg text-xs flex items-start gap-2 border ${
                      diag.severity === 'error'
                        ? 'bg-rose-500/10 border-rose-500/25 text-rose-200'
                        : 'bg-zinc-950/90 border-zinc-800 text-zinc-300'
                    }`}
                  >
                    <AlertTriangle
                      className={`w-3.5 h-3.5 shrink-0 mt-0.5 ${
                        diag.severity === 'error' ? 'text-rose-400' : 'text-amber-400'
                      }`}
                    />
                    <span>{diag.headline}</span>
                  </div>
                )}

                {/* Side A <-> Side B Telemetry */}
                <div className="grid grid-cols-1 md:grid-cols-11 gap-2.5 items-center tabular-nums">
                  <div className="md:col-span-5 p-3.5 rounded-lg bg-zinc-950/80 border border-zinc-800/80">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-100">
                        {nodeA?.name ?? '(Node Dihapus)'}
                      </span>
                      <span className={`text-[10px] font-mono ${sideAUp ? 'text-emerald-400' : 'text-zinc-600'}`}>
                        {sideAUp ? 'ONLINE' : 'OFFLINE'}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-zinc-400 mt-1">
                      {nodeA?.tunnelIp} → VPS:{tun.portA}
                    </div>
                    <div className="text-[11px] text-zinc-500 mt-1.5 flex justify-between">
                      <span>RX {formatBytes(stats?.sideARxBytes ?? 0)} · TX {formatBytes(stats?.sideATxBytes ?? 0)}</span>
                      <span>{formatRelativeTime(stats?.sideALastSeen)}</span>
                    </div>
                    <div className="text-[10px] font-mono text-zinc-600 mt-1">
                      Init {stats?.sideAInitPackets ?? 0} · Resp {stats?.sideARespPackets ?? 0} · Data {stats?.sideADataPackets ?? 0}
                      {(stats?.sideADroppedPackets ?? 0) > 0 ? ` · Drop ${stats?.sideADroppedPackets}` : ''}
                    </div>
                  </div>

                  <div className="md:col-span-1 flex justify-center">
                    <ArrowLeftRight className="w-4 h-4 text-zinc-600" />
                  </div>

                  <div className="md:col-span-5 p-3.5 rounded-lg bg-zinc-950/80 border border-zinc-800/80">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-100">
                        {nodeB?.name ?? '(Node Dihapus)'}
                      </span>
                      <span className={`text-[10px] font-mono ${sideBUp ? 'text-emerald-400' : 'text-zinc-600'}`}>
                        {sideBUp ? 'ONLINE' : 'OFFLINE'}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-zinc-400 mt-1">
                      {nodeB?.tunnelIp} → VPS:{tun.portB}
                    </div>
                    <div className="text-[11px] text-zinc-500 mt-1.5 flex justify-between">
                      <span>RX {formatBytes(stats?.sideBRxBytes ?? 0)} · TX {formatBytes(stats?.sideBTxBytes ?? 0)}</span>
                      <span>{formatRelativeTime(stats?.sideBLastSeen)}</span>
                    </div>
                    <div className="text-[10px] font-mono text-zinc-600 mt-1">
                      Init {stats?.sideBInitPackets ?? 0} · Resp {stats?.sideBRespPackets ?? 0} · Data {stats?.sideBDataPackets ?? 0}
                      {(stats?.sideBDroppedPackets ?? 0) > 0 ? ` · Drop ${stats?.sideBDroppedPackets}` : ''}
                    </div>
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
