import { useMemo, useState } from 'react';
import {
  Activity,
  BarChart2,
  Edit3,
  KeyRound,
  Plus,
  Search,
  Send,
  Server,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useApp } from '../context/AppContext';
import { generatePresharedKey } from '../crypto/wireguardKeys';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { ConnectionProbeModal } from '../components/ConnectionProbeModal';
import { NodeModal, type AutoConnectHubOptions } from '../components/NodeModal';
import { TunnelConfigModal } from '../components/TunnelConfigModal';
import { evaluateNodeStatus, formatRelativeTime } from '../generators/connectionStatus';
import { formatLossPct } from '../generators/nodeMonitoring';
import { formatBytes } from '../generators/networkUtils';
import type { NodeItem, NodeRole, TunnelItem } from '../types/vault';

interface NodesPageProps {
  onExportNode: (node: NodeItem) => void;
  onPushMikroTik?: (node: NodeItem) => void;
  onOpenMonitoring?: (nodeId: string) => void;
}

export function NodesPage({ onExportNode, onPushMikroTik, onOpenMonitoring }: NodesPageProps) {
  const { vault, relays, architectureMode, hubStatus, saveVault, refreshRelays } = useApp();
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | NodeRole>('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingNode, setEditingNode] = useState<NodeItem | null>(null);
  const [deletingNode, setDeletingNode] = useState<NodeItem | null>(null);
  const [probeContext, setProbeContext] = useState<{ tunnels: TunnelItem[]; initialId: string } | null>(null);
  const [quickTunnelConfig, setQuickTunnelConfig] = useState<TunnelItem | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const filteredNodes = useMemo(() => {
    if (!vault) return [];
    const q = search.trim().toLowerCase();
    return vault.nodes.filter((n) => {
      if (roleFilter !== 'all' && n.role !== roleFilter) return false;
      if (!q) return true;
      return (
        n.name.toLowerCase().includes(q) ||
        n.tunnelIp.includes(q) ||
        n.lanSubnets.some((s) => s.includes(q)) ||
        n.notes.toLowerCase().includes(q)
      );
    });
  }, [vault, search, roleFilter]);

  if (!vault) return null;

  const handleSaveNode = async (node: NodeItem, autoConnect?: AutoConnectHubOptions) => {
    setBannerError(null);
    if (!autoConnect) {
      await saveVault((draft) => {
        const idx = draft.nodes.findIndex((n) => n.id === node.id);
        if (idx >= 0) {
          draft.nodes[idx] = node;
        } else {
          draft.nodes.push(node);
        }
        return draft;
      });
      return;
    }

    let relayId: string = crypto.randomUUID();
    let portA = vault.settings.hub?.listenPort || hubStatus?.hub.listenPort || 40000;
    let portB = portA;
    let allocatedRelayOnVPS = false;

    if (architectureMode === 'zero_knowledge') {
      const createdRelay = await apiClient.createRelay({ enabled: true });
      relayId = createdRelay.id;
      portA = createdRelay.portA;
      portB = createdRelay.portB;
      allocatedRelayOnVPS = true;
    }

    const newTunnel: TunnelItem = {
      id: crypto.randomUUID(),
      relayId,
      groupId: autoConnect.groupId,
      nodeAId: autoConnect.hubId,
      nodeBId: node.id,
      portA,
      portB,
      presharedKey: generatePresharedKey(),
      allowALanToB: autoConnect.allowHubLan,
      allowBLanToA: autoConnect.allowNodeLan,
      allowSpokeRoutingViaA: autoConnect.allowSpokeRouting,
      customAllowedAtoB: [],
      customAllowedBtoA: [],
      enforceFirewallAcl: false,
      enableNatToLan: node.role === 'client',
      keepalive: vault.settings.defaultKeepalive || 25,
      enabled: true,
      description: autoConnect.groupId ? '' : `Auto-tunnel ke ${node.name}`,
      createdAt: new Date().toISOString(),
    };

    try {
      await saveVault((draft) => {
        draft.nodes.push(node);
        draft.tunnels.push(newTunnel);
        return draft;
      });
      if (allocatedRelayOnVPS) {
        await refreshRelays();
      }
      setQuickTunnelConfig(newTunnel);
    } catch (err) {
      if (allocatedRelayOnVPS) {
        await apiClient.deleteRelay(relayId).catch(() => {});
      }
      throw err;
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deletingNode) return;
    setDeletingBusy(true);
    setBannerError(null);
    try {
      const attachedTunnels = vault.tunnels.filter(
        (t) => t.nodeAId === deletingNode.id || t.nodeBId === deletingNode.id,
      );
      for (const tun of attachedTunnels) {
        try {
          await apiClient.deleteRelay(tun.relayId);
        } catch {
          // ignore if relay already missing on VPS
        }
      }
      await saveVault((draft) => {
        draft.nodes = draft.nodes.filter((n) => n.id !== deletingNode.id);
        draft.tunnels = draft.tunnels.filter(
          (t) => t.nodeAId !== deletingNode.id && t.nodeBId !== deletingNode.id,
        );
        return draft;
      });
      await refreshRelays();
      setDeletingNode(null);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Gagal menghapus node.');
    } finally {
      setDeletingBusy(false);
    }
  };

  const roleBadge = (role: NodeRole) => {
    if (role === 'hub') return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20';
    if (role === 'branch') return 'bg-sky-500/10 text-sky-300 border-sky-500/20';
    return 'bg-zinc-800 text-zinc-300 border-zinc-700/80';
  };

  const statusTextStyle = (state: ReturnType<typeof evaluateNodeStatus>['state']) => {
    switch (state) {
      case 'connected':
        return { text: 'text-emerald-400', dot: 'bg-emerald-400 animate-pulse' };
      case 'partial':
        return { text: 'text-amber-400', dot: 'bg-amber-400' };
      case 'error':
        return { text: 'text-rose-400', dot: 'bg-rose-400' };
      case 'offline':
        return { text: 'text-zinc-400', dot: 'bg-zinc-600' };
      default:
        return { text: 'text-zinc-500', dot: 'bg-zinc-700' };
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100">Nodes</h2>
          <p className="text-sm text-zinc-400 mt-0.5">
            Kelola MikroTik Pusat, Cabang, Server, dan Client. Seluruh identitas & key tersimpan terenkripsi E2EE.
          </p>
        </div>
        <button
          onClick={() => {
            setEditingNode(null);
            setModalOpen(true);
          }}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Tambah Node
        </button>
      </div>

      {bannerError && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/25 text-sm text-rose-300">
          {bannerError}
        </div>
      )}

      {/* Search & Segmented Filter */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Cari nama node, Tunnel IP, atau subnet LAN..."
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
      </div>

      {/* Nodes Table */}
      {filteredNodes.length === 0 ? (
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-12 text-center">
          <Server className="w-8 h-8 text-zinc-600 mx-auto mb-3" />
          <p className="text-zinc-300 font-medium text-sm">
            {vault.nodes.length === 0 ? 'Belum ada Node VPN' : 'Tidak ada node yang cocok dengan filter'}
          </p>
          <p className="text-xs text-zinc-500 mt-1">
            Mulai dengan menambahkan <strong className="text-zinc-300">MikroTik Pusat / Server Pusat</strong> (Role: Hub), lalu tambahkan Cabang & Client.
          </p>
        </div>
      ) : (
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-zinc-800/80 text-[11px] text-zinc-500 bg-zinc-900/80">
                  <th className="px-5 py-3 font-medium">Node & Peran</th>
                  <th className="px-4 py-3 font-medium">Status Koneksi</th>
                  <th className="px-4 py-3 font-medium">Tunnel IP</th>
                  <th className="px-4 py-3 font-medium">LAN Subnets</th>
                  <th className="px-4 py-3 font-medium">Key / Tunnel</th>
                  <th className="px-5 py-3 text-right font-medium">Aksi</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60 text-sm tabular-nums">
                {filteredNodes.map((node) => {
                  const attachedTunnels = vault.tunnels.filter(
                    (t) => t.nodeAId === node.id || t.nodeBId === node.id,
                  );
                  const conn = evaluateNodeStatus(node, vault, relays, hubStatus);
                  const st = statusTextStyle(conn.state);
                  return (
                    <tr key={node.id} className="hover:bg-zinc-800/25 transition-colors">
                      <td className="px-5 py-3.5">
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-zinc-100">{node.name}</span>
                          <span
                            className={`text-[10px] px-2 py-0.5 rounded-md border font-medium uppercase ${roleBadge(node.role)}`}
                          >
                            {node.role}
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-500 mt-0.5">
                          {node.platform === 'mikrotik_v7'
                            ? 'MikroTik ROS v7'
                            : node.platform === 'linux_server'
                            ? 'Linux Server'
                            : 'WireGuard Client'}
                          {node.notes ? ` · ${node.notes}` : ''}
                        </p>
                      </td>
                      <td className="px-4 py-3.5">
                        <div className={`inline-flex items-center gap-1.5 text-xs font-medium ${st.text}`}>
                          <span className={`w-1.5 h-1.5 rounded-full ${st.dot}`} />
                          <span>{conn.label}</span>
                        </div>
                        <div className="text-[11px] text-zinc-500 mt-0.5 font-mono">
                          {conn.totalTunnels === 0
                            ? 'Belum terhubung tunnel'
                            : conn.lastSeen
                            ? `${formatRelativeTime(conn.lastSeen)} · ${formatBytes(conn.totalRxBytes + conn.totalTxBytes)}${
                                conn.lossPct !== null ? ` · Loss ${formatLossPct(conn.lossPct)}` : ''
                              }`
                            : 'Belum ada paket masuk'}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-zinc-200">{node.tunnelIp}</td>
                      <td className="px-4 py-3.5 font-mono text-xs text-zinc-400">
                        {node.lanSubnets.length > 0 ? node.lanSubnets.join(', ') : <span className="text-zinc-600">—</span>}
                      </td>
                      <td className="px-4 py-3.5 text-xs">
                        <div className="flex items-center gap-1.5 text-zinc-300">
                          <KeyRound className="w-3.5 h-3.5 text-zinc-500" />
                          <span>{node.storePrivateKey ? 'Priv+Pub' : 'Pub Only'}</span>
                        </div>
                        <div className="text-[11px] text-zinc-500 mt-0.5">
                          {conn.activeTunnels}/{attachedTunnels.length} tunnel aktif
                        </div>
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          {attachedTunnels.length > 0 && onOpenMonitoring && (
                            <button
                              type="button"
                              onClick={() => onOpenMonitoring(node.id)}
                              title="Lihat riwayat kualitas & downtime node ini"
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
                            >
                              <BarChart2 className="w-3.5 h-3.5 text-sky-400" />
                              Riwayat
                            </button>
                          )}
                          {attachedTunnels.length > 0 && (
                            <button
                              type="button"
                              onClick={() =>
                                setProbeContext({
                                  tunnels: attachedTunnels,
                                  initialId: attachedTunnels[0].id,
                                })
                              }
                              title="Uji & diagnosa koneksi"
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
                            >
                              <Activity className="w-3.5 h-3.5 text-emerald-400" />
                              Cek
                            </button>
                          )}
                          {node.platform === 'mikrotik_v7' && onPushMikroTik && (
                            <button
                              type="button"
                              onClick={() => onPushMikroTik(node)}
                              title="Push konfigurasi langsung ke MikroTik REST API (via Local UI)"
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-emerald-300 border border-emerald-500/30 transition-colors cursor-pointer"
                            >
                              <Send className="w-3.5 h-3.5" />
                              Push
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onExportNode(node)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
                          >
                            <Terminal className="w-3.5 h-3.5 text-zinc-400" />
                            Config
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setEditingNode(node);
                              setModalOpen(true);
                            }}
                            title="Edit node"
                            className="p-1.5 rounded-md text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800 transition-colors cursor-pointer"
                          >
                            <Edit3 className="w-4 h-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeletingNode(node)}
                            title="Hapus node"
                            className="p-1.5 rounded-md text-zinc-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors cursor-pointer"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <NodeModal
        open={modalOpen}
        editingNode={editingNode}
        vault={vault}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveNode}
      />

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

      <TunnelConfigModal
        tunnel={quickTunnelConfig}
        vault={vault}
        onClose={() => setQuickTunnelConfig(null)}
      />

      <ConfirmDialog
        open={Boolean(deletingNode)}
        title={`Hapus Node "${deletingNode?.name}"?`}
        message="Menghapus node ini juga akan memutus dan menghapus seluruh tunnel Blind UDP Relay yang terhubung dengannya di VPS."
        confirmLabel="Hapus Node"
        danger
        loading={deletingBusy}
        onCancel={() => setDeletingNode(null)}
        onConfirm={() => void handleDeleteConfirm()}
      />
    </div>
  );
}
