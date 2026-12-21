import { useMemo, useState } from 'react';
import {
  Activity,
  Edit3,
  KeyRound,
  Plus,
  Search,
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
import { formatBytes } from '../generators/networkUtils';
import type { NodeItem, NodeRole, TunnelItem } from '../types/vault';

interface NodesPageProps {
  onExportNode: (node: NodeItem) => void;
}

export function NodesPage({ onExportNode }: NodesPageProps) {
  const { vault, relays, saveVault, refreshRelays } = useApp();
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

    // 1-step atomic flow: allocate VPS Blind UDP Relay + save node & tunnel together + open Dual-Side Config!
    const createdRelay = await apiClient.createRelay({ enabled: true });
    const newTunnel: TunnelItem = {
      id: crypto.randomUUID(),
      relayId: createdRelay.id,
      nodeAId: autoConnect.hubId,
      nodeBId: node.id,
      portA: createdRelay.portA,
      portB: createdRelay.portB,
      presharedKey: generatePresharedKey(),
      allowALanToB: autoConnect.allowHubLan,
      allowBLanToA: autoConnect.allowNodeLan,
      allowSpokeRoutingViaA: autoConnect.allowSpokeRouting,
      customAllowedAtoB: [],
      customAllowedBtoA: [],
      keepalive: vault.settings.defaultKeepalive || 25,
      enabled: true,
      description: `Auto-tunnel ke ${node.name}`,
      createdAt: new Date().toISOString(),
    };

    try {
      await saveVault((draft) => {
        draft.nodes.push(node);
        draft.tunnels.push(newTunnel);
        return draft;
      });
      await refreshRelays();
      setQuickTunnelConfig(newTunnel);
    } catch (err) {
      await apiClient.deleteRelay(createdRelay.id).catch(() => {});
      throw err;
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deletingNode) return;
    setDeletingBusy(true);
    setBannerError(null);
    try {
      // Remove any attached VPS relays first so UDP sockets are cleanly closed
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
    if (role === 'hub')
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    if (role === 'branch')
      return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
    return 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30';
  };

  const statusBadgeStyle = (state: ReturnType<typeof evaluateNodeStatus>['state']) => {
    switch (state) {
      case 'connected':
        return {
          wrap: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
          dot: 'bg-emerald-400 animate-pulse',
        };
      case 'partial':
        return {
          wrap: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
          dot: 'bg-amber-400',
        };
      case 'error':
        return {
          wrap: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
          dot: 'bg-rose-400',
        };
      case 'offline':
        return {
          wrap: 'bg-slate-800 text-slate-300 border-slate-700',
          dot: 'bg-slate-500',
        };
      default:
        return {
          wrap: 'bg-slate-900 text-slate-500 border-slate-800',
          dot: 'bg-slate-600',
        };
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Nodes (MikroTik, Server Pusat & Client)</h2>
          <p className="text-sm text-slate-400">
            Semua identitas node, subnet LAN, dan kunci WireGuard disimpan terenkripsi E2EE di Vault.
          </p>
        </div>
        <button
          onClick={() => {
            setEditingNode(null);
            setModalOpen(true);
          }}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          Tambah Node
        </button>
      </div>

      {bannerError && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
          {bannerError}
        </div>
      )}

      {/* Search & Filter */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Cari nama node, Tunnel IP, atau subnet LAN..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
          />
        </div>
        <div className="flex gap-1.5">
          {(['all', 'hub', 'branch', 'client'] as const).map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setRoleFilter(r)}
              className={`px-3 py-2 rounded-lg text-xs font-medium capitalize cursor-pointer border ${
                roleFilter === r
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                  : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
              }`}
            >
              {r === 'all' ? 'Semua' : r === 'hub' ? 'Pusat' : r === 'branch' ? 'Cabang' : 'Client'}
            </button>
          ))}
        </div>
      </div>

      {/* Nodes Table / Empty State */}
      {filteredNodes.length === 0 ? (
        <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-12 text-center">
          <Server className="w-10 h-10 text-slate-600 mx-auto mb-3" />
          <p className="text-slate-300 font-medium">
            {vault.nodes.length === 0 ? 'Belum ada Node VPN' : 'Tidak ada node yang cocok dengan filter'}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            Mulai dengan menambahkan <strong>MikroTik Pusat / Server Pusat</strong> (Role: Hub), lalu tambahkan Cabang & Client.
          </p>
        </div>
      ) : (
        <div className="bg-slate-900/60 border border-slate-800 rounded-2xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400 bg-slate-900/90">
                  <th className="px-4 py-3">Node & Role</th>
                  <th className="px-4 py-3">Status Koneksi</th>
                  <th className="px-4 py-3">Tunnel IP</th>
                  <th className="px-4 py-3">LAN Subnets</th>
                  <th className="px-4 py-3">Key / Peers</th>
                  <th className="px-4 py-3 text-right">Aksi</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-sm">
                {filteredNodes.map((node) => {
                  const attachedTunnels = vault.tunnels.filter(
                    (t) => t.nodeAId === node.id || t.nodeBId === node.id,
                  );
                  const conn = evaluateNodeStatus(node, vault, relays);
                  const badge = statusBadgeStyle(conn.state);
                  return (
                    <tr key={node.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-slate-100">{node.name}</span>
                          <span
                            className={`text-[10px] px-2 py-0.5 rounded-full border font-semibold uppercase ${roleBadge(node.role)}`}
                          >
                            {node.role}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          {node.platform === 'mikrotik_v7'
                            ? 'MikroTik ROS v7'
                            : node.platform === 'linux_server'
                            ? 'Linux Server'
                            : 'WireGuard Client'}
                          {node.notes ? ` · ${node.notes}` : ''}
                        </p>
                      </td>
                      <td className="px-4 py-3.5">
                        <span
                          className={`inline-flex items-center gap-1.5 text-[11px] px-2.5 py-0.5 rounded-full border font-semibold ${badge.wrap}`}
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${badge.dot}`} />
                          {conn.label}
                        </span>
                        <div className="text-[11px] text-slate-500 mt-1 font-mono">
                          {conn.totalTunnels === 0
                            ? 'Buat tunnel dulu'
                            : conn.lastSeen
                            ? `Aktif ${formatRelativeTime(conn.lastSeen)} · ${formatBytes(conn.totalRxBytes + conn.totalTxBytes)}`
                            : 'Belum ada paket masuk VPS'}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-emerald-300">{node.tunnelIp}</td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-300">
                        {node.lanSubnets.length > 0 ? node.lanSubnets.join(', ') : <span className="text-slate-600">—</span>}
                      </td>
                      <td className="px-4 py-3.5 text-xs">
                        <div className="flex items-center gap-1.5 text-slate-300">
                          <KeyRound className="w-3.5 h-3.5 text-amber-400" />
                          <span>{node.storePrivateKey ? 'Priv+Pub (E2EE)' : 'Pub Only'}</span>
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5">
                          {conn.activeTunnels}/{attachedTunnels.length} tunnel aktif
                        </div>
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          {attachedTunnels.length > 0 && (
                            <button
                              type="button"
                              onClick={() =>
                                setProbeContext({
                                  tunnels: attachedTunnels,
                                  initialId: attachedTunnels[0].id,
                                })
                              }
                              title="Uji & diagnosa koneksi WireGuard secara live"
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 cursor-pointer"
                            >
                              <Activity className="w-3.5 h-3.5" />
                              Cek
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onExportNode(node)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 cursor-pointer"
                          >
                            <Terminal className="w-3.5 h-3.5" />
                            Config
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setEditingNode(node);
                              setModalOpen(true);
                            }}
                            title="Edit node"
                            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
                          >
                            <Edit3 className="w-4 h-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeletingNode(node)}
                            title="Hapus node"
                            className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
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
