import { useState } from 'react';
import {
  Edit3,
  Layers,
  Plus,
  Router,
  Send,
  ShieldCheck,
  Smartphone,
  Terminal,
  Trash2,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { GroupModal, type GroupPreset } from '../components/GroupModal';
import type { AccessGroup, NodeItem } from '../types/vault';

interface GroupsPageProps {
  onSyncHub: (hubNode: NodeItem) => void;
  onPushHub?: (hubNode: NodeItem) => void;
}

export function GroupsPage({ onSyncHub, onPushHub }: GroupsPageProps) {
  const { vault, relays, architectureMode, saveVault } = useApp();
  const [modalOpen, setModalOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<AccessGroup | null>(null);
  const [preset, setPreset] = useState<GroupPreset>(null);
  const [hubFilter, setHubFilter] = useState<string>('all');
  const [deletingGroup, setDeletingGroup] = useState<AccessGroup | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!vault) return null;

  const groups = vault.groups ?? [];
  const hubs = vault.nodes.filter((n) => n.role === 'hub');
  const activeHubFilter = hubFilter !== 'all' && hubs.some((h) => h.id === hubFilter) ? hubFilter : 'all';
  const filteredGroups =
    activeHubFilter === 'all'
      ? groups
      : groups.filter((g) => g.hubNodeId === activeHubFilter);
  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const relayMap = new Map(relays.map((r) => [r.id, r]));

  const handleSaveGroup = async (group: AccessGroup) => {
    setError(null);
    await saveVault((draft) => {
      const list = draft.groups ?? [];
      const idx = list.findIndex((g) => g.id === group.id);
      if (idx >= 0) {
        list[idx] = group;
      } else {
        list.push(group);
      }
      draft.groups = list;
      return draft;
    });
  };

  const handleDeleteConfirm = async () => {
    if (!deletingGroup) return;
    setBusy(true);
    setError(null);
    try {
      await saveVault((draft) => {
        draft.groups = (draft.groups ?? []).filter((g) => g.id !== deletingGroup.id);
        // Unlink groupId from existing tunnels safely without stopping live UDP relays
        draft.tunnels = draft.tunnels.map((t) =>
          t.groupId === deletingGroup.id ? { ...t, groupId: undefined } : t,
        );
        return draft;
      });
      setDeletingGroup(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menghapus grup.');
    } finally {
      setBusy(false);
    }
  };

  const openCreate = (p: GroupPreset) => {
    setEditingGroup(null);
    setPreset(p);
    setModalOpen(true);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100">Grup Tunnel (Gateway Access)</h2>
          <p className="text-sm text-zinc-400 mt-0.5">
            Atur izin akses lokal Pusat & Cabang per grup ala NetBird. Firewall ACL & NAT MikroTik Pusat otomatis ter-generate rapi.
          </p>
        </div>
        <button
          type="button"
          disabled={hubs.length === 0}
          onClick={() => openCreate(null)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer disabled:opacity-40"
        >
          <Plus className="w-3.5 h-3.5" />
          Buat Grup Tunnel
        </button>
      </div>

      {hubs.length === 0 && (
        <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-xs text-amber-200/90">
          Tambahkan minimal 1 Node <strong>Hub / Pusat</strong> di menu Nodes terlebih dahulu sebelum membuat Grup Tunnel.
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
              Semua Gateway ({groups.length})
            </button>
            {hubs.map((h) => {
              const count = groups.filter((g) => g.hubNodeId === h.id).length;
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

      {groups.length === 0 ? (
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-8 sm:p-10 text-center space-y-5">
          <div>
            <Layers className="w-8 h-8 text-zinc-600 mx-auto mb-3" />
            <p className="text-sm font-medium text-zinc-200">Belum ada Grup Tunnel</p>
            <p className="text-xs text-zinc-500 mt-1 max-w-lg mx-auto leading-relaxed">
              Buat grup agar setiap kali Anda menambah HP/Laptop atau MikroTik Cabang, cukup pilih grupnya — target IP lokal yang diizinkan, Firewall ACL (accept di atas drop), dan Auto-NAT akan langsung terpasang otomatis.
            </p>
          </div>
          {hubs.length > 0 && (
            <div className="flex flex-wrap justify-center gap-3">
              <button
                type="button"
                onClick={() => openCreate('end_user_whitelist')}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-100 border border-zinc-700/80 transition-colors cursor-pointer"
              >
                <Smartphone className="w-4 h-4 text-emerald-400" />
                + Template Grup End-User (Whitelist IP Pusat)
              </button>
              <button
                type="button"
                onClick={() => openCreate('branch_mikrotik')}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-100 border border-zinc-700/80 transition-colors cursor-pointer"
              >
                <Router className="w-4 h-4 text-sky-400" />
                + Template Grup MikroTik Cabang (Site-to-Site)
              </button>
            </div>
          )}
        </div>
      ) : filteredGroups.length === 0 ? (
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-8 text-center space-y-3">
          <p className="text-sm font-medium text-zinc-200">
            Belum ada Grup Tunnel untuk gateway {nodeMap.get(activeHubFilter)?.name ?? 'ini'}
          </p>
          <p className="text-xs text-zinc-500">
            Klik tombol di bawah untuk membuat grup khusus gateway ini.
          </p>
          <button
            type="button"
            onClick={() => openCreate(null)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Buat Grup untuk {nodeMap.get(activeHubFilter)?.name ?? 'Gateway'}
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {filteredGroups.map((grp) => {
            const hub = nodeMap.get(grp.hubNodeId);
            const memberTunnels = vault.tunnels.filter((t) => t.groupId === grp.id);

            const hubAccessSummary =
              grp.hubAccessMode === 'gateway_only'
                ? `Hanya Gateway (${hub?.tunnelIp ?? '10.100.0.1'})`
                : grp.hubAccessMode === 'all_hub_lan'
                ? hub && hub.lanSubnets.length > 0
                  ? `Seluruh LAN Pusat (${hub.lanSubnets.join(', ')})`
                  : 'Seluruh LAN Pusat (belum diisi di Node Pusat)'
                : grp.allowedHubTargets.join(', ');

            return (
              <div
                key={grp.id}
                className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between gap-4"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="text-sm font-semibold text-zinc-100">{grp.name}</h3>
                        <span className="text-[11px] font-mono text-zinc-400 bg-zinc-950 border border-zinc-800 px-2 py-0.5 rounded">
                          {memberTunnels.length} anggota
                        </span>
                      </div>
                      <p className="text-xs text-zinc-500 mt-0.5">
                        Gateway: <span className="text-zinc-300 font-medium">{hub?.name ?? '(Hub Dihapus)'}</span>
                        {grp.description ? ` · ${grp.description}` : ''}
                      </p>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={() => {
                          setEditingGroup(grp);
                          setPreset(null);
                          setModalOpen(true);
                        }}
                        title="Edit Grup"
                        className="p-1.5 rounded-md text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                      >
                        <Edit3 className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeletingGroup(grp)}
                        title="Hapus Grup"
                        className="p-1.5 rounded-md text-zinc-500 hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {/* Policy Summary Grid */}
                  <div className="p-3.5 rounded-lg bg-zinc-950/90 border border-zinc-800/80 space-y-2 text-xs">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-zinc-500">Akses Lokal Pusat:</span>
                      <span className="font-mono text-emerald-400 text-right">{hubAccessSummary}</span>
                    </div>
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-zinc-500">Akses Lokal Cabang (MikroTik):</span>
                      <span className="text-zinc-300">
                        {grp.allowMemberLan ? 'Diizinkan (Site-to-Site)' : 'Tidak (End-User Only)'}
                        {grp.allowInterMember ? ' · Inter-Cabang' : ''}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-zinc-800/70">
                      <span
                        className={`inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded border ${
                          grp.enforceFirewallAcl
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                            : 'bg-zinc-900 text-zinc-500 border-zinc-800'
                        }`}
                      >
                        <ShieldCheck className="w-3 h-3" />
                        {grp.enforceFirewallAcl ? 'Strict Firewall ACL' : 'Firewall ACL Off'}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded border ${
                          grp.enableNatToLan
                            ? 'bg-zinc-800 text-zinc-200 border-zinc-700'
                            : 'bg-zinc-900 text-zinc-500 border-zinc-800'
                        }`}
                      >
                        {grp.enableNatToLan ? 'Auto-NAT LAN Aktif' : 'NAT Off'}
                      </span>
                    </div>
                  </div>

                  {/* Member Chips */}
                  <div className="flex flex-wrap gap-1.5">
                    {memberTunnels.length === 0 ? (
                      <span className="text-[11px] text-zinc-600">
                        Belum ada anggota — pilih grup ini saat tambah Node atau Edit Tunnel.
                      </span>
                    ) : (
                      memberTunnels.map((t) => {
                        const member = nodeMap.get(t.nodeBId);
                        const rel = relayMap.get(t.relayId);
                        const up = Boolean(t.enabled && rel?.enabled && rel.stats.diagnosis === 'CONNECTED_E2EE');
                        return (
                          <span
                            key={t.id}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] bg-zinc-950 border border-zinc-800 text-zinc-300"
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${up ? 'bg-emerald-400' : 'bg-zinc-600'}`}
                            />
                            <span>{member?.name ?? 'Node'}</span>
                            <span className="font-mono text-zinc-500">{member?.tunnelIp}</span>
                          </span>
                        );
                      })
                    )}
                  </div>
                </div>

                {/* Footer Action: 1-Click Push API / Sync Script (or Auto-Sync in VPS Hub Mode) */}
                {hub && (
                  <div className="pt-2 border-t border-zinc-800/70 flex flex-wrap items-center justify-between gap-2">
                    {architectureMode === 'vps_hub' ? (
                      <>
                        <span className="text-[11px] text-emerald-400/90">
                          Mode VPS Hub: izin grup otomatis diterapkan di VPS tanpa perlu ubah MikroTik Pusat.
                        </span>
                        <button
                          type="button"
                          onClick={() => onSyncHub(hub)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 transition-colors cursor-pointer shrink-0"
                        >
                          <Terminal className="w-3.5 h-3.5 text-zinc-400" />
                          Config {hub.name}
                        </button>
                      </>
                    ) : (
                      <>
                        <span className="text-[11px] text-zinc-500">
                          Setelah ubah izin grup, push via API atau sync 1x ke Gateway Pusat.
                        </span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          {onPushHub && hub.platform === 'mikrotik_v7' && (
                            <button
                              type="button"
                              onClick={() => onPushHub(hub)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer"
                            >
                              <Send className="w-3.5 h-3.5" />
                              Push API
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onSyncHub(hub)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700/80 transition-colors cursor-pointer"
                          >
                            <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                            Sync Script
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <GroupModal
        open={modalOpen}
        editingGroup={editingGroup}
        preset={preset}
        defaultHubId={activeHubFilter !== 'all' ? activeHubFilter : undefined}
        vault={vault}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveGroup}
      />

      <ConfirmDialog
        open={Boolean(deletingGroup)}
        title={`Hapus Grup "${deletingGroup?.name}"?`}
        message="Tunnel yang sedang aktif TIDAK akan dihapus — tunnel anggota hanya akan dilepas dari grup ini dan kembali memakai pengaturan custom."
        confirmLabel="Hapus Grup"
        danger
        loading={busy}
        onCancel={() => setDeletingGroup(null)}
        onConfirm={() => void handleDeleteConfirm()}
      />
    </div>
  );
}
