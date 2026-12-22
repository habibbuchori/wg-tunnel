import React, { useEffect, useState } from 'react';
import { Layers, RefreshCw, Shield, X } from 'lucide-react';
import { generatePresharedKey, isValidWireGuardKey } from '../crypto/wireguardKeys';
import { normalizeTargetCidr } from '../generators/networkUtils';
import type { TunnelItem, VaultData } from '../types/vault';

export interface TunnelFormInput {
  groupId?: string;
  nodeAId: string;
  nodeBId: string;
  presharedKey: string;
  allowALanToB: boolean;
  allowBLanToA: boolean;
  allowSpokeRoutingViaA: boolean;
  customAllowedAtoB: string[];
  customAllowedBtoA: string[];
  enforceFirewallAcl: boolean;
  enableNatToLan: boolean;
  keepalive: number;
  description: string;
  customPortA?: number;
  customPortB?: number;
}

interface TunnelModalProps {
  open: boolean;
  editingTunnel: TunnelItem | null;
  vault: VaultData;
  portRange: { min: number; max: number };
  onClose: () => void;
  onSave: (input: TunnelFormInput, existing?: TunnelItem) => Promise<void>;
}

export function TunnelModal({
  open,
  editingTunnel,
  vault,
  portRange,
  onClose,
  onSave,
}: TunnelModalProps) {
  const groups = vault.groups ?? [];

  const [groupId, setGroupId] = useState('');
  const [nodeAId, setNodeAId] = useState('');
  const [nodeBId, setNodeBId] = useState('');
  const [presharedKey, setPresharedKey] = useState('');
  const [allowALanToB, setAllowALanToB] = useState(true);
  const [allowBLanToA, setAllowBLanToA] = useState(false);
  const [allowSpokeRoutingViaA, setAllowSpokeRoutingViaA] = useState(false);
  const [hubWhitelistRaw, setHubWhitelistRaw] = useState('');
  const [memberExtraRaw, setMemberExtraRaw] = useState('');
  const [enforceFirewallAcl, setEnforceFirewallAcl] = useState(true);
  const [enableNatToLan, setEnableNatToLan] = useState(true);
  const [keepalive, setKeepalive] = useState(25);
  const [description, setDescription] = useState('');
  const [useCustomPorts, setUseCustomPorts] = useState(false);
  const [customPortA, setCustomPortA] = useState('');
  const [customPortB, setCustomPortB] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    setError(null);
    if (editingTunnel) {
      setGroupId(editingTunnel.groupId ?? '');
      setNodeAId(editingTunnel.nodeAId);
      setNodeBId(editingTunnel.nodeBId);
      setPresharedKey(editingTunnel.presharedKey);
      setAllowALanToB(editingTunnel.allowALanToB);
      setAllowBLanToA(editingTunnel.allowBLanToA);
      setAllowSpokeRoutingViaA(editingTunnel.allowSpokeRoutingViaA);
      setHubWhitelistRaw(editingTunnel.customAllowedBtoA.join(', '));
      setMemberExtraRaw(editingTunnel.customAllowedAtoB.join(', '));
      setEnforceFirewallAcl(Boolean(editingTunnel.enforceFirewallAcl));
      setEnableNatToLan(Boolean(editingTunnel.enableNatToLan));
      setKeepalive(editingTunnel.keepalive || 25);
      setDescription(editingTunnel.description || '');
      setUseCustomPorts(false);
    } else {
      const firstGroup = (vault.groups ?? [])[0];
      const hub =
        (firstGroup && vault.nodes.find((n) => n.id === firstGroup.hubNodeId)) ||
        vault.nodes.find((n) => n.role === 'hub') ||
        vault.nodes[0];
      const other = vault.nodes.find((n) => n.id !== hub?.id);
      setGroupId(firstGroup?.id ?? '');
      setNodeAId(hub?.id ?? '');
      setNodeBId(other?.id ?? '');
      setPresharedKey(generatePresharedKey());
      setAllowALanToB(false);
      setAllowBLanToA(other?.role === 'branch');
      setAllowSpokeRoutingViaA(other?.role === 'branch');
      setHubWhitelistRaw('');
      setMemberExtraRaw('');
      setEnforceFirewallAcl(true);
      setEnableNatToLan(other?.role !== 'branch');
      setKeepalive(vault.settings.defaultKeepalive || 25);
      setDescription('');
      setUseCustomPorts(false);
      setCustomPortA('');
      setCustomPortB('');
    }
  }, [open, editingTunnel, vault]);

  if (!open) return null;

  const hubs = vault.nodes.filter((n) => n.role === 'hub');
  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const nodeA = nodeMap.get(nodeAId);
  const nodeB = nodeMap.get(nodeBId);
  const availableGroups = editingTunnel
    ? groups.filter((g) => g.hubNodeId === nodeAId)
    : groups;
  const selectedGroup = groups.find((g) => g.id === groupId);
  const isNodeBEndUser = nodeB?.role === 'client';

  const handleGroupChange = (newGroupId: string) => {
    setGroupId(newGroupId);
    const grp = groups.find((g) => g.id === newGroupId);
    if (grp && !editingTunnel) {
      setNodeAId(grp.hubNodeId);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!nodeAId || !nodeBId) {
      setError('Pilih kedua node (Gateway Pusat dan Anggota/User).');
      return;
    }
    if (nodeAId === nodeBId) {
      setError('Gateway Pusat dan Anggota tidak boleh node yang sama.');
      return;
    }
    if (!editingTunnel) {
      const dup = vault.tunnels.find(
        (t) =>
          (t.nodeAId === nodeAId && t.nodeBId === nodeBId) ||
          (t.nodeAId === nodeBId && t.nodeBId === nodeAId),
      );
      if (dup) {
        setError('Tunnel antara kedua node tersebut sudah ada.');
        return;
      }
    }

    if (presharedKey.trim() && !isValidWireGuardKey(presharedKey.trim())) {
      setError('PresharedKey (PSK) tidak valid (harus 44 karakter Base64 atau kosongkan).');
      return;
    }

    const parsedHubWhitelist: string[] = [];
    const parsedMemberExtra: string[] = [];
    if (!selectedGroup) {
      for (const raw of hubWhitelistRaw.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean)) {
        const norm = normalizeTargetCidr(raw);
        if (!norm) {
          setError(`Target lokal Pusat tidak valid: "${raw}" (contoh: 192.168.0.111 atau 192.168.0.0/23).`);
          return;
        }
        parsedHubWhitelist.push(norm);
      }
      if (!isNodeBEndUser) {
        for (const raw of memberExtraRaw.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean)) {
          const norm = normalizeTargetCidr(raw);
          if (!norm) {
            setError(`Subnet lokal cabang tidak valid: "${raw}".`);
            return;
          }
          parsedMemberExtra.push(norm);
        }
      }
    }

    let pA: number | undefined;
    let pB: number | undefined;
    if (!editingTunnel && useCustomPorts) {
      pA = Number(customPortA);
      pB = Number(customPortB);
      if (
        !Number.isInteger(pA) ||
        !Number.isInteger(pB) ||
        pA === pB ||
        pA < portRange.min ||
        pA > portRange.max ||
        pB < portRange.min ||
        pB > portRange.max
      ) {
        setError(`Custom port harus berbeda dan berada di rentang ${portRange.min}-${portRange.max}.`);
        return;
      }
    }

    setSubmitting(true);
    try {
      await onSave(
        {
          groupId: selectedGroup?.id,
          nodeAId,
          nodeBId,
          presharedKey: presharedKey.trim(),
          allowALanToB: selectedGroup ? selectedGroup.hubAccessMode === 'all_hub_lan' : allowALanToB,
          allowBLanToA: selectedGroup ? selectedGroup.allowMemberLan : (!isNodeBEndUser && allowBLanToA),
          allowSpokeRoutingViaA: selectedGroup ? selectedGroup.allowInterMember : allowSpokeRoutingViaA,
          customAllowedAtoB: selectedGroup ? [] : parsedMemberExtra,
          customAllowedBtoA: selectedGroup ? [] : parsedHubWhitelist,
          enforceFirewallAcl: selectedGroup ? selectedGroup.enforceFirewallAcl : enforceFirewallAcl,
          enableNatToLan: selectedGroup ? selectedGroup.enableNatToLan : enableNatToLan,
          keepalive: Number(keepalive) || 25,
          description: description.trim(),
          customPortA: pA,
          customPortB: pB,
        },
        editingTunnel ?? undefined,
      );
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menyimpan tunnel.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
      <div className="bg-zinc-900 border border-zinc-800 rounded-2xl max-w-xl w-full p-6 shadow-2xl my-8">
        <div className="flex items-center justify-between mb-5">
          <div>
            <h2 className="text-base font-semibold text-zinc-100">
              {editingTunnel ? 'Edit Policy Tunnel' : 'Buat Tunnel Blind UDP Relay'}
            </h2>
            <p className="text-xs text-zinc-400">
              Pilih Grup Tunnel ala NetBird atau atur izin akses lokal Pusat & Cabang secara langsung.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {/* Group Selector */}
          {(availableGroups.length > 0 || (editingTunnel && groupId)) && (
            <div className="p-3.5 rounded-xl bg-zinc-950/90 border border-zinc-800 space-y-2">
              <label className="flex items-center gap-1.5 text-xs font-medium text-emerald-400">
                <Layers className="w-3.5 h-3.5" />
                Grup Tunnel (Izin Akses Otomatis)
              </label>
              <select
                value={groupId}
                onChange={(e) => handleGroupChange(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 text-sm text-zinc-100"
              >
                <option value="">-- Custom (Atur Manual per Tunnel) --</option>
                {availableGroups.map((g) => {
                  const hubName = nodeMap.get(g.hubNodeId)?.name ?? 'Hub';
                  return (
                    <option key={g.id} value={g.id}>
                      {hubs.length > 1 ? `${g.name} — Gateway: ${hubName}` : g.name}
                    </option>
                  );
                })}
              </select>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Gateway Pusat (Sisi A)</label>
              <select
                value={nodeAId}
                disabled={Boolean(editingTunnel)}
                onChange={(e) => {
                  const nextNodeAId = e.target.value;
                  setNodeAId(nextNodeAId);
                  if (selectedGroup && selectedGroup.hubNodeId !== nextNodeAId) {
                    setGroupId('');
                  }
                }}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 disabled:opacity-60"
              >
                <option value="">-- Pilih Gateway --</option>
                {vault.nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.tunnelIp} · {n.role.toUpperCase()})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Anggota / Cabang / User (Sisi B)</label>
              <select
                value={nodeBId}
                disabled={Boolean(editingTunnel)}
                onChange={(e) => setNodeBId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 disabled:opacity-60"
              >
                <option value="">-- Pilih Anggota --</option>
                {vault.nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.tunnelIp} · {n.role.toUpperCase()})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Access Policy: Inherited from Group OR Clean Custom Controls */}
          {selectedGroup ? (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/25 space-y-1.5 text-xs">
              <div className="font-medium text-emerald-300 flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5" />
                Mengikuti Policy Grup "{selectedGroup.name}"
              </div>
              <div className="text-zinc-300">
                Akses Lokal Pusat:{' '}
                <span className="font-mono text-emerald-300">
                  {selectedGroup.hubAccessMode === 'specific_targets'
                    ? selectedGroup.allowedHubTargets.join(', ')
                    : selectedGroup.hubAccessMode === 'all_hub_lan'
                    ? nodeA && nodeA.lanSubnets.length > 0
                      ? nodeA.lanSubnets.join(', ')
                      : 'Seluruh LAN Pusat'
                    : `Hanya Gateway (${nodeA?.tunnelIp ?? '10.100.0.1'})`}
                </span>
              </div>
              <div className="text-zinc-400">
                Akses Lokal Anggota: {selectedGroup.allowMemberLan && !isNodeBEndUser ? 'Ya (Site-to-Site)' : 'Tidak (End-User)'} ·{' '}
                {selectedGroup.enforceFirewallAcl ? 'Strict Firewall ACL' : 'Standard FW'} ·{' '}
                {selectedGroup.enableNatToLan ? 'Auto-NAT LAN' : 'No NAT'}
              </div>
            </div>
          ) : (
            <div className="p-4 rounded-xl bg-zinc-950/90 border border-zinc-800 space-y-3">
              <div className="flex items-center gap-2 text-xs font-medium text-zinc-200">
                <Shield className="w-4 h-4 text-emerald-400" />
                Izin Akses Lokal (Custom)
              </div>

              <div className="space-y-2">
                <label className="flex items-start gap-2.5 text-xs text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={allowALanToB}
                    onChange={(e) => setAllowALanToB(e.target.checked)}
                    className="mt-0.5 accent-emerald-500"
                  />
                  <span>
                    Izinkan <strong>{nodeB?.name || 'User/Cabang'}</strong> mengakses <strong>seluruh LAN Pusat</strong>{' '}
                    {nodeA && nodeA.lanSubnets.length > 0 && (
                      <span className="font-mono text-emerald-400">({nodeA.lanSubnets.join(', ')})</span>
                    )}
                  </span>
                </label>

                <div>
                  <label className="block text-[11px] text-zinc-400 mb-1">
                    Whitelist IP / Subnet Lokal Pusat untuk <strong>{nodeB?.name || 'User'}</strong> (mis. 192.168.0.111 — otomatis jadi /32)
                  </label>
                  <input
                    type="text"
                    value={hubWhitelistRaw}
                    onChange={(e) => setHubWhitelistRaw(e.target.value)}
                    placeholder="Contoh: 192.168.0.111, 192.168.0.115"
                    className="w-full px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 text-xs font-mono text-emerald-300"
                  />
                </div>
              </div>

              {!isNodeBEndUser && (
                <div className="pt-2 border-t border-zinc-800 space-y-2">
                  <label className="flex items-start gap-2.5 text-xs text-zinc-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowBLanToA}
                      onChange={(e) => setAllowBLanToA(e.target.checked)}
                      className="mt-0.5 accent-emerald-500"
                    />
                    <span>
                      Izinkan Pusat mengakses <strong>LAN milik Cabang {nodeB?.name || 'MikroTik'}</strong>{' '}
                      {nodeB && nodeB.lanSubnets.length > 0 && (
                        <span className="font-mono text-sky-400">({nodeB.lanSubnets.join(', ')})</span>
                      )}
                    </span>
                  </label>
                  <label className="flex items-start gap-2.5 text-xs text-zinc-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowSpokeRoutingViaA}
                      onChange={(e) => setAllowSpokeRoutingViaA(e.target.checked)}
                      className="mt-0.5 accent-emerald-500"
                    />
                    <span>Izinkan Inter-Branch Routing lewat Pusat ({vault.settings.vpnCidr})</span>
                  </label>
                  <input
                    type="text"
                    value={memberExtraRaw}
                    onChange={(e) => setMemberExtraRaw(e.target.value)}
                    placeholder="Subnet tambahan di belakang Cabang (opsional)"
                    className="w-full px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 text-xs font-mono text-zinc-300"
                  />
                </div>
              )}

              <div className="pt-2 border-t border-zinc-800 space-y-2">
                <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enforceFirewallAcl}
                    onChange={(e) => setEnforceFirewallAcl(e.target.checked)}
                    className="accent-emerald-500"
                  />
                  Terapkan Strict Firewall ACL di MikroTik Pusat (blokir IP lokal lain)
                </label>
                <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enableNatToLan}
                    onChange={(e) => setEnableNatToLan(e.target.checked)}
                    className="accent-emerald-500"
                  />
                  Aktifkan Auto-NAT Masquerade ke target lokal Pusat
                </label>
              </div>
            </div>
          )}

          {/* PSK & Keepalive */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="sm:col-span-2">
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-zinc-300">WireGuard PresharedKey (PSK)</label>
                <button
                  type="button"
                  onClick={() => setPresharedKey(generatePresharedKey())}
                  className="inline-flex items-center gap-1 text-[11px] text-emerald-400 hover:text-emerald-300 cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" /> Regenerate
                </button>
              </div>
              <input
                type="text"
                value={presharedKey}
                onChange={(e) => setPresharedKey(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-amber-300"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Keepalive (detik)</label>
              <input
                type="number"
                min={5}
                max={120}
                value={keepalive}
                onChange={(e) => setKeepalive(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm font-mono text-zinc-100"
              />
            </div>
          </div>

          {!editingTunnel && (
            <div className="space-y-2">
              <label className="flex items-center gap-2 text-xs text-zinc-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={useCustomPorts}
                  onChange={(e) => setUseCustomPorts(e.target.checked)}
                  className="accent-emerald-500"
                />
                Tentukan Port UDP VPS secara manual (default otomatis {portRange.min}-{portRange.max})
              </label>
              {useCustomPorts && (
                <div className="grid grid-cols-2 gap-3">
                  <input
                    type="number"
                    placeholder={`Port A (${portRange.min}-${portRange.max})`}
                    value={customPortA}
                    onChange={(e) => setCustomPortA(e.target.value)}
                    className="px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100"
                  />
                  <input
                    type="number"
                    placeholder={`Port B (${portRange.min}-${portRange.max})`}
                    value={customPortB}
                    onChange={(e) => setCustomPortB(e.target.value)}
                    className="px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100"
                  />
                </div>
              )}
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-zinc-400 mb-1">Deskripsi (Opsional)</label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Keterangan singkat tunnel"
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100"
            />
          </div>

          <div className="pt-2 flex justify-end gap-2.5">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-200 cursor-pointer"
            >
              Batal
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
            >
              {submitting ? 'Menyimpan...' : editingTunnel ? 'Simpan Policy' : 'Buat Tunnel & Aktifkan'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
