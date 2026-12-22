import React, { useEffect, useState } from 'react';
import { Layers, ShieldCheck, X } from 'lucide-react';
import { normalizeTargetCidr } from '../generators/networkUtils';
import type { AccessGroup, HubAccessMode, VaultData } from '../types/vault';

export type GroupPreset = 'end_user_whitelist' | 'branch_mikrotik' | null;

interface GroupModalProps {
  open: boolean;
  editingGroup: AccessGroup | null;
  preset: GroupPreset;
  defaultHubId?: string;
  vault: VaultData;
  onClose: () => void;
  onSave: (group: AccessGroup) => Promise<void>;
}

export function GroupModal({
  open,
  editingGroup,
  preset,
  defaultHubId,
  vault,
  onClose,
  onSave,
}: GroupModalProps) {
  const hubs = vault.nodes.filter((n) => n.role === 'hub');

  const [name, setName] = useState('');
  const [hubNodeId, setHubNodeId] = useState('');
  const [hubAccessMode, setHubAccessMode] = useState<HubAccessMode>('specific_targets');
  const [targetsRaw, setTargetsRaw] = useState('');
  const [allowMemberLan, setAllowMemberLan] = useState(false);
  const [allowInterMember, setAllowInterMember] = useState(false);
  const [enforceFirewallAcl, setEnforceFirewallAcl] = useState(true);
  const [enableNatToLan, setEnableNatToLan] = useState(true);
  const [description, setDescription] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    setError(null);
    const defaultHub = vault.nodes.find((n) => n.role === 'hub');
    const initialHubId =
      (defaultHubId && vault.nodes.some((n) => n.role === 'hub' && n.id === defaultHubId)
        ? defaultHubId
        : defaultHub?.id) ?? '';
    if (editingGroup) {
      setName(editingGroup.name);
      setHubNodeId(editingGroup.hubNodeId);
      setHubAccessMode(editingGroup.hubAccessMode);
      setTargetsRaw(editingGroup.allowedHubTargets.join(', '));
      setAllowMemberLan(editingGroup.allowMemberLan);
      setAllowInterMember(editingGroup.allowInterMember);
      setEnforceFirewallAcl(editingGroup.enforceFirewallAcl);
      setEnableNatToLan(editingGroup.enableNatToLan);
      setDescription(editingGroup.description || '');
    } else if (preset === 'branch_mikrotik') {
      setName('Cabang MikroTik');
      setHubNodeId(initialHubId);
      setHubAccessMode('all_hub_lan');
      setTargetsRaw('');
      setAllowMemberLan(true);
      setAllowInterMember(true);
      setEnforceFirewallAcl(true);
      setEnableNatToLan(false);
      setDescription('Site-to-site antar MikroTik Cabang & Pusat');
    } else {
      setName(preset === 'end_user_whitelist' ? 'Staff Remote' : '');
      setHubNodeId(initialHubId);
      setHubAccessMode('specific_targets');
      setTargetsRaw('');
      setAllowMemberLan(false);
      setAllowInterMember(false);
      setEnforceFirewallAcl(true);
      setEnableNatToLan(true);
      setDescription(
        preset === 'end_user_whitelist'
          ? 'Akses end-user (HP/Laptop) hanya ke IP server tertentu di Pusat'
          : '',
      );
    }
  }, [open, editingGroup, preset, defaultHubId, vault]);

  if (!open) return null;

  const selectedHub = vault.nodes.find((n) => n.id === hubNodeId);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (name.trim().length < 2) {
      setError('Nama grup minimal 2 karakter.');
      return;
    }
    if (!hubNodeId) {
      setError('Pilih Node Pusat (Gateway) terlebih dahulu.');
      return;
    }

    const normalizedTargets: string[] = [];
    if (hubAccessMode === 'specific_targets') {
      const items = targetsRaw
        .split(/[,\n]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (items.length === 0) {
        setError('Masukkan minimal 1 IP atau subnet target lokal Pusat (mis. 192.168.0.111 atau 192.168.0.0/24).');
        return;
      }
      for (const item of items) {
        const norm = normalizeTargetCidr(item);
        if (!norm) {
          setError(`IP/Subnet tidak valid: "${item}". Contoh yang benar: 192.168.0.111 atau 192.168.0.0/24.`);
          return;
        }
        normalizedTargets.push(norm);
      }
    }

    const group: AccessGroup = {
      id: editingGroup?.id ?? crypto.randomUUID(),
      name: name.trim(),
      hubNodeId,
      hubAccessMode,
      allowedHubTargets: normalizedTargets,
      allowMemberLan,
      allowInterMember,
      enforceFirewallAcl,
      enableNatToLan,
      description: description.trim(),
      createdAt: editingGroup?.createdAt ?? new Date().toISOString(),
    };

    setSubmitting(true);
    try {
      await onSave(group);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menyimpan grup.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
      <div className="bg-zinc-900 border border-zinc-800 rounded-2xl max-w-xl w-full p-6 shadow-2xl my-8">
        <div className="flex items-center justify-between mb-5">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-zinc-800 border border-zinc-700 flex items-center justify-center">
              <Layers className="w-4 h-4 text-emerald-400" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-zinc-100">
                {editingGroup ? 'Edit Grup Tunnel' : 'Buat Grup Tunnel Baru'}
              </h2>
              <p className="text-xs text-zinc-400">
                Atur izin akses lokal Pusat & Cabang sekali di sini — semua anggota grup otomatis mewarisi aturan ini.
              </p>
            </div>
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
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/25 text-sm text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Nama Grup</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Staff ERP / Cabang MikroTik"
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Gateway Pusat (Hub)</label>
              <select
                value={hubNodeId}
                onChange={(e) => setHubNodeId(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
              >
                <option value="">-- Pilih Gateway Pusat --</option>
                {hubs.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name} ({h.tunnelIp})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* 1. Akses Lokal Pusat */}
          <div className="p-4 rounded-xl bg-zinc-950/90 border border-zinc-800 space-y-2.5">
            <div className="text-xs font-medium text-zinc-200">
              1. Akses Lokal Pusat (apa yang boleh diakses anggota grup di kantor pusat?)
            </div>

            <div className="grid grid-cols-1 gap-2 text-xs">
              {(
                [
                  [
                    'specific_targets',
                    'IP / Subnet Tertentu (Whitelist)',
                    'Paling aman — misal hanya buka server ERP 192.168.0.111, blokir IP LAN lainnya.',
                  ],
                  [
                    'all_hub_lan',
                    'Seluruh Subnet LAN Pusat',
                    selectedHub && selectedHub.lanSubnets.length > 0
                      ? `Otomatis membuka: ${selectedHub.lanSubnets.join(', ')}`
                      : 'Membuka seluruh LAN Subnets yang diatur pada node Gateway Pusat.',
                  ],
                  [
                    'gateway_only',
                    'Hanya IP Gateway Pusat',
                    `Anggota hanya bisa mengakses ${selectedHub?.tunnelIp ?? '10.100.0.1'} tanpa akses ke LAN lokal pusat.`,
                  ],
                ] as Array<[HubAccessMode, string, string]>
              ).map(([mode, title, desc]) => (
                <label
                  key={mode}
                  className={`flex items-start gap-2.5 p-2.5 rounded-lg border cursor-pointer transition-colors ${
                    hubAccessMode === mode
                      ? 'bg-emerald-500/10 border-emerald-500/35 text-zinc-100'
                      : 'bg-zinc-900/60 border-zinc-800 text-zinc-400 hover:border-zinc-700'
                  }`}
                >
                  <input
                    type="radio"
                    name="hubAccessMode"
                    checked={hubAccessMode === mode}
                    onChange={() => setHubAccessMode(mode)}
                    className="mt-0.5 accent-emerald-500"
                  />
                  <div>
                    <div className="font-medium text-zinc-100">{title}</div>
                    <div className="text-[11px] text-zinc-400 mt-0.5">{desc}</div>
                  </div>
                </label>
              ))}
            </div>

            {hubAccessMode === 'specific_targets' && (
              <div className="pt-1">
                <label className="block text-[11px] text-zinc-400 mb-1">
                  Daftar IP / Subnet Pusat yang Diizinkan (pisahkan koma — IP tunggal otomatis jadi /32)
                </label>
                <input
                  type="text"
                  required
                  value={targetsRaw}
                  onChange={(e) => setTargetsRaw(e.target.value)}
                  placeholder="Contoh: 192.168.0.111, 192.168.0.115, 192.168.2.0/24"
                  className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 text-xs font-mono text-emerald-300 focus:outline-none focus:border-emerald-500"
                />
              </div>
            )}
          </div>

          {/* 2. Akses Lokal Anggota (Khusus MikroTik / Router) */}
          <div className="p-4 rounded-xl bg-zinc-950/90 border border-zinc-800 space-y-2.5">
            <div className="text-xs font-medium text-zinc-200">
              2. Akses Lokal Anggota (khusus jika anggota memakai MikroTik / Router, bukan HP/PC)
            </div>

            <label className="flex items-start gap-2.5 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={allowMemberLan}
                onChange={(e) => setAllowMemberLan(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <strong>Izinkan Pusat mengakses Subnet LAN milik Cabang/MikroTik</strong> (otomatis membuat static route di Pusat)
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={allowInterMember}
                onChange={(e) => setAllowInterMember(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <strong>Izinkan antar Cabang dalam grup ini saling berkomunikasi lewat Pusat</strong> (Inter-Branch Routing)
              </span>
            </label>
          </div>

          {/* 3. Otomasi Firewall & NAT MikroTik Pusat */}
          <div className="p-4 rounded-xl bg-zinc-950/90 border border-zinc-800 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
              <ShieldCheck className="w-4 h-4" />
              3. Otomasi Firewall ACL & NAT di MikroTik Pusat
            </div>

            <label className="flex items-start gap-2.5 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enforceFirewallAcl}
                onChange={(e) => setEnforceFirewallAcl(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <strong>Strict Firewall ACL</strong> — otomatis membuat address-list & rule <code className="text-emerald-300">accept</code> di atas <code className="text-rose-300">drop</code> sehingga anggota tidak bisa mengakses IP lokal lain selain yang diizinkan.
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableNatToLan}
                onChange={(e) => setEnableNatToLan(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <strong>Auto-NAT Masquerade ke target lokal Pusat</strong> — direkomendasikan agar ping/akses ke server Windows/PC LAN langsung berhasil tanpa perlu ubah firewall di PC tujuan.
              </span>
            </label>
          </div>

          <div>
            <label className="block text-xs font-medium text-zinc-400 mb-1">Deskripsi (Opsional)</label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Keterangan singkat grup akses ini"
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
              {submitting ? 'Menyimpan...' : editingGroup ? 'Simpan Grup' : 'Buat Grup Tunnel'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
