import React, { useEffect, useState } from 'react';
import { RefreshCw, Shield, X } from 'lucide-react';
import { generatePresharedKey, isValidWireGuardKey } from '../crypto/wireguardKeys';
import { isValidIPv4CIDR } from '../generators/networkUtils';
import type { TunnelItem, VaultData } from '../types/vault';

export interface TunnelFormInput {
  nodeAId: string;
  nodeBId: string;
  presharedKey: string;
  allowALanToB: boolean;
  allowBLanToA: boolean;
  allowSpokeRoutingViaA: boolean;
  customAllowedAtoB: string[];
  customAllowedBtoA: string[];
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
  const [nodeAId, setNodeAId] = useState('');
  const [nodeBId, setNodeBId] = useState('');
  const [presharedKey, setPresharedKey] = useState('');
  const [allowALanToB, setAllowALanToB] = useState(true);
  const [allowBLanToA, setAllowBLanToA] = useState(true);
  const [allowSpokeRoutingViaA, setAllowSpokeRoutingViaA] = useState(false);
  const [customAtoB, setCustomAtoB] = useState('');
  const [customBtoA, setCustomBtoA] = useState('');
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
      setNodeAId(editingTunnel.nodeAId);
      setNodeBId(editingTunnel.nodeBId);
      setPresharedKey(editingTunnel.presharedKey);
      setAllowALanToB(editingTunnel.allowALanToB);
      setAllowBLanToA(editingTunnel.allowBLanToA);
      setAllowSpokeRoutingViaA(editingTunnel.allowSpokeRoutingViaA);
      setCustomAtoB(editingTunnel.customAllowedAtoB.join(', '));
      setCustomBtoA(editingTunnel.customAllowedBtoA.join(', '));
      setKeepalive(editingTunnel.keepalive || 25);
      setDescription(editingTunnel.description || '');
      setUseCustomPorts(false);
    } else {
      const hub = vault.nodes.find((n) => n.role === 'hub') ?? vault.nodes[0];
      const other = vault.nodes.find((n) => n.id !== hub?.id);
      setNodeAId(hub?.id ?? '');
      setNodeBId(other?.id ?? '');
      setPresharedKey(generatePresharedKey());
      setAllowALanToB(true);
      setAllowBLanToA(other?.role !== 'client');
      setAllowSpokeRoutingViaA(other?.role === 'branch');
      setCustomAtoB('');
      setCustomBtoA('');
      setKeepalive(vault.settings.defaultKeepalive || 25);
      setDescription('');
      setUseCustomPorts(false);
      setCustomPortA('');
      setCustomPortB('');
    }
  }, [open, editingTunnel, vault]);

  if (!open) return null;

  const nodeA = vault.nodes.find((n) => n.id === nodeAId);
  const nodeB = vault.nodes.find((n) => n.id === nodeBId);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!nodeAId || !nodeBId) {
      setError('Pilih kedua node (Sisi A dan Sisi B).');
      return;
    }
    if (nodeAId === nodeBId) {
      setError('Sisi A dan Sisi B tidak boleh node yang sama.');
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

    const parsedAtoB = customAtoB
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const parsedBtoA = customBtoA
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const c of [...parsedAtoB, ...parsedBtoA]) {
      if (!isValidIPv4CIDR(c)) {
        setError(`CIDR tambahan tidak valid: "${c}"`);
        return;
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
          nodeAId,
          nodeBId,
          presharedKey: presharedKey.trim(),
          allowALanToB,
          allowBLanToA,
          allowSpokeRoutingViaA,
          customAllowedAtoB: parsedAtoB,
          customAllowedBtoA: parsedBtoA,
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
      <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-xl w-full p-6 shadow-2xl my-8">
        <div className="flex items-center justify-between mb-5">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              {editingTunnel ? 'Edit Policy Tunnel' : 'Buat Tunnel Blind UDP Relay'}
            </h2>
            <p className="text-xs text-slate-400">
              VPS mengalokasikan sepasang port UDP anonim (Port A ↔ Port B) tanpa mengetahui kunci WireGuard.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Sisi A (Pusat / Hub)</label>
              <select
                value={nodeAId}
                disabled={Boolean(editingTunnel)}
                onChange={(e) => setNodeAId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 disabled:opacity-60"
              >
                <option value="">-- Pilih Node A --</option>
                {vault.nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.tunnelIp} · {n.role.toUpperCase()})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Sisi B (Cabang / Client)</label>
              <select
                value={nodeBId}
                disabled={Boolean(editingTunnel)}
                onChange={(e) => setNodeBId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 disabled:opacity-60"
              >
                <option value="">-- Pilih Node B --</option>
                {vault.nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.tunnelIp} · {n.role.toUpperCase()})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Access Policy */}
          <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300 mb-1">
              <Shield className="w-4 h-4" />
              Policy Akses & Routing (AllowedIPs)
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={allowALanToB}
                onChange={(e) => setAllowALanToB(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                Izinkan <strong>{nodeB?.name || 'Sisi B'}</strong> mengakses subnet LAN milik{' '}
                <strong>{nodeA?.name || 'Sisi A'}</strong>{' '}
                {nodeA && nodeA.lanSubnets.length > 0 && (
                  <span className="font-mono text-emerald-400">({nodeA.lanSubnets.join(', ')})</span>
                )}
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={allowBLanToA}
                onChange={(e) => setAllowBLanToA(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                Izinkan <strong>{nodeA?.name || 'Sisi A'}</strong> mengakses subnet LAN milik{' '}
                <strong>{nodeB?.name || 'Sisi B'}</strong>{' '}
                {nodeB && nodeB.lanSubnets.length > 0 && (
                  <span className="font-mono text-cyan-400">({nodeB.lanSubnets.join(', ')})</span>
                )}
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={allowSpokeRoutingViaA}
                onChange={(e) => setAllowSpokeRoutingViaA(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                Aktifkan <strong>Inter-Branch Routing via Hub A</strong> (propagasi subnet cabang lain & subnet VPN{' '}
                <span className="font-mono">{vault.settings.vpnCidr}</span>)
              </span>
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Extra AllowedIPs (A → B)</label>
                <input
                  type="text"
                  value={customAtoB}
                  onChange={(e) => setCustomAtoB(e.target.value)}
                  placeholder="opsional, misal 10.50.0.0/24"
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Extra AllowedIPs (B → A)</label>
                <input
                  type="text"
                  value={customBtoA}
                  onChange={(e) => setCustomBtoA(e.target.value)}
                  placeholder="opsional, misal 0.0.0.0/0"
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200"
                />
              </div>
            </div>
          </div>

          {/* PSK & Keepalive */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="sm:col-span-2">
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-slate-300">WireGuard PresharedKey (PSK)</label>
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
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-amber-300"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Keepalive (detik)</label>
              <input
                type="number"
                min={5}
                max={120}
                value={keepalive}
                onChange={(e) => setKeepalive(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100"
              />
            </div>
          </div>

          {!editingTunnel && (
            <div className="space-y-2">
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={useCustomPorts}
                  onChange={(e) => setUseCustomPorts(e.target.checked)}
                  className="accent-emerald-500"
                />
                Tentukan Port UDP VPS secara manual (default: alokasi otomatis dari {portRange.min}-{portRange.max})
              </label>
              {useCustomPorts && (
                <div className="grid grid-cols-2 gap-3">
                  <input
                    type="number"
                    placeholder={`Port A (${portRange.min}-${portRange.max})`}
                    value={customPortA}
                    onChange={(e) => setCustomPortA(e.target.value)}
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  />
                  <input
                    type="number"
                    placeholder={`Port B (${portRange.min}-${portRange.max})`}
                    value={customPortB}
                    onChange={(e) => setCustomPortB(e.target.value)}
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
              )}
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Deskripsi (Opsional)</label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Contoh: Site-to-site Pusat ↔ Cabang Surabaya"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
            />
          </div>

          <div className="pt-2 flex justify-end gap-2.5">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg text-sm font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
            >
              Batal
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-5 py-2 rounded-lg text-sm font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
            >
              {submitting ? 'Mengalokasikan Relay...' : editingTunnel ? 'Simpan Policy' : 'Buat Tunnel & Aktifkan Relay'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
