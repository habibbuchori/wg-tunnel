import React, { useEffect, useState } from 'react';
import { Cable, KeyRound, RefreshCw, X } from 'lucide-react';
import { derivePublicKey, generateWireGuardKeypair, isValidWireGuardKey } from '../crypto/wireguardKeys';
import { allocateNextTunnelIp, isValidIPv4, isValidIPv4CIDR } from '../generators/networkUtils';
import type { NodeItem, NodePlatform, NodeRole, VaultData } from '../types/vault';

export interface AutoConnectHubOptions {
  hubId: string;
  allowHubLan: boolean;
  allowNodeLan: boolean;
  allowSpokeRouting: boolean;
}

interface NodeModalProps {
  open: boolean;
  editingNode: NodeItem | null;
  vault: VaultData;
  onClose: () => void;
  onSave: (node: NodeItem, autoConnect?: AutoConnectHubOptions) => Promise<void>;
}

export function NodeModal({ open, editingNode, vault, onClose, onSave }: NodeModalProps) {
  const [name, setName] = useState('');
  const [role, setRole] = useState<NodeRole>('branch');
  const [platform, setPlatform] = useState<NodePlatform>('mikrotik_v7');
  const [tunnelIp, setTunnelIp] = useState('');
  const [lanSubnetsRaw, setLanSubnetsRaw] = useState('');
  const [listenPort, setListenPort] = useState(51820);
  const [storePrivateKey, setStorePrivateKey] = useState(true);
  const [privateKey, setPrivateKey] = useState('');
  const [publicKey, setPublicKey] = useState('');
  const [notes, setNotes] = useState('');

  // 1-step auto-connect to Hub when creating a new branch/client
  const hubs = vault.nodes.filter((n) => n.role === 'hub');
  const [autoConnectEnabled, setAutoConnectEnabled] = useState(true);
  const [selectedHubId, setSelectedHubId] = useState('');
  const [allowHubLan, setAllowHubLan] = useState(true);
  const [allowNodeLan, setAllowNodeLan] = useState(true);
  const [allowSpokeRouting, setAllowSpokeRouting] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    setError(null);
    if (editingNode) {
      setName(editingNode.name);
      setRole(editingNode.role);
      setPlatform(editingNode.platform);
      setTunnelIp(editingNode.tunnelIp);
      setLanSubnetsRaw(editingNode.lanSubnets.join(', '));
      setListenPort(editingNode.listenPort || 51820);
      setStorePrivateKey(editingNode.storePrivateKey);
      setPrivateKey(editingNode.privateKey || '');
      setPublicKey(editingNode.publicKey);
      setNotes(editingNode.notes || '');
      setAutoConnectEnabled(false);
    } else {
      const kp = generateWireGuardKeypair();
      const firstHub = vault.nodes.find((n) => n.role === 'hub');
      const nextRole: NodeRole = firstHub ? 'branch' : 'hub';
      setName('');
      setRole(nextRole);
      setPlatform('mikrotik_v7');
      setTunnelIp(allocateNextTunnelIp(vault.settings.vpnCidr, vault.nodes));
      setLanSubnetsRaw('');
      setListenPort(51820);
      setStorePrivateKey(true);
      setPrivateKey(kp.privateKey);
      setPublicKey(kp.publicKey);
      setNotes('');
      setAutoConnectEnabled(Boolean(firstHub));
      setSelectedHubId(firstHub?.id ?? '');
      setAllowHubLan(true);
      setAllowNodeLan(nextRole === 'branch');
      setAllowSpokeRouting(nextRole === 'branch');
    }
  }, [open, editingNode, vault]);

  if (!open) return null;

  const canAutoConnect = !editingNode && role !== 'hub' && hubs.length > 0;

  const handleRegenerateKeys = () => {
    const kp = generateWireGuardKeypair();
    setPrivateKey(kp.privateKey);
    setPublicKey(kp.publicKey);
    setStorePrivateKey(true);
    setError(null);
  };

  const handlePrivateKeyChange = (val: string) => {
    setPrivateKey(val);
    const trimmed = val.trim();
    if (isValidWireGuardKey(trimmed)) {
      try {
        setPublicKey(derivePublicKey(trimmed));
      } catch {
        // ignore until valid
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedName = name.trim();
    if (trimmedName.length < 2) {
      setError('Nama node minimal 2 karakter.');
      return;
    }
    const trimmedIp = tunnelIp.trim();
    if (!isValidIPv4(trimmedIp)) {
      setError('Tunnel IP tidak valid (contoh: 10.100.0.1).');
      return;
    }
    const ipClash = vault.nodes.find(
      (n) => n.tunnelIp.trim() === trimmedIp && n.id !== editingNode?.id,
    );
    if (ipClash) {
      setError(`Tunnel IP ${trimmedIp} sudah digunakan oleh node "${ipClash.name}".`);
      return;
    }

    const lanSubnets = lanSubnetsRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const cidr of lanSubnets) {
      if (!isValidIPv4CIDR(cidr)) {
        setError(`Subnet LAN tidak valid: "${cidr}" (gunakan format CIDR, misal 192.168.10.0/24).`);
        return;
      }
    }

    if (!isValidWireGuardKey(publicKey)) {
      setError('Public Key WireGuard tidak valid (harus 44 karakter Base64 / 32 byte).');
      return;
    }
    if (storePrivateKey && !isValidWireGuardKey(privateKey)) {
      setError('Private Key WireGuard tidak valid. Klik Generate Keypair atau matikan penyimpanan Private Key.');
      return;
    }

    const node: NodeItem = {
      id: editingNode?.id ?? crypto.randomUUID(),
      name: trimmedName,
      role,
      platform,
      tunnelIp: trimmedIp,
      lanSubnets,
      listenPort: Number(listenPort) || 51820,
      publicKey: publicKey.trim(),
      privateKey: storePrivateKey ? privateKey.trim() : undefined,
      storePrivateKey,
      notes: notes.trim(),
      createdAt: editingNode?.createdAt ?? new Date().toISOString(),
    };

    const autoConn: AutoConnectHubOptions | undefined =
      canAutoConnect && autoConnectEnabled && (selectedHubId || hubs[0]?.id)
        ? {
            hubId: selectedHubId || hubs[0].id,
            allowHubLan,
            allowNodeLan,
            allowSpokeRouting,
          }
        : undefined;

    setSubmitting(true);
    try {
      await onSave(node, autoConn);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menyimpan node.');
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
              {editingNode ? 'Edit Node VPN' : 'Tambah Node VPN Baru'}
            </h2>
            <p className="text-xs text-slate-400">
              Keypair Curve25519 di-generate 100% lokal di browser dan disimpan terenkripsi AES-256-GCM.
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
              <label className="block text-xs font-medium text-slate-300 mb-1">Nama Node</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="MikroTik-Pusat-JKT / Laptop-01"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Peran (Role)</label>
              <select
                value={role}
                onChange={(e) => {
                  const r = e.target.value as NodeRole;
                  setRole(r);
                  if (r === 'client') {
                    setPlatform('wg_client');
                    setAllowNodeLan(false);
                    setAllowSpokeRouting(false);
                  } else if (r === 'branch') {
                    setPlatform('mikrotik_v7');
                    setAllowNodeLan(true);
                    setAllowSpokeRouting(true);
                  }
                }}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
              >
                <option value="hub">Hub / Pusat (MikroTik atau Server Pusat)</option>
                <option value="branch">Cabang / Branch (MikroTik Site-to-Site)</option>
                <option value="client">Client (Laptop / HP / Remote User)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Platform</label>
              <select
                value={platform}
                onChange={(e) => setPlatform(e.target.value as NodePlatform)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
              >
                <option value="mikrotik_v7">MikroTik RouterOS v7</option>
                <option value="linux_server">Linux Server (wg-quick)</option>
                <option value="wg_client">WireGuard Client (Win/Mac/HP)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Tunnel IP</label>
              <input
                type="text"
                required
                value={tunnelIp}
                onChange={(e) => setTunnelIp(e.target.value)}
                placeholder="10.100.0.1"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">WG Listen Port</label>
              <input
                type="number"
                min={1024}
                max={65535}
                value={listenPort}
                onChange={(e) => setListenPort(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Subnet LAN yang Dibagikan (Opsional, pisahkan dengan koma)
            </label>
            <input
              type="text"
              value={lanSubnetsRaw}
              onChange={(e) => setLanSubnetsRaw(e.target.value)}
              placeholder="Contoh: 192.168.10.0/24, 10.20.0.0/16"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          {/* 1-Step Auto-Connect to Hub */}
          {canAutoConnect && (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 space-y-2.5">
              <label className="flex items-center gap-2 text-xs font-semibold text-emerald-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoConnectEnabled}
                  onChange={(e) => setAutoConnectEnabled(e.target.checked)}
                  className="accent-emerald-500"
                />
                <Cable className="w-4 h-4" />
                Langsung hubungkan ke Pusat & tampilkan Config Kedua Sisi (1 Langkah)
              </label>

              {autoConnectEnabled && (
                <div className="space-y-2 pl-6 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400">Hub Tujuan:</span>
                    <select
                      value={selectedHubId || hubs[0]?.id || ''}
                      onChange={(e) => setSelectedHubId(e.target.value)}
                      className="flex-1 px-2.5 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100"
                    >
                      {hubs.map((h) => (
                        <option key={h.id} value={h.id}>
                          {h.name} ({h.tunnelIp})
                        </option>
                      ))}
                    </select>
                  </div>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowHubLan}
                      onChange={(e) => setAllowHubLan(e.target.checked)}
                      className="accent-emerald-500"
                    />
                    Izinkan node baru mengakses subnet LAN Pusat
                  </label>
                  {role === 'branch' && (
                    <>
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={allowNodeLan}
                          onChange={(e) => setAllowNodeLan(e.target.checked)}
                          className="accent-emerald-500"
                        />
                        Izinkan Pusat mengakses subnet LAN cabang ini
                      </label>
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={allowSpokeRouting}
                          onChange={(e) => setAllowSpokeRouting(e.target.checked)}
                          className="accent-emerald-500"
                        />
                        Aktifkan Inter-Branch Routing via Hub
                      </label>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Local X25519 Keypair Section */}
          <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
                <KeyRound className="w-4 h-4" />
                WireGuard Keypair (Lokal Browser X25519)
              </div>
              <button
                type="button"
                onClick={handleRegenerateKeys}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Generate Keypair Baru
              </button>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={storePrivateKey}
                onChange={(e) => setStorePrivateKey(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 accent-emerald-500"
              />
              Simpan Private Key di dalam Vault E2EE (dibutuhkan untuk 1-klik export config & QR code)
            </label>

            {storePrivateKey && (
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Private Key (Terenkripsi di Vault, tak pernah terlihat VPS)</label>
                <input
                  type="text"
                  value={privateKey}
                  onChange={(e) => handlePrivateKeyChange(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-amber-300 focus:outline-none focus:border-emerald-500"
                />
              </div>
            )}

            <div>
              <label className="block text-[11px] text-slate-400 mb-1">
                Public Key {!storePrivateKey && '(Paste Public Key dari MikroTik / Client)'}
              </label>
              <input
                type="text"
                required
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
                readOnly={storePrivateKey}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-emerald-300 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Catatan (Opsional)</label>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Lokasi cabang / PIC / keterangan"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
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
              {submitting
                ? 'Menyimpan...'
                : editingNode
                ? 'Simpan Perubahan'
                : canAutoConnect && autoConnectEnabled
                ? 'Tambah Node & Buat Tunnel'
                : 'Tambah Node'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
