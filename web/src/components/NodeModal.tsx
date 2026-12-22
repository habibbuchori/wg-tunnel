import React, { useEffect, useState } from 'react';
import { Cable, KeyRound, Layers, RefreshCw, X } from 'lucide-react';
import { derivePublicKey, generateWireGuardKeypair, isValidWireGuardKey } from '../crypto/wireguardKeys';
import { allocateNextTunnelIp, isValidIPv4, isValidIPv4CIDR } from '../generators/networkUtils';
import type { NodeItem, NodePlatform, NodeRole, VaultData } from '../types/vault';

export interface AutoConnectHubOptions {
  hubId: string;
  groupId?: string;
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

  // Optional MikroTik REST API credentials (stored encrypted ONLY inside Vault)
  const [mkApiOpen, setMkApiOpen] = useState(false);
  const [mkApiUrl, setMkApiUrl] = useState('');
  const [mkApiUser, setMkApiUser] = useState('admin');
  const [mkApiPass, setMkApiPass] = useState('');
  const [mkApiIface, setMkApiIface] = useState('');
  const [mkApiInsecure, setMkApiInsecure] = useState(true);

  const hubs = vault.nodes.filter((n) => n.role === 'hub');
  const groups = vault.groups ?? [];

  const [autoConnectEnabled, setAutoConnectEnabled] = useState(true);
  const [selectedGroupId, setSelectedGroupId] = useState('');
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
      setMkApiUrl(editingNode.mikrotikApi?.url || '');
      setMkApiUser(editingNode.mikrotikApi?.username || 'admin');
      setMkApiPass(editingNode.mikrotikApi?.password || '');
      setMkApiIface(editingNode.mikrotikApi?.interfaceName || '');
      setMkApiInsecure(editingNode.mikrotikApi?.insecureTls ?? true);
      setMkApiOpen(Boolean(editingNode.mikrotikApi?.url));
      setAutoConnectEnabled(false);
    } else {
      const kp = generateWireGuardKeypair();
      const firstHub = vault.nodes.find((n) => n.role === 'hub');
      const firstGroup = (vault.groups ?? [])[0];
      const nextRole: NodeRole = firstHub ? 'client' : 'hub';
      setName('');
      setRole(nextRole);
      setPlatform(nextRole === 'client' ? 'wg_client' : 'mikrotik_v7');
      setTunnelIp(allocateNextTunnelIp(vault.settings.vpnCidr, vault.nodes));
      setLanSubnetsRaw('');
      setListenPort(51820);
      setStorePrivateKey(true);
      setPrivateKey(kp.privateKey);
      setPublicKey(kp.publicKey);
      setNotes('');
      setMkApiUrl('');
      setMkApiUser('admin');
      setMkApiPass('');
      setMkApiIface('');
      setMkApiInsecure(true);
      setMkApiOpen(false);
      setAutoConnectEnabled(Boolean(firstHub));
      setSelectedGroupId(firstGroup?.id ?? '');
      setSelectedHubId(firstGroup?.hubNodeId ?? firstHub?.id ?? '');
      setAllowHubLan(true);
      setAllowNodeLan(false);
      setAllowSpokeRouting(false);
    }
  }, [open, editingNode, vault]);

  if (!open) return null;

  const canAutoConnect = !editingNode && role !== 'hub' && hubs.length > 0;
  const chosenGroup = groups.find((g) => g.id === selectedGroupId);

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

    const lanSubnets =
      role === 'client'
        ? []
        : lanSubnetsRaw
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
      mikrotikApi:
        platform === 'mikrotik_v7' && mkApiUrl.trim()
          ? {
              url: mkApiUrl.trim(),
              username: mkApiUser.trim() || 'admin',
              password: mkApiPass || undefined,
              interfaceName: mkApiIface.trim() || undefined,
              insecureTls: mkApiInsecure,
            }
          : undefined,
      notes: notes.trim(),
      createdAt: editingNode?.createdAt ?? new Date().toISOString(),
    };

    const resolvedHubId = chosenGroup?.hubNodeId || selectedHubId || hubs[0]?.id;
    const autoConn: AutoConnectHubOptions | undefined =
      canAutoConnect && autoConnectEnabled && resolvedHubId
        ? {
            hubId: resolvedHubId,
            groupId: chosenGroup?.id,
            allowHubLan: chosenGroup ? chosenGroup.hubAccessMode === 'all_hub_lan' : allowHubLan,
            allowNodeLan: chosenGroup ? chosenGroup.allowMemberLan : allowNodeLan,
            allowSpokeRouting: chosenGroup ? chosenGroup.allowInterMember : allowSpokeRouting,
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
      <div className="bg-zinc-900 border border-zinc-800 rounded-2xl max-w-xl w-full p-6 shadow-2xl my-8">
        <div className="flex items-center justify-between mb-5">
          <div>
            <h2 className="text-base font-semibold text-zinc-100">
              {editingNode ? 'Edit Node VPN' : 'Tambah Node VPN Baru'}
            </h2>
            <p className="text-xs text-zinc-400">
              Keypair Curve25519 di-generate 100% lokal di browser dan disimpan terenkripsi AES-256-GCM.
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Nama Node</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="HP-Budi / MikroTik-Cabang-A"
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Peran (Role)</label>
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
                  } else {
                    setPlatform('mikrotik_v7');
                  }
                }}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
              >
                <option value="hub">Hub / Pusat (Gateway MikroTik / Linux)</option>
                <option value="branch">Cabang / Branch (MikroTik Site-to-Site)</option>
                <option value="client">Client End-User (HP / Laptop / PC)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Platform</label>
              <select
                value={platform}
                onChange={(e) => setPlatform(e.target.value as NodePlatform)}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
              >
                <option value="mikrotik_v7">MikroTik RouterOS v7</option>
                <option value="linux_server">Linux Server (wg-quick)</option>
                <option value="wg_client">WireGuard Client (Win/Mac/HP)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Tunnel IP</label>
              <input
                type="text"
                required
                value={tunnelIp}
                onChange={(e) => setTunnelIp(e.target.value)}
                placeholder="10.100.0.1"
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm font-mono text-zinc-100 focus:outline-none focus:border-zinc-600"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">WG Listen Port</label>
              <input
                type="number"
                min={1024}
                max={65535}
                value={listenPort}
                onChange={(e) => setListenPort(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm font-mono text-zinc-100 focus:outline-none focus:border-zinc-600"
              />
            </div>
          </div>

          {/* Only show LAN Subnets for Hub / MikroTik Branch (cleanly hidden for End-User clients) */}
          {role !== 'client' && (
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">
                {role === 'hub'
                  ? 'Subnet LAN Kantor Pusat (mis. 192.168.0.0/23 — pisahkan koma)'
                  : 'Subnet LAN Cabang ini (mis. 192.168.10.0/24 — pisahkan koma)'}
              </label>
              <input
                type="text"
                value={lanSubnetsRaw}
                onChange={(e) => setLanSubnetsRaw(e.target.value)}
                placeholder={role === 'hub' ? '192.168.0.0/23' : '192.168.10.0/24'}
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm font-mono text-zinc-100 focus:outline-none focus:border-zinc-600"
              />
            </div>
          )}

          {/* 1-Step Join Group / Auto-Connect to Hub */}
          {canAutoConnect && (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/25 space-y-2.5">
              <label className="flex items-center gap-2 text-xs font-semibold text-emerald-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoConnectEnabled}
                  onChange={(e) => setAutoConnectEnabled(e.target.checked)}
                  className="accent-emerald-500"
                />
                <Cable className="w-4 h-4" />
                Langsung hubungkan ke Pusat & tampilkan Config Kedua Sisi
              </label>

              {autoConnectEnabled && (
                <div className="space-y-2.5 pl-6 text-xs text-zinc-300">
                  {groups.length > 0 && (
                    <div>
                      <label className="flex items-center gap-1.5 text-[11px] text-zinc-400 mb-1">
                        <Layers className="w-3.5 h-3.5 text-emerald-400" />
                        Pilih Grup Tunnel (Rekomendasi — izin otomatis mengikuti grup)
                      </label>
                      <select
                        value={selectedGroupId}
                        onChange={(e) => setSelectedGroupId(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-950 border border-zinc-700 text-zinc-100"
                      >
                        {groups.map((g) => {
                          const hubName = vault.nodes.find((n) => n.id === g.hubNodeId)?.name ?? 'Hub';
                          const hubTag = hubs.length > 1 ? ` [${hubName}]` : '';
                          return (
                            <option key={g.id} value={g.id}>
                              {g.name}{hubTag} (
                              {g.hubAccessMode === 'specific_targets'
                                ? `Whitelist: ${g.allowedHubTargets.join(', ')}`
                                : g.hubAccessMode === 'all_hub_lan'
                                ? 'Seluruh LAN Pusat'
                                : 'Hanya Gateway'}
                              )
                            </option>
                          );
                        })}
                        <option value="">-- Custom (Tanpa Grup) --</option>
                      </select>
                    </div>
                  )}

                  {chosenGroup ? (
                    <div className="p-2.5 rounded-lg bg-zinc-950/80 border border-zinc-800 text-[11px] text-zinc-400 space-y-0.5">
                      <div>
                        Gateway:{' '}
                        <strong className="text-zinc-200">
                          {vault.nodes.find((n) => n.id === chosenGroup.hubNodeId)?.name ?? 'Hub'}
                        </strong>
                      </div>
                      <div>
                        Akses Lokal Pusat:{' '}
                        <span className="font-mono text-emerald-400">
                          {chosenGroup.hubAccessMode === 'specific_targets'
                            ? chosenGroup.allowedHubTargets.join(', ')
                            : chosenGroup.hubAccessMode === 'all_hub_lan'
                            ? 'Seluruh LAN Pusat'
                            : 'Hanya Gateway'}
                        </span>
                      </div>
                      <div>
                        Proteksi:{' '}
                        {chosenGroup.enforceFirewallAcl ? 'Strict Firewall ACL' : 'Standard'} ·{' '}
                        {chosenGroup.enableNatToLan ? 'Auto-NAT LAN' : 'No NAT'}
                      </div>
                    </div>
                  ) : (
                    <>
                      <div className="flex items-center gap-2">
                        <span className="text-zinc-400">Gateway Pusat:</span>
                        <select
                          value={selectedHubId || hubs[0]?.id || ''}
                          onChange={(e) => setSelectedHubId(e.target.value)}
                          className="flex-1 px-2.5 py-1 rounded bg-zinc-950 border border-zinc-700 text-zinc-100"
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
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Local X25519 Keypair Section */}
          <div className="p-4 rounded-xl bg-zinc-950/80 border border-zinc-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
                <KeyRound className="w-4 h-4" />
                WireGuard Keypair (Lokal Browser X25519)
              </div>
              <button
                type="button"
                onClick={handleRegenerateKeys}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700 cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Generate Baru
              </button>
            </div>

            <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={storePrivateKey}
                onChange={(e) => setStorePrivateKey(e.target.checked)}
                className="rounded border-zinc-600 bg-zinc-900 accent-emerald-500"
              />
              Simpan Private Key di dalam Vault E2EE (untuk 1-klik export config & QR code)
            </label>

            {storePrivateKey && (
              <div>
                <label className="block text-[11px] text-zinc-500 mb-1">Private Key (Terenkripsi di Vault)</label>
                <input
                  type="text"
                  value={privateKey}
                  onChange={(e) => handlePrivateKeyChange(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 text-xs font-mono text-amber-300 focus:outline-none focus:border-zinc-600"
                />
              </div>
            )}

            <div>
              <label className="block text-[11px] text-zinc-500 mb-1">
                Public Key {!storePrivateKey && '(Paste Public Key dari MikroTik / Client)'}
              </label>
              <input
                type="text"
                required
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
                readOnly={storePrivateKey}
                className="w-full px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 text-xs font-mono text-emerald-300 focus:outline-none focus:border-zinc-600"
              />
            </div>
          </div>

          {platform === 'mikrotik_v7' && (
            <div className="p-3.5 rounded-xl bg-zinc-950/70 border border-zinc-800 space-y-3">
              <button
                type="button"
                onClick={() => setMkApiOpen((v) => !v)}
                className="w-full flex items-center justify-between text-xs font-medium text-zinc-200 cursor-pointer"
              >
                <span>Koneksi MikroTik REST API (Opsional — untuk 1-Klik Auto-Push via Local UI)</span>
                <span className="text-[11px] text-zinc-500">{mkApiOpen ? 'Sembunyikan' : 'Atur'}</span>
              </button>
              {mkApiOpen && (
                <div className="space-y-2.5 pt-2 border-t border-zinc-800/80 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-[11px] text-zinc-500 mb-1">URL / IP MikroTik</label>
                      <input
                        type="text"
                        value={mkApiUrl}
                        onChange={(e) => setMkApiUrl(e.target.value)}
                        placeholder="http://192.168.0.1 atau https://10.100.0.1"
                        className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 font-mono text-zinc-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-zinc-500 mb-1">Interface WG (opsional)</label>
                      <input
                        type="text"
                        value={mkApiIface}
                        onChange={(e) => setMkApiIface(e.target.value)}
                        placeholder={role === 'hub' ? 'wg-pusat' : 'wg-cabang'}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 font-mono text-zinc-100"
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-[11px] text-zinc-500 mb-1">Username RouterOS</label>
                      <input
                        type="text"
                        value={mkApiUser}
                        onChange={(e) => setMkApiUser(e.target.value)}
                        placeholder="admin"
                        className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 text-zinc-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-zinc-500 mb-1">Password RouterOS (terenkripsi E2EE)</label>
                      <input
                        type="password"
                        value={mkApiPass}
                        onChange={(e) => setMkApiPass(e.target.value)}
                        placeholder="Opsional — bisa diisi saat push"
                        className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 text-zinc-100"
                      />
                    </div>
                  </div>
                  <label className="flex items-center gap-1.5 text-[11px] text-zinc-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={mkApiInsecure}
                      onChange={(e) => setMkApiInsecure(e.target.checked)}
                      className="accent-emerald-500"
                    />
                    Izinkan sertifikat SSL self-signed (www-ssl)
                  </label>
                </div>
              )}
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-zinc-400 mb-1">Catatan (Opsional)</label>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Lokasi cabang / PIC / keterangan"
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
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
              {submitting
                ? 'Menyimpan...'
                : editingNode
                ? 'Simpan Perubahan'
                : canAutoConnect && autoConnectEnabled
                ? chosenGroup
                  ? `Tambah & Gabung "${chosenGroup.name}"`
                  : 'Tambah Node & Buat Tunnel'
                : 'Tambah Node'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
