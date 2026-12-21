import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useApp } from '../context/AppContext';
import { isValidIPv4CIDR } from '../generators/networkUtils';
import type { AuditLogEntry, EncryptedVaultPayload } from '../types/vault';

export function SettingsPage() {
  const {
    vault,
    status,
    runtime,
    saveVault,
    changeMasterPassphrase,
    exportEncryptedBackup,
    importEncryptedBackup,
  } = useApp();

  // Network settings
  const [vpsPublicHost, setVpsPublicHost] = useState(vault?.settings.vpsPublicHost ?? '');
  const [vpnCidr, setVpnCidr] = useState(vault?.settings.vpnCidr ?? '10.100.0.0/24');
  const [defaultDns, setDefaultDns] = useState(vault?.settings.defaultDns ?? '1.1.1.1');
  const [defaultKeepalive, setDefaultKeepalive] = useState(vault?.settings.defaultKeepalive ?? 25);
  const [netMsg, setNetMsg] = useState<string | null>(null);
  const [netErr, setNetErr] = useState<string | null>(null);

  // Change Master Passphrase
  const [curMaster, setCurMaster] = useState('');
  const [newMaster, setNewMaster] = useState('');
  const [masterMsg, setMasterMsg] = useState<string | null>(null);
  const [masterErr, setMasterErr] = useState<string | null>(null);

  // Change Login Password
  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [passTotp, setPassTotp] = useState('');
  const [passMsg, setPassMsg] = useState<string | null>(null);
  const [passErr, setPassErr] = useState<string | null>(null);

  // Backup restore
  const [restoreJson, setRestoreJson] = useState('');
  const [restorePass, setRestorePass] = useState('');
  const [backupMsg, setBackupMsg] = useState<string | null>(null);
  const [backupErr, setBackupErr] = useState<string | null>(null);

  // Recovery codes regeneration
  const [recPass, setRecPass] = useState('');
  const [recTotp, setRecTotp] = useState('');
  const [newRecCodes, setNewRecCodes] = useState<string[] | null>(null);
  const [recErr, setRecErr] = useState<string | null>(null);

  // Audit logs
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const loadAudit = async () => {
    try {
      const res = await apiClient.getAuditLogs();
      setAuditLogs(res.logs);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadAudit();
  }, []);

  if (!vault || !status) return null;

  const localUICmd = `wg-panel local-ui --remote https://${vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>'}:8443${runtime.basePath} --pin-sha256 ${status.security.certFingerprintSha256}`;

  const handleSaveNetwork = async (e: React.FormEvent) => {
    e.preventDefault();
    setNetMsg(null);
    setNetErr(null);
    if (!isValidIPv4CIDR(vpnCidr)) {
      setNetErr('VPN CIDR tidak valid (contoh: 10.100.0.0/24).');
      return;
    }
    try {
      await saveVault((draft) => {
        draft.settings = {
          vpsPublicHost: vpsPublicHost.trim(),
          vpnCidr: vpnCidr.trim(),
          defaultDns: defaultDns.trim(),
          defaultKeepalive: Number(defaultKeepalive) || 25,
        };
        return draft;
      });
      setNetMsg('Pengaturan jaringan berhasil dienkripsi & disimpan.');
    } catch (err) {
      setNetErr(err instanceof Error ? err.message : 'Gagal menyimpan pengaturan.');
    }
  };

  const handleChangeMaster = async (e: React.FormEvent) => {
    e.preventDefault();
    setMasterMsg(null);
    setMasterErr(null);
    try {
      await changeMasterPassphrase(curMaster, newMaster);
      setCurMaster('');
      setNewMaster('');
      setMasterMsg('Master Passphrase berhasil diperbarui dan Vault dienkripsi ulang dengan salt baru.');
    } catch (err) {
      setMasterErr(err instanceof Error ? err.message : 'Gagal mengubah Master Passphrase.');
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPassMsg(null);
    setPassErr(null);
    try {
      await apiClient.changePassword({
        currentPassword: curPass,
        totpCode: passTotp.trim(),
        newPassword: newPass,
      });
      setCurPass('');
      setNewPass('');
      setPassTotp('');
      setPassMsg('Password login admin berhasil diubah (sesi lain telah dicabut).');
      void loadAudit();
    } catch (err) {
      setPassErr(err instanceof Error ? err.message : 'Gagal mengubah password login.');
    }
  };

  const handleExportBackup = async () => {
    setBackupErr(null);
    setBackupMsg(null);
    try {
      const payload = await exportEncryptedBackup();
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `wg-panel-backup-${new Date().toISOString().slice(0, 10)}.wgpvault`;
      a.click();
      URL.revokeObjectURL(url);
      setBackupMsg('Backup terenkripsi (.wgpvault) berhasil diunduh. Aman disimpan di mana saja.');
    } catch (err) {
      setBackupErr(err instanceof Error ? err.message : 'Gagal export backup.');
    }
  };

  const handleBackupFilePick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setRestoreJson(text);
  };

  const handleRestoreBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    setBackupErr(null);
    setBackupMsg(null);
    try {
      const parsed = JSON.parse(restoreJson) as EncryptedVaultPayload;
      if (!parsed.ciphertext || !parsed.iv || !parsed.salt) {
        throw new Error('File backup .wgpvault tidak valid.');
      }
      const res = await importEncryptedBackup(parsed, restorePass);
      setRestorePass('');
      setRestoreJson('');
      setBackupMsg(
        `Vault berhasil direstore! Relays VPS disinkronkan (dibuat: ${res.created}, diperbarui: ${res.updated}).`,
      );
      void loadAudit();
    } catch (err) {
      setBackupErr(err instanceof Error ? err.message : 'Gagal restore backup.');
    }
  };

  const handleRegenRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setRecErr(null);
    try {
      const res = await apiClient.regenerateRecoveryCodes({
        currentPassword: recPass,
        totpCode: recTotp.trim(),
      });
      setNewRecCodes(res.recoveryCodes);
      setRecPass('');
      setRecTotp('');
      void loadAudit();
    } catch (err) {
      setRecErr(err instanceof Error ? err.message : 'Gagal membuat kode recovery baru.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-100">Pengaturan, Backup & Keamanan VPS</h2>
        <p className="text-sm text-slate-400">
          Kelola endpoint publik VPS, rotasi kunci enkripsi, disaster recovery, dan mode Local Offline UI.
        </p>
      </div>

      {/* Security Posture & Local Offline UI */}
      <div className="bg-slate-900/70 border border-emerald-500/25 rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 text-emerald-400" />
          <h3 className="text-base font-semibold text-slate-100">
            Postur Keamanan VPS & Local Offline UI (Anti-Tampering)
          </h3>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs">
          {[
            ['TLS 1.3', status.security.tlsEnabled],
            ['Block Localhost', status.security.blockLocalhost],
            ['IP Allowlist', status.security.ipAllowlistActive],
            ['Secret Path', status.security.secretPathActive],
            ['API-Only Mode', status.security.apiOnly],
            ['mTLS Client Cert', status.security.mtlsEnabled],
          ].map(([label, on]) => (
            <div
              key={String(label)}
              className="p-2.5 rounded-xl bg-slate-950 border border-slate-800 flex flex-col gap-1"
            >
              <span className="text-slate-400">{String(label)}</span>
              <span className={`font-semibold ${on ? 'text-emerald-400' : 'text-slate-500'}`}>
                {on ? 'AKTIF' : 'Nonaktif'}
              </span>
            </div>
          ))}
        </div>

        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
              <Terminal className="w-4 h-4" />
              Perintah Local Offline UI (Jalankan di Laptop Admin — Zero-Trust terhadap Frontend VPS)
            </div>
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(localUICmd);
                setCopiedCmd(true);
                window.setTimeout(() => setCopiedCmd(false), 2000);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
            >
              {copiedCmd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedCmd ? 'Tersalin' : 'Copy'}
            </button>
          </div>
          <code className="block text-xs font-mono text-emerald-300 break-all select-all">
            {localUICmd}
          </code>
          <p className="text-[11px] text-slate-500">
            SHA-256 TLS Fingerprint VPS: <span className="font-mono text-slate-400">{status.security.certFingerprintSha256}</span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Network Settings */}
        <form onSubmit={handleSaveNetwork} className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5 space-y-4">
          <h3 className="text-base font-semibold text-slate-100">Pengaturan Jaringan VPN</h3>
          {netErr && <p className="text-xs text-rose-300 bg-rose-500/10 p-2.5 rounded-lg">{netErr}</p>}
          {netMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 p-2.5 rounded-lg">{netMsg}</p>}
          <div>
            <label className="block text-xs text-slate-300 mb-1">IP Publik / Domain VPS (Endpoint Relay)</label>
            <input
              type="text"
              value={vpsPublicHost}
              onChange={(e) => setVpsPublicHost(e.target.value)}
              placeholder="203.0.113.10 atau relay.kantor.id"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-300 mb-1">VPN Tunnel CIDR</label>
              <input
                type="text"
                value={vpnCidr}
                onChange={(e) => setVpnCidr(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Default Keepalive (detik)</label>
              <input
                type="number"
                min={5}
                max={120}
                value={defaultKeepalive}
                onChange={(e) => setDefaultKeepalive(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100"
              />
            </div>
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Default DNS (untuk Client .conf)</label>
            <input
              type="text"
              value={defaultDns}
              onChange={(e) => setDefaultDns(e.target.value)}
              placeholder="1.1.1.1"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100"
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
          >
            Simpan Pengaturan Jaringan
          </button>
        </form>

        {/* Encrypted Backup & Restore */}
        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-slate-100">Backup & Restore Vault (.wgpvault)</h3>
            <button
              type="button"
              onClick={() => void handleExportBackup()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export Backup
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Saat migrasi ke VPS baru, restore file <code className="text-slate-200">.wgpvault</code> akan otomatis memulihkan seluruh pasangan port UDP relay di VPS baru!
          </p>
          {backupErr && <p className="text-xs text-rose-300 bg-rose-500/10 p-2.5 rounded-lg">{backupErr}</p>}
          {backupMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 p-2.5 rounded-lg">{backupMsg}</p>}
          <form onSubmit={handleRestoreBackup} className="space-y-3">
            <div>
              <label className="block text-xs text-slate-300 mb-1">Pilih File .wgpvault</label>
              <input
                type="file"
                accept=".wgpvault,.json"
                onChange={(e) => void handleBackupFilePick(e)}
                className="block w-full text-xs text-slate-400 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:bg-slate-800 file:text-slate-200 hover:file:bg-slate-700"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Master Passphrase File Backup</label>
              <input
                type="password"
                required
                value={restorePass}
                onChange={(e) => setRestorePass(e.target.value)}
                placeholder="Passphrase saat backup dibuat"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={!restoreJson || !restorePass}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-amber-600 hover:bg-amber-500 text-white cursor-pointer disabled:opacity-40"
            >
              <Upload className="w-3.5 h-3.5" />
              Restore & Sinkronkan Relays VPS
            </button>
          </form>
        </div>

        {/* Change Master Passphrase */}
        <form onSubmit={handleChangeMaster} className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5 space-y-3.5">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-amber-400" />
            <h3 className="text-base font-semibold text-slate-100">Ganti Master Passphrase Vault</h3>
          </div>
          {masterErr && <p className="text-xs text-rose-300 bg-rose-500/10 p-2.5 rounded-lg">{masterErr}</p>}
          {masterMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 p-2.5 rounded-lg">{masterMsg}</p>}
          <input
            type="password"
            required
            placeholder="Master Passphrase saat ini"
            value={curMaster}
            onChange={(e) => setCurMaster(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
          />
          <input
            type="password"
            required
            placeholder="Master Passphrase baru (min. 10 karakter)"
            value={newMaster}
            onChange={(e) => setNewMaster(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
          />
          <button
            type="submit"
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 cursor-pointer"
          >
            Enkripsi Ulang Vault
          </button>
        </form>

        {/* Change Login Password & Regenerate Recovery Codes */}
        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5 space-y-5">
          <form onSubmit={handleChangePassword} className="space-y-3">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-cyan-400" />
              <h3 className="text-base font-semibold text-slate-100">Ganti Password Login Admin</h3>
            </div>
            {passErr && <p className="text-xs text-rose-300 bg-rose-500/10 p-2.5 rounded-lg">{passErr}</p>}
            {passMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 p-2.5 rounded-lg">{passMsg}</p>}
            <input
              type="password"
              required
              placeholder="Password login saat ini"
              value={curPass}
              onChange={(e) => setCurPass(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <input
                type="password"
                required
                placeholder="Password baru (min. 12 char)"
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
              />
              <input
                type="text"
                required
                maxLength={6}
                placeholder="Kode 2FA (6 digit)"
                value={passTotp}
                onChange={(e) => setPassTotp(e.target.value.replace(/\D/g, ''))}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 cursor-pointer"
            >
              Simpan Password Baru
            </button>
          </form>

          <div className="border-t border-slate-800 pt-4 space-y-3">
            <h4 className="text-xs font-semibold text-slate-300">Regenerate Kode Recovery 2FA</h4>
            {recErr && <p className="text-xs text-rose-300 bg-rose-500/10 p-2 rounded-lg">{recErr}</p>}
            <form onSubmit={handleRegenRecovery} className="flex flex-wrap gap-2">
              <input
                type="password"
                required
                placeholder="Password login"
                value={recPass}
                onChange={(e) => setRecPass(e.target.value)}
                className="flex-1 min-w-[140px] px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
              />
              <input
                type="text"
                required
                maxLength={6}
                placeholder="Kode 2FA"
                value={recTotp}
                onChange={(e) => setRecTotp(e.target.value.replace(/\D/g, ''))}
                className="w-28 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
              />
              <button
                type="submit"
                className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-600/80 hover:bg-amber-600 text-white cursor-pointer"
              >
                Buat Baru
              </button>
            </form>
            {newRecCodes && (
              <div className="grid grid-cols-2 gap-1.5 p-3 rounded-lg bg-slate-950 border border-amber-500/30 font-mono text-xs text-emerald-300">
                {newRecCodes.map((c) => (
                  <div key={c}>{c}</div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Minimal Security Audit Log */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5">
        <div className="flex items-center justify-between mb-3">
          <div>
            <h3 className="text-base font-semibold text-slate-100">Audit Log Keamanan Minimal</h3>
            <p className="text-xs text-slate-400">
              Hanya mencatat event autentikasi & operasional tanpa IP peer dan tanpa metadata sensitif.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadAudit()}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>

        <div className="overflow-x-auto max-h-64 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Waktu (UTC)</th>
                <th className="py-2 pr-4">Event</th>
                <th className="py-2">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {auditLogs.map((entry) => (
                <tr key={entry.id}>
                  <td className="py-2 pr-4 text-slate-500 whitespace-nowrap">{entry.createdAt}</td>
                  <td className="py-2 pr-4 text-emerald-300 whitespace-nowrap">{entry.eventType}</td>
                  <td className="py-2 text-slate-300 font-sans">{entry.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
