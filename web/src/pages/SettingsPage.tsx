import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Download,
  ExternalLink,
  KeyRound,
  Lock,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useApp } from '../context/AppContext';
import { formatRemainingDuration, isValidQuickPin } from '../crypto/quickUnlock';
import { isValidIPv4CIDR } from '../generators/networkUtils';
import type { ArchitectureMode, AuditLogEntry, EncryptedVaultPayload } from '../types/vault';

export function SettingsPage() {
  const {
    vault,
    status,
    runtime,
    architectureMode,
    hubStatus,
    portRange,
    sessionRemainingSec,
    vaultAutoLockMinutes,
    quickUnlock,
    refreshStatus,
    saveVault,
    changeMasterPassphrase,
    setupQuickUnlockPin,
    clearQuickUnlockPin,
    exportEncryptedBackup,
    importEncryptedBackup,
    switchArchitectureMode,
  } = useApp();

  const [sessionDefaultSec, setSessionDefaultSec] = useState<number>(
    status?.sessionPolicy?.defaultMaxTtlSec ?? 24 * 3600,
  );
  const [sessionIdleSec, setSessionIdleSec] = useState<number>(
    status?.sessionPolicy?.idleTtlSec ?? 0,
  );
  const [policySaving, setPolicySaving] = useState(false);
  const [policyMsg, setPolicyMsg] = useState<string | null>(null);
  const [policyErr, setPolicyErr] = useState<string | null>(null);
  const [autoLockMinInput, setAutoLockMinInput] = useState<number>(vaultAutoLockMinutes);
  const [autoLockMsg, setAutoLockMsg] = useState<string | null>(null);

  const [pinInput, setPinInput] = useState('');
  const [pinConfirm, setPinConfirm] = useState('');
  const [pinTtlSec, setPinTtlSec] = useState<number>(0);
  const [pinBusy, setPinBusy] = useState(false);
  const [pinMsg, setPinMsg] = useState<string | null>(null);
  const [pinErr, setPinErr] = useState<string | null>(null);
  const [revokingOthers, setRevokingOthers] = useState(false);

  const [pendingMode, setPendingMode] = useState<ArchitectureMode | null>(null);
  const [modeHubPort, setModeHubPort] = useState<number>(portRange.min || 40000);
  const [modeSwitching, setModeSwitching] = useState(false);
  const [modeMsg, setModeMsg] = useState<string | null>(null);
  const [modeErr, setModeErr] = useState<string | null>(null);

  const [vpsPublicHost, setVpsPublicHost] = useState(vault?.settings.vpsPublicHost ?? '');
  const [vpnCidr, setVpnCidr] = useState(vault?.settings.vpnCidr ?? '10.100.0.0/24');
  const [defaultDns, setDefaultDns] = useState(vault?.settings.defaultDns ?? '1.1.1.1');
  const [defaultKeepalive, setDefaultKeepalive] = useState(vault?.settings.defaultKeepalive ?? 25);
  const [netMsg, setNetMsg] = useState<string | null>(null);
  const [netErr, setNetErr] = useState<string | null>(null);

  const [curMaster, setCurMaster] = useState('');
  const [newMaster, setNewMaster] = useState('');
  const [masterMsg, setMasterMsg] = useState<string | null>(null);
  const [masterErr, setMasterErr] = useState<string | null>(null);

  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [passTotp, setPassTotp] = useState('');
  const [passMsg, setPassMsg] = useState<string | null>(null);
  const [passErr, setPassErr] = useState<string | null>(null);

  const [restoreJson, setRestoreJson] = useState('');
  const [restorePass, setRestorePass] = useState('');
  const [backupMsg, setBackupMsg] = useState<string | null>(null);
  const [backupErr, setBackupErr] = useState<string | null>(null);

  const [recPass, setRecPass] = useState('');
  const [recTotp, setRecTotp] = useState('');
  const [newRecCodes, setNewRecCodes] = useState<string[] | null>(null);
  const [recErr, setRecErr] = useState<string | null>(null);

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

  useEffect(() => {
    if (status?.sessionPolicy) {
      setSessionDefaultSec(status.sessionPolicy.defaultMaxTtlSec);
      setSessionIdleSec(status.sessionPolicy.idleTtlSec);
    }
  }, [status?.sessionPolicy]);

  useEffect(() => {
    setAutoLockMinInput(vaultAutoLockMinutes);
  }, [vaultAutoLockMinutes]);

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
          ...draft.settings,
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

  const handleSaveSessionPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setPolicySaving(true);
    setPolicyMsg(null);
    setPolicyErr(null);
    try {
      await apiClient.updateSessionPolicy({
        defaultMaxTtlSec: sessionDefaultSec,
        idleTtlSec: sessionIdleSec,
      });
      await refreshStatus();
      setPolicyMsg('Kebijakan batas waktu sesi server berhasil diperbarui.');
      void loadAudit();
    } catch (err) {
      setPolicyErr(err instanceof Error ? err.message : 'Gagal menyimpan kebijakan sesi.');
    } finally {
      setPolicySaving(false);
    }
  };

  const handleRevokeOthers = async () => {
    setRevokingOthers(true);
    setPolicyMsg(null);
    setPolicyErr(null);
    try {
      await apiClient.revokeOtherSessions();
      await refreshStatus();
      setPolicyMsg('Semua sesi login lain di perangkat/browser berbeda telah dicabut.');
      void loadAudit();
    } catch (err) {
      setPolicyErr(err instanceof Error ? err.message : 'Gagal mencabut sesi lain.');
    } finally {
      setRevokingOthers(false);
    }
  };

  const handleSaveAutoLock = async () => {
    setAutoLockMsg(null);
    setPolicyErr(null);
    try {
      await saveVault((draft) => {
        draft.settings = {
          ...draft.settings,
          vaultAutoLockMinutes: autoLockMinInput,
        };
        return draft;
      });
      setAutoLockMsg(`Auto-lock Vault diatur ke ${autoLockMinInput} menit tidak aktif.`);
    } catch (err) {
      setPolicyErr(err instanceof Error ? err.message : 'Gagal menyimpan auto-lock Vault.');
    }
  };

  const handleSaveQuickPin = async (e: React.FormEvent) => {
    e.preventDefault();
    setPinMsg(null);
    setPinErr(null);
    if (!isValidQuickPin(pinInput)) {
      setPinErr('PIN Unlock harus tepat 6 digit angka.');
      return;
    }
    if (pinInput !== pinConfirm) {
      setPinErr('Konfirmasi PIN Unlock tidak cocok.');
      return;
    }
    setPinBusy(true);
    try {
      await setupQuickUnlockPin(pinInput, pinTtlSec);
      setPinInput('');
      setPinConfirm('');
      setPinMsg('PIN Unlock 6 digit berhasil diaktifkan di browser ini.');
    } catch (err) {
      setPinErr(err instanceof Error ? err.message : 'Gagal menyimpan PIN Unlock.');
    } finally {
      setPinBusy(false);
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
      setBackupMsg('Backup terenkripsi (.wgpvault) berhasil diunduh.');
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

  const handleConfirmSwitchMode = async () => {
    if (!pendingMode) return;
    setModeSwitching(true);
    setModeErr(null);
    setModeMsg(null);
    try {
      await switchArchitectureMode(pendingMode, pendingMode === 'vps_hub' ? modeHubPort : undefined);
      setModeMsg(
        pendingMode === 'vps_hub'
          ? `Mode berhasil diubah ke VPS Hub WireGuard (UDP:${modeHubPort}). Export ulang config 1-peer pada MikroTik Pusat & Client.`
          : 'Mode berhasil dikembalikan ke Zero-Knowledge Blind UDP Relay (seluruh kunci VPS Hub telah dihapus).',
      );
      setPendingMode(null);
      void loadAudit();
    } catch (err) {
      setModeErr(err instanceof Error ? err.message : 'Gagal mengubah mode arsitektur.');
    } finally {
      setModeSwitching(false);
    }
  };

  const inputCls =
    'w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-zinc-600';

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold tracking-tight text-zinc-100">Pengaturan & Keamanan</h2>
        <p className="text-sm text-zinc-400 mt-0.5">
          Kelola mode arsitektur, endpoint VPS, backup terenkripsi, rotasi kredensial, dan mode Local Offline UI.
        </p>
      </div>

      {/* Architecture Mode Card (Zero-Knowledge vs VPS Hub) */}
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {architectureMode === 'vps_hub' ? (
              <Server className="w-4 h-4 text-sky-400" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
            )}
            <h3 className="text-sm font-medium text-zinc-100">
              Mode Arsitektur VPN:{' '}
              <span className={architectureMode === 'vps_hub' ? 'text-sky-400' : 'text-emerald-400'}>
                {architectureMode === 'vps_hub' ? 'VPS Hub WireGuard' : 'Zero-Knowledge Blind UDP Relay'}
              </span>
            </h3>
          </div>
          <span className="text-[11px] font-mono text-zinc-500">
            {architectureMode === 'vps_hub'
              ? `1 Peer di Pusat · UDP :${hubStatus?.hub.listenPort ?? vault.settings.hub?.listenPort ?? 40000}`
              : '0 WireGuard Keys di VPS · E2EE Penuh'}
          </span>
        </div>

        {modeErr && (
          <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2.5 rounded-lg">{modeErr}</p>
        )}
        {modeMsg && (
          <p className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg">{modeMsg}</p>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div
            className={`p-4 rounded-xl border space-y-2 ${
              architectureMode === 'zero_knowledge'
                ? 'bg-emerald-500/10 border-emerald-500/40'
                : 'bg-zinc-950/70 border-zinc-800'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-zinc-100">Zero-Knowledge Blind Relay</span>
              {architectureMode === 'zero_knowledge' && (
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 font-semibold">
                  AKTIF
                </span>
              )}
            </div>
            <p className="text-zinc-400 leading-relaxed">
              VPS tidak memegang kunci WireGuard sama sekali. Setiap user/cabang terenkripsi E2EE langsung ke Pusat, dengan <strong>1-Klik Auto-Push ke MikroTik via Local UI</strong>.
            </p>
            {architectureMode !== 'zero_knowledge' && (
              <button
                type="button"
                onClick={() => setPendingMode('zero_knowledge')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700 cursor-pointer"
              >
                Pindah ke Zero-Knowledge
              </button>
            )}
          </div>

          <div
            className={`p-4 rounded-xl border space-y-2 ${
              architectureMode === 'vps_hub'
                ? 'bg-sky-500/10 border-sky-500/40'
                : 'bg-zinc-950/70 border-zinc-800'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-zinc-100">VPS Hub WireGuard (Userspace)</span>
              {architectureMode === 'vps_hub' && (
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-sky-500/20 text-sky-300 font-semibold">
                  AKTIF
                </span>
              )}
            </div>
            <p className="text-zinc-400 leading-relaxed">
              MikroTik Pusat cukup <strong>1 peer ke VPS</strong>. Tambah/hapus user &amp; atur ACL Grup otomatis di VPS tanpa sentuh MikroTik Pusat lagi (tanpa root/CAP_NET_ADMIN).
            </p>
            {architectureMode === 'vps_hub' && hubStatus?.hub ? (
              <div className="p-2.5 rounded-lg bg-zinc-950/90 border border-zinc-800 font-mono text-[11px] text-zinc-300 space-y-1">
                <div>Hub IP: <span className="text-sky-300">{hubStatus.hub.hubIp}</span> · Port UDP: <span className="text-sky-300">{hubStatus.hub.listenPort}</span></div>
                <div className="truncate">PubKey: <span className="text-emerald-300">{hubStatus.hub.publicKey}</span></div>
                <div className="text-zinc-500">
                  Status: {hubStatus.hub.running ? 'RUNNING' : 'STOPPED'} · {hubStatus.hub.peerCount} peers · Fwd {hubStatus.hub.forwardedPackets} pkt · ACL Drop {hubStatus.hub.aclDroppedPackets} pkt
                </div>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <label className="text-[11px] text-zinc-400 flex items-center gap-1.5">
                  Port UDP:
                  <input
                    type="number"
                    min={portRange.min}
                    max={portRange.max}
                    value={modeHubPort}
                    onChange={(e) => setModeHubPort(Number(e.target.value))}
                    className="w-24 px-2 py-1 rounded bg-zinc-900 border border-zinc-700 font-mono text-zinc-100"
                  />
                </label>
                <button
                  type="button"
                  onClick={() => setPendingMode('vps_hub')}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer"
                >
                  Aktifkan VPS Hub
                </button>
              </div>
            )}
          </div>
        </div>

        {architectureMode === 'vps_hub' && (
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/25 text-[11px] text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>
              Pada mode <strong>VPS Hub</strong>, VPS mendekripsi &amp; meneruskan paket antar peer di dalam RAM container. Jika ingin kembali ke perlindungan 0-key penuh terhadap kompromi VPS, klik <strong>Pindah ke Zero-Knowledge</strong>.
            </span>
          </div>
        )}
      </div>

      {/* Session Lifetime, Vault Auto-Lock & Quick Unlock PIN */}
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-emerald-400" />
            <div>
              <h3 className="text-sm font-medium text-zinc-100">
                Sesi Login, Batas Waktu &amp; Quick Unlock PIN
              </h3>
              <p className="text-xs text-zinc-400 mt-0.5">
                Sesi login disimpan sebagai hash SHA-256 di SQLite sehingga tahan refresh &amp; restart VPS.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="px-2.5 py-1 rounded-full bg-zinc-950 border border-zinc-800 text-zinc-300 font-mono">
              Sisa sesi: {sessionRemainingSec !== null ? formatRemainingDuration(sessionRemainingSec) : '-'}
              {status.session?.activeCount ? ` · ${status.session.activeCount} sesi aktif` : ''}
            </span>
            <button
              type="button"
              disabled={revokingOthers}
              onClick={() => void handleRevokeOthers()}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-200 border border-zinc-700/80 cursor-pointer disabled:opacity-50"
            >
              {revokingOthers ? 'Mencabut...' : 'Cabut Sesi Lain'}
            </button>
          </div>
        </div>

        {policyErr && (
          <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2.5 rounded-lg">
            {policyErr}
          </p>
        )}
        {policyMsg && (
          <p className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg">
            {policyMsg}
          </p>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Server Session Policy + Vault Auto-Lock */}
          <div className="p-4 rounded-xl bg-zinc-950/70 border border-zinc-800 space-y-4">
            <form onSubmit={handleSaveSessionPolicy} className="space-y-3">
              <h4 className="text-xs font-semibold text-zinc-200">Kebijakan Batas Waktu Sesi (Server)</h4>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                <div>
                  <label className="block text-zinc-400 mb-1">Default Sesi Login</label>
                  <select
                    value={sessionDefaultSec}
                    onChange={(e) => setSessionDefaultSec(Number(e.target.value))}
                    className={inputCls}
                  >
                    <option value={4 * 3600}>4 jam</option>
                    <option value={12 * 3600}>12 jam</option>
                    <option value={24 * 3600}>1 hari (24 jam)</option>
                    <option value={7 * 86400}>7 hari</option>
                    <option value={30 * 86400}>30 hari</option>
                  </select>
                </div>
                <div>
                  <label className="block text-zinc-400 mb-1">Idle Timeout Server</label>
                  <select
                    value={sessionIdleSec}
                    onChange={(e) => setSessionIdleSec(Number(e.target.value))}
                    className={inputCls}
                  >
                    <option value={0}>Nonaktif (ikuti batas sesi)</option>
                    <option value={3600}>1 jam</option>
                    <option value={4 * 3600}>4 jam</option>
                    <option value={12 * 3600}>12 jam</option>
                    <option value={24 * 3600}>24 jam</option>
                    <option value={7 * 86400}>7 hari</option>
                  </select>
                </div>
              </div>
              <button
                type="submit"
                disabled={policySaving}
                className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700/80 cursor-pointer disabled:opacity-50"
              >
                {policySaving ? 'Menyimpan...' : 'Simpan Kebijakan Sesi'}
              </button>
            </form>

            <div className="pt-3 border-t border-zinc-800/80 space-y-2.5">
              <h4 className="text-xs font-semibold text-zinc-200">Auto-Lock Vault (Inaktivitas Browser)</h4>
              {autoLockMsg && <p className="text-[11px] text-emerald-300">{autoLockMsg}</p>}
              <div className="flex flex-wrap items-center gap-2.5">
                <select
                  value={autoLockMinInput}
                  onChange={(e) => setAutoLockMinInput(Number(e.target.value))}
                  className="flex-1 min-w-[160px] px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
                >
                  <option value={5}>5 menit</option>
                  <option value={15}>15 menit (default)</option>
                  <option value={30}>30 menit</option>
                  <option value={60}>1 jam</option>
                  <option value={120}>2 jam</option>
                  <option value={240}>4 jam</option>
                </select>
                <button
                  type="button"
                  onClick={() => void handleSaveAutoLock()}
                  className="px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
                >
                  Simpan Auto-Lock
                </button>
              </div>
              <p className="text-[11px] text-zinc-500">
                Saat terkunci karena idle atau refresh, sesi login tetap aktif sehingga cukup buka kembali dengan PIN/Master Passphrase.
              </p>
            </div>
          </div>

          {/* Local Browser Quick Unlock PIN */}
          <div className="p-4 rounded-xl bg-zinc-950/70 border border-zinc-800 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-zinc-200">Quick Unlock PIN (6 Digit · Browser Ini)</h4>
              {quickUnlock.enabled ? (
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
                  Aktif
                  {quickUnlock.expiresAt != null
                    ? ` · ${formatRemainingDuration(Math.max(0, Math.floor((quickUnlock.expiresAt - Date.now()) / 1000)))}`
                    : ''}
                </span>
              ) : (
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-zinc-800 text-zinc-400">
                  Nonaktif
                </span>
              )}
            </div>
            <p className="text-[11px] text-zinc-400 leading-relaxed">
              Membungkus Master Passphrase secara lokal di browser dengan PBKDF2-SHA256 + AES-256-GCM. Otomatis terhapus saat kedaluwarsa, logout, ganti Master Passphrase, atau 5× salah.
            </p>
            {pinErr && (
              <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2 rounded-lg">
                {pinErr}
              </p>
            )}
            {pinMsg && (
              <p className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 p-2 rounded-lg">
                {pinMsg}
              </p>
            )}
            <form onSubmit={handleSaveQuickPin} className="space-y-2.5 text-xs">
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={6}
                  required
                  placeholder="PIN 6 digit"
                  value={pinInput}
                  onChange={(e) => setPinInput(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  className={`${inputCls} text-center font-mono tracking-[0.25em]`}
                />
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={6}
                  required
                  placeholder="Ulangi PIN"
                  value={pinConfirm}
                  onChange={(e) => setPinConfirm(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  className={`${inputCls} text-center font-mono tracking-[0.25em]`}
                />
              </div>
              <select
                value={pinTtlSec}
                onChange={(e) => setPinTtlSec(Number(e.target.value))}
                className={inputCls}
              >
                <option value={0}>Batas waktu: Ikuti sisa sesi login</option>
                <option value={4 * 3600}>Batas waktu: 4 jam</option>
                <option value={12 * 3600}>Batas waktu: 12 jam</option>
                <option value={24 * 3600}>Batas waktu: 1 hari (24 jam)</option>
                <option value={7 * 86400}>Batas waktu: 7 hari</option>
              </select>
              <div className="flex flex-wrap items-center gap-2 pt-0.5">
                <button
                  type="submit"
                  disabled={pinBusy}
                  className="px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
                >
                  {pinBusy ? 'Mengenkripsi...' : quickUnlock.enabled ? 'Perbarui PIN' : 'Aktifkan PIN'}
                </button>
                {quickUnlock.enabled && (
                  <button
                    type="button"
                    onClick={() => {
                      clearQuickUnlockPin();
                      setPinMsg('PIN Unlock lokal di browser ini telah dihapus.');
                      setPinErr(null);
                    }}
                    className="inline-flex items-center gap-1 px-3 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-rose-500/15 text-zinc-300 hover:text-rose-300 border border-zinc-700/80 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Hapus PIN
                  </button>
                )}
              </div>
            </form>
          </div>
        </div>
      </div>

      {/* Security Posture & Local Offline UI */}
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <h3 className="text-sm font-medium text-zinc-100">
            Postur Keamanan VPS & Local Offline UI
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
              className="p-3 rounded-lg bg-zinc-950/90 border border-zinc-800/80 flex flex-col gap-1"
            >
              <span className="text-zinc-500">{String(label)}</span>
              <span className={`font-medium ${on ? 'text-emerald-400' : 'text-zinc-600'}`}>
                {on ? 'Aktif' : 'Nonaktif'}
              </span>
            </div>
          ))}
        </div>

        <div className="p-4 rounded-lg bg-zinc-950/90 border border-zinc-800/80 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-medium text-zinc-300">
              <Terminal className="w-3.5 h-3.5 text-zinc-400" />
              Perintah Local Offline UI (Zero-Trust terhadap Frontend VPS)
            </div>
            <div className="flex items-center gap-1.5">
              <a
                href="https://github.com/habibbuchori/wg-tunnel/releases/latest"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-xs text-emerald-300 border border-zinc-800"
              >
                <ExternalLink className="w-3 h-3" />
                Download Binary
              </a>
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(localUICmd);
                  setCopiedCmd(true);
                  window.setTimeout(() => setCopiedCmd(false), 2000);
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-xs text-zinc-300 border border-zinc-800 cursor-pointer"
              >
                {copiedCmd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedCmd ? 'Tersalin' : 'Copy'}
              </button>
            </div>
          </div>
          <code className="block text-xs font-mono text-zinc-200 break-all select-all">
            {localUICmd}
          </code>
          <p className="text-[11px] text-zinc-500">
            SHA-256 TLS Pin: <span className="font-mono text-zinc-400">{status.security.certFingerprintSha256}</span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Network Settings */}
        <form onSubmit={handleSaveNetwork} className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-medium text-zinc-100">Pengaturan Jaringan VPN</h3>
          {netErr && <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2.5 rounded-lg">{netErr}</p>}
          {netMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg">{netMsg}</p>}
          <div>
            <label className="block text-xs text-zinc-400 mb-1">IP Publik / Domain VPS (Endpoint Relay)</label>
            <input
              type="text"
              value={vpsPublicHost}
              onChange={(e) => setVpsPublicHost(e.target.value)}
              placeholder="203.0.113.10 atau relay.kantor.id"
              className={`${inputCls} font-mono`}
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-zinc-400 mb-1">VPN Tunnel CIDR</label>
              <input
                type="text"
                value={vpnCidr}
                onChange={(e) => setVpnCidr(e.target.value)}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Default Keepalive (detik)</label>
              <input
                type="number"
                min={5}
                max={120}
                value={defaultKeepalive}
                onChange={(e) => setDefaultKeepalive(Number(e.target.value))}
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>
          <div>
            <label className="block text-xs text-zinc-400 mb-1">Default DNS (untuk Client .conf)</label>
            <input
              type="text"
              value={defaultDns}
              onChange={(e) => setDefaultDns(e.target.value)}
              placeholder="1.1.1.1"
              className={`${inputCls} font-mono`}
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer"
          >
            Simpan Pengaturan
          </button>
        </form>

        {/* Encrypted Backup & Restore */}
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-medium text-zinc-100">Backup & Restore Vault (.wgpvault)</h3>
            <button
              type="button"
              onClick={() => void handleExportBackup()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700/70 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export Backup
            </button>
          </div>
          <p className="text-xs text-zinc-400 leading-relaxed">
            Saat migrasi ke VPS baru, restore file <code className="text-zinc-200">.wgpvault</code> akan otomatis memulihkan seluruh pasangan port UDP relay di VPS baru.
          </p>
          {backupErr && <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2.5 rounded-lg">{backupErr}</p>}
          {backupMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg">{backupMsg}</p>}
          <form onSubmit={handleRestoreBackup} className="space-y-3">
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Pilih File .wgpvault</label>
              <input
                type="file"
                accept=".wgpvault,.json"
                onChange={(e) => void handleBackupFilePick(e)}
                className="block w-full text-xs text-zinc-400 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-zinc-800 file:bg-zinc-900 file:text-zinc-200 hover:file:bg-zinc-800"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Master Passphrase File Backup</label>
              <input
                type="password"
                required
                value={restorePass}
                onChange={(e) => setRestorePass(e.target.value)}
                placeholder="Passphrase saat backup dibuat"
                className={inputCls}
              />
            </div>
            <button
              type="submit"
              disabled={!restoreJson || !restorePass}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700/80 cursor-pointer disabled:opacity-40"
            >
              <Upload className="w-3.5 h-3.5" />
              Restore & Sinkronkan Relays
            </button>
          </form>
        </div>

        {/* Change Master Passphrase */}
        <form onSubmit={handleChangeMaster} className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-3.5">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-zinc-400" />
            <h3 className="text-sm font-medium text-zinc-100">Ganti Master Passphrase Vault</h3>
          </div>
          {masterErr && <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2.5 rounded-lg">{masterErr}</p>}
          {masterMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg">{masterMsg}</p>}
          <input
            type="password"
            required
            placeholder="Master Passphrase saat ini"
            value={curMaster}
            onChange={(e) => setCurMaster(e.target.value)}
            className={inputCls}
          />
          <input
            type="password"
            required
            placeholder="Master Passphrase baru (min. 10 karakter)"
            value={newMaster}
            onChange={(e) => setNewMaster(e.target.value)}
            className={inputCls}
          />
          <button
            type="submit"
            className="px-4 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700/80 cursor-pointer"
          >
            Enkripsi Ulang Vault
          </button>
        </form>

        {/* Change Login Password & Recovery Codes */}
        <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 space-y-5">
          <form onSubmit={handleChangePassword} className="space-y-3">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-zinc-400" />
              <h3 className="text-sm font-medium text-zinc-100">Ganti Password Login Admin</h3>
            </div>
            {passErr && <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2.5 rounded-lg">{passErr}</p>}
            {passMsg && <p className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg">{passMsg}</p>}
            <input
              type="password"
              required
              placeholder="Password login saat ini"
              value={curPass}
              onChange={(e) => setCurPass(e.target.value)}
              className={inputCls}
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <input
                type="password"
                required
                placeholder="Password baru (min. 12 char)"
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                className={inputCls}
              />
              <input
                type="text"
                required
                maxLength={6}
                placeholder="Kode 2FA (6 digit)"
                value={passTotp}
                onChange={(e) => setPassTotp(e.target.value.replace(/\D/g, ''))}
                className={`${inputCls} font-mono`}
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700/80 cursor-pointer"
            >
              Simpan Password Baru
            </button>
          </form>

          <div className="border-t border-zinc-800/80 pt-4 space-y-3">
            <h4 className="text-xs font-medium text-zinc-300">Regenerate Kode Recovery 2FA</h4>
            {recErr && <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/20 p-2.5 rounded-lg">{recErr}</p>}
            <form onSubmit={handleRegenRecovery} className="flex flex-wrap gap-2">
              <input
                type="password"
                required
                placeholder="Password login"
                value={recPass}
                onChange={(e) => setRecPass(e.target.value)}
                className="flex-1 min-w-[140px] px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-zinc-100"
              />
              <input
                type="text"
                required
                maxLength={6}
                placeholder="Kode 2FA"
                value={recTotp}
                onChange={(e) => setRecTotp(e.target.value.replace(/\D/g, ''))}
                className="w-28 px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100"
              />
              <button
                type="submit"
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700/80 cursor-pointer"
              >
                Buat Baru
              </button>
            </form>
            {newRecCodes && (
              <div className="grid grid-cols-2 gap-1.5 p-3 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-xs text-emerald-400">
                {newRecCodes.map((c) => (
                  <div key={c}>{c}</div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Audit Log */}
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5">
        <div className="flex items-center justify-between mb-3">
          <div>
            <h3 className="text-sm font-medium text-zinc-100">Audit Log Keamanan</h3>
            <p className="text-xs text-zinc-500">
              Event autentikasi & operasional minimal tanpa IP peer dan tanpa metadata sensitif.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadAudit()}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>

        <div className="overflow-x-auto max-h-64 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-zinc-500 border-b border-zinc-800/80">
              <tr>
                <th className="py-2 pr-4 font-medium">Waktu (UTC)</th>
                <th className="py-2 pr-4 font-medium">Event</th>
                <th className="py-2 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60 font-mono">
              {auditLogs.map((entry) => (
                <tr key={entry.id}>
                  <td className="py-2 pr-4 text-zinc-500 whitespace-nowrap">{entry.createdAt}</td>
                  <td className="py-2 pr-4 text-emerald-400/90 whitespace-nowrap">{entry.eventType}</td>
                  <td className="py-2 text-zinc-300 font-sans">{entry.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(pendingMode)}
        title={
          pendingMode === 'vps_hub'
            ? 'Aktifkan Mode VPS Hub WireGuard?'
            : 'Kembali ke Mode Zero-Knowledge Blind Relay?'
        }
        message={
          pendingMode === 'vps_hub'
            ? `Blind UDP Relay akan dihentikan dan diganti dengan 1 interface WireGuard Hub userspace pada UDP:${modeHubPort}. MikroTik Pusat dan Client perlu export ulang config 1-peer ke VPS Hub. Catatan: VPS akan menyimpan kunci Hub untuk meneruskan paket.`
            : 'VPS Hub WireGuard akan dihentikan, seluruh kunci Hub pada VPS akan dihapus permanen (0 WG Keys di VPS), dan Blind UDP Relay akan diaktifkan kembali.'
        }
        confirmLabel={pendingMode === 'vps_hub' ? 'Aktifkan VPS Hub' : 'Pindah ke Zero-Knowledge'}
        danger={pendingMode === 'vps_hub'}
        loading={modeSwitching}
        onCancel={() => setPendingMode(null)}
        onConfirm={() => void handleConfirmSwitchMode()}
      />
    </div>
  );
}
