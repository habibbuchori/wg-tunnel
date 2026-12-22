import React, { useState } from 'react';
import { AlertTriangle, Check, Copy, KeyRound, Lock, Server, ShieldCheck } from 'lucide-react';
import QRCode from 'qrcode';
import { apiClient } from '../api/client';
import { useApp } from '../context/AppContext';
import { DEFAULT_KDF_ITERATIONS, encryptVault, isWebCryptoAvailable } from '../crypto/vaultCrypto';
import { createEmptyVault, type ArchitectureMode } from '../types/vault';

export function SetupWizard() {
  const { status, refreshStatus, setUnlockedAfterSetup } = useApp();
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [setupToken, setSetupToken] = useState('');
  const [totpSecret, setTotpSecret] = useState('');
  const [totpQr, setTotpQr] = useState('');
  const [totpCode, setTotpCode] = useState('');

  const [architectureMode, setArchitectureMode] = useState<ArchitectureMode>('zero_knowledge');
  const [hubListenPort, setHubListenPort] = useState<number>(
    status?.security?.relayPortMin ?? 40000,
  );

  const [masterPassphrase, setMasterPassphrase] = useState('');
  const [confirmMaster, setConfirmMaster] = useState('');
  const [vpsPublicHost, setVpsPublicHost] = useState(() =>
    typeof window !== 'undefined' && window.location.hostname !== '127.0.0.1' && window.location.hostname !== 'localhost'
      ? window.location.hostname
      : '',
  );
  const [vpnCidr, setVpnCidr] = useState('10.100.0.0/24');

  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const webCryptoOK = isWebCryptoAvailable();

  const handleStep1Next = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (username.trim().length < 3) {
      setError('Username minimal 3 karakter.');
      return;
    }
    if (password.length < 12) {
      setError('Password login admin minimal 12 karakter.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Konfirmasi password login tidak cocok.');
      return;
    }

    setBusy(true);
    try {
      const init = await apiClient.initSetup(username.trim());
      setSetupToken(init.setupToken);
      setTotpSecret(init.totpSecret);
      const qr = await QRCode.toDataURL(init.otpauthUri, { width: 200, margin: 2 });
      setTotpQr(qr);
      setStep(2);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal memulai setup TOTP.');
    } finally {
      setBusy(false);
    }
  };

  const handleStep2Next = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!/^\d{6}$/.test(totpCode.trim())) {
      setError('Masukkan 6 digit kode dari Google Authenticator / Authy.');
      return;
    }
    setStep(3);
  };

  const handleFinishSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (masterPassphrase.length < 10) {
      setError('Master Passphrase Vault minimal 10 karakter.');
      return;
    }
    if (masterPassphrase === password) {
      setError('Demi keamanan Zero-Knowledge, Master Passphrase Vault harus berbeda dari password login.');
      return;
    }
    if (masterPassphrase !== confirmMaster) {
      setError('Konfirmasi Master Passphrase tidak cocok.');
      return;
    }

    setBusy(true);
    try {
      const normalizedCidr = vpnCidr.trim() || '10.100.0.0/24';
      const initialData = createEmptyVault(vpsPublicHost.trim(), normalizedCidr);
      const encryptedVault = await encryptVault(initialData, masterPassphrase, {
        iterations: DEFAULT_KDF_ITERATIONS,
        version: 1,
      });

      const res = await apiClient.completeSetup({
        setupToken,
        username: username.trim(),
        password,
        totpCode: totpCode.trim(),
        initialVault: encryptedVault,
        architectureMode,
        hubListenPort: architectureMode === 'vps_hub' ? hubListenPort : undefined,
        vpnCidr: normalizedCidr,
      });

      if (res.architectureMode === 'vps_hub' && res.hub) {
        initialData.settings.hub = {
          publicKey: res.hub.publicKey,
          listenPort: res.hub.listenPort,
          hubIp: res.hub.hubIp,
        };
      }

      setRecoveryCodes(res.recoveryCodes);
      setUnlockedAfterSetup(initialData, encryptedVault, masterPassphrase);
      setStep(4);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menyelesaikan setup.');
    } finally {
      setBusy(false);
    }
  };

  const handleEnterDashboard = async () => {
    await refreshStatus();
  };

  return (
    <div className="min-h-screen bg-zinc-950 flex items-center justify-center p-4">
      <div className="max-w-lg w-full bg-zinc-900 border border-zinc-800 rounded-2xl p-6 sm:p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
            <ShieldCheck className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-zinc-100">Inisialisasi WG-Panel</h1>
            <p className="text-xs text-zinc-400">
              Setup Zero-Knowledge Vault & Blind UDP Relay — Langkah {step} dari 4
            </p>
          </div>
        </div>

        {!webCryptoOK && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs text-rose-200">
            Web Crypto API tidak aktif! Pastikan Anda membuka panel melalui HTTPS atau Local Offline UI (http://127.0.0.1).
          </div>
        )}

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
            {error}
          </div>
        )}

        {step === 1 && (
          <form onSubmit={handleStep1Next} className="space-y-4">
            <p className="text-sm text-zinc-300">
              Buat akun admin untuk autentikasi ke server VPS (disimpan sebagai hash <strong>Argon2id</strong>).
            </p>
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Username Admin</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-700 text-sm text-zinc-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Password Login (min. 12 karakter)</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-700 text-sm text-zinc-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Konfirmasi Password Login</label>
              <input
                type="password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-700 text-sm text-zinc-100"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !webCryptoOK}
              className="w-full py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Menyiapkan 2FA...' : 'Lanjut ke 2FA Authenticator →'}
            </button>
          </form>
        )}

        {step === 2 && (
          <form onSubmit={handleStep2Next} className="space-y-4">
            <p className="text-sm text-zinc-300">
              Scan QR code berikut menggunakan <strong>Google Authenticator / Authy / 1Password</strong> lalu masukkan kode 6 digit untuk verifikasi.
            </p>
            <div className="flex flex-col items-center p-4 rounded-xl bg-zinc-950 border border-zinc-800">
              {totpQr && <img src={totpQr} alt="TOTP QR" className="rounded-lg border-4 border-white w-44 h-44" />}
              <p className="text-[11px] text-zinc-400 mt-3">Secret Key Manual:</p>
              <code className="text-xs font-mono text-emerald-300 mt-0.5 select-all break-all text-center">
                {totpSecret}
              </code>
            </div>
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Kode 6 Digit 2FA</label>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                placeholder="123456"
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-700 text-center text-lg font-mono tracking-[0.4em] text-zinc-100"
              />
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setStep(1)}
                className="px-4 py-2.5 rounded-lg text-sm font-medium bg-zinc-800 text-zinc-200 cursor-pointer"
              >
                Kembali
              </button>
              <button
                type="submit"
                className="flex-1 py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
              >
                Lanjut ke Master Passphrase Vault →
              </button>
            </div>
          </form>
        )}

        {step === 3 && (
          <form onSubmit={handleFinishSetup} className="space-y-4">
            {/* Architecture Mode Selection */}
            <div className="space-y-2">
              <label className="block text-xs font-semibold text-zinc-200">
                Pilih Mode Arsitektur VPN
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => setArchitectureMode('zero_knowledge')}
                  className={`p-3.5 rounded-xl border text-left transition-colors cursor-pointer space-y-1.5 ${
                    architectureMode === 'zero_knowledge'
                      ? 'bg-emerald-500/12 border-emerald-500/50 text-zinc-100'
                      : 'bg-zinc-950/80 border-zinc-800 text-zinc-400 hover:border-zinc-700'
                  }`}
                >
                  <div className="flex items-center gap-2 text-xs font-semibold">
                    <ShieldCheck className={`w-4 h-4 ${architectureMode === 'zero_knowledge' ? 'text-emerald-400' : 'text-zinc-500'}`} />
                    <span>Zero-Knowledge Relay</span>
                  </div>
                  <p className="text-[11px] leading-relaxed text-zinc-400">
                    <strong>0 kunci WG di VPS</strong> (E2EE penuh). Aman walau VPS disusupi. Dilengkapi 1-Klik Auto-Push ke MikroTik via Local UI.
                  </p>
                </button>

                <button
                  type="button"
                  onClick={() => setArchitectureMode('vps_hub')}
                  className={`p-3.5 rounded-xl border text-left transition-colors cursor-pointer space-y-1.5 ${
                    architectureMode === 'vps_hub'
                      ? 'bg-sky-500/12 border-sky-500/50 text-zinc-100'
                      : 'bg-zinc-950/80 border-zinc-800 text-zinc-400 hover:border-zinc-700'
                  }`}
                >
                  <div className="flex items-center gap-2 text-xs font-semibold">
                    <Server className={`w-4 h-4 ${architectureMode === 'vps_hub' ? 'text-sky-400' : 'text-zinc-500'}`} />
                    <span>VPS Hub WireGuard</span>
                  </div>
                  <p className="text-[11px] leading-relaxed text-zinc-400">
                    <strong>Paling Praktis:</strong> MikroTik Pusat cukup <strong>1 peer ke VPS</strong>. Tambah/hapus user instan tanpa sentuh MikroTik lagi.
                  </p>
                </button>
              </div>

              {architectureMode === 'vps_hub' && (
                <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-200 flex items-start gap-2 leading-relaxed">
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                  <span>
                    <strong>Catatan Keamanan VPS Hub:</strong> VPS menjalankan interface WireGuard Hub userspace sehingga menyimpan kunci Hub &amp; meneruskan paket. Jika VPS disusupi, target LAN yang dibuka ke VPS dapat diakses dari VPS. Mode ini bisa diganti kapan saja di Pengaturan.
                  </span>
                </div>
              )}
            </div>

            <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-200 leading-relaxed flex gap-2.5">
              <Lock className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              <span>
                <strong>Vault Terenkripsi E2EE:</strong> Master Passphrase ini mengenkripsi seluruh data topologi &amp; kunci node dengan <strong>AES-256-GCM di browser Anda</strong>. Passphrase ini <strong>TIDAK PERNAH dikirim ke VPS</strong>.
              </span>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">
                Master Passphrase Vault (min. 10 karakter, berbeda dari password login)
              </label>
              <input
                type="password"
                required
                value={masterPassphrase}
                onChange={(e) => setMasterPassphrase(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-700 text-sm text-zinc-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">Konfirmasi Master Passphrase</label>
              <input
                type="password"
                required
                value={confirmMaster}
                onChange={(e) => setConfirmMaster(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-700 text-sm text-zinc-100"
              />
            </div>

            <div className={`grid grid-cols-1 ${architectureMode === 'vps_hub' ? 'sm:grid-cols-3' : 'sm:grid-cols-2'} gap-3 pt-1`}>
              <div>
                <label className="block text-xs font-medium text-zinc-300 mb-1">IP Publik / Domain VPS</label>
                <input
                  type="text"
                  value={vpsPublicHost}
                  onChange={(e) => setVpsPublicHost(e.target.value)}
                  placeholder="203.0.113.10"
                  className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-700 text-xs font-mono text-zinc-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-zinc-300 mb-1">Subnet Tunnel VPN</label>
                <input
                  type="text"
                  value={vpnCidr}
                  onChange={(e) => setVpnCidr(e.target.value)}
                  placeholder="10.100.0.0/24"
                  className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-700 text-xs font-mono text-zinc-100"
                />
              </div>
              {architectureMode === 'vps_hub' && (
                <div>
                  <label className="block text-xs font-medium text-zinc-300 mb-1">Port UDP VPS Hub</label>
                  <input
                    type="number"
                    min={status?.security?.relayPortMin ?? 1024}
                    max={status?.security?.relayPortMax ?? 65535}
                    value={hubListenPort}
                    onChange={(e) => setHubListenPort(Number(e.target.value))}
                    className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-700 text-xs font-mono text-zinc-100"
                  />
                </div>
              )}
            </div>

            <div className="flex gap-2 pt-1">
              <button
                type="button"
                onClick={() => setStep(2)}
                className="px-4 py-2.5 rounded-lg text-sm font-medium bg-zinc-800 text-zinc-200 cursor-pointer"
              >
                Kembali
              </button>
              <button
                type="submit"
                disabled={busy}
                className="flex-1 py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
              >
                {busy ? 'Mengenkripsi Vault (PBKDF2 600k)...' : 'Selesaikan Setup & Enkripsi Vault'}
              </button>
            </div>
          </form>
        )}

        {step === 4 && (
          <div className="space-y-4">
            <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex gap-2.5">
              <KeyRound className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
              <span>
                <strong>Simpan Kode Recovery 2FA ini sekarang!</strong> Kode ini hanya ditampilkan satu kali jika Anda kehilangan perangkat authenticator.
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 p-4 rounded-xl bg-zinc-950 border border-zinc-800 font-mono text-xs text-emerald-300">
              {recoveryCodes.map((code) => (
                <div key={code} className="px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 text-center">
                  {code}
                </div>
              ))}
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(recoveryCodes.join('\n'));
                  setCopiedCodes(true);
                }}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg text-sm font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 cursor-pointer"
              >
                {copiedCodes ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                {copiedCodes ? 'Tersalin' : 'Copy Semua'}
              </button>
              <button
                type="button"
                onClick={() => void handleEnterDashboard()}
                className="flex-1 py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
              >
                Masuk ke Dashboard WG-Panel →
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
