import React, { useEffect, useState } from 'react';
import { Clock, KeyRound, Lock, LogOut, ShieldCheck, Trash2 } from 'lucide-react';
import { formatRemainingDuration, isValidQuickPin } from '../crypto/quickUnlock';
import { useApp } from '../context/AppContext';

const PIN_TTL_OPTIONS: Array<{ sec: number; label: string }> = [
  { sec: 0, label: 'Ikuti sisa sesi login' },
  { sec: 4 * 3600, label: '4 jam' },
  { sec: 12 * 3600, label: '12 jam' },
  { sec: 24 * 3600, label: '1 hari (24 jam)' },
  { sec: 7 * 86400, label: '7 hari' },
];

export function VaultUnlockPage() {
  const {
    status,
    sessionRemainingSec,
    quickUnlock,
    unlockVault,
    unlockVaultWithPin,
    clearQuickUnlockPin,
    logout,
  } = useApp();

  const [mode, setMode] = useState<'pin' | 'passphrase'>(quickUnlock.enabled ? 'pin' : 'passphrase');
  const [pin, setPin] = useState('');
  const [passphrase, setPassphrase] = useState('');

  const [enableQuickPin, setEnableQuickPin] = useState(false);
  const [newPin, setNewPin] = useState('');
  const [confirmNewPin, setConfirmNewPin] = useState('');
  const [pinTtlSec, setPinTtlSec] = useState<number>(0);

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!quickUnlock.enabled && mode === 'pin') {
      setMode('passphrase');
    }
  }, [quickUnlock.enabled, mode]);

  const pinRemainingSec =
    quickUnlock.expiresAt != null
      ? Math.max(0, Math.floor((quickUnlock.expiresAt - Date.now()) / 1000))
      : null;

  const handlePinUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!isValidQuickPin(pin)) {
      setError('PIN Unlock harus tepat 6 digit angka.');
      return;
    }
    setBusy(true);
    try {
      await unlockVaultWithPin(pin);
      setPin('');
    } catch (err) {
      setPin('');
      setError(err instanceof Error ? err.message : 'Gagal membuka vault dengan PIN.');
    } finally {
      setBusy(false);
    }
  };

  const handlePassphraseUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (enableQuickPin) {
      if (!isValidQuickPin(newPin)) {
        setError('PIN Unlock baru harus tepat 6 digit angka.');
        return;
      }
      if (newPin !== confirmNewPin) {
        setError('Konfirmasi PIN Unlock tidak cocok.');
        return;
      }
    }
    setBusy(true);
    try {
      await unlockVault(
        passphrase,
        enableQuickPin ? { pin: newPin, ttlSec: pinTtlSec } : undefined,
      );
      setPassphrase('');
      setNewPin('');
      setConfirmNewPin('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal mendekripsi vault.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-zinc-950 flex items-center justify-center p-4">
      <div className="max-w-md w-full bg-zinc-900 border border-zinc-800 rounded-2xl p-6 sm:p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-5">
          <div className="w-11 h-11 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center shrink-0">
            {mode === 'pin' ? (
              <Lock className="w-6 h-6 text-amber-400" />
            ) : (
              <KeyRound className="w-6 h-6 text-amber-400" />
            )}
          </div>
          <div className="min-w-0">
            <h1 className="text-xl font-bold text-zinc-100">
              {mode === 'pin' ? 'Masukkan PIN Unlock' : 'Buka Zero-Knowledge Vault'}
            </h1>
            <p className="text-xs text-zinc-400 truncate">
              Sesi login aktif sebagai <strong className="text-zinc-200">{status?.username}</strong>
            </p>
          </div>
        </div>

        {sessionRemainingSec !== null && (
          <div className="mb-4 px-3 py-2 rounded-lg bg-zinc-950/90 border border-zinc-800 flex items-center justify-between text-[11px] text-zinc-400">
            <span className="inline-flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-emerald-400" />
              Sisa masa berlaku sesi login
            </span>
            <span className="font-mono text-zinc-200">
              {formatRemainingDuration(sessionRemainingSec)}
            </span>
          </div>
        )}

        <div className="mb-5 p-3.5 rounded-xl bg-zinc-950 border border-zinc-800 text-xs text-zinc-400 leading-relaxed flex gap-2.5">
          <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
          <span>
            {mode === 'pin' ? (
              <>
                PIN 6 digit membuka pembungkus AES-256-GCM <strong>lokal di browser ini</strong>. PIN dan Master Passphrase tidak pernah dikirim ke VPS.
              </>
            ) : (
              <>
                Ciphertext vault diunduh dari VPS dan didekripsi <strong>100% lokal di RAM browser Anda</strong> menggunakan PBKDF2-SHA256 + AES-256-GCM. Passphrase tidak pernah dikirim ke server.
              </>
            )}
          </span>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
            {error}
          </div>
        )}

        {mode === 'pin' ? (
          <form onSubmit={handlePinUnlock} className="space-y-4">
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-zinc-300">PIN Unlock (6 Digit)</label>
                {pinRemainingSec !== null && (
                  <span className="text-[11px] text-zinc-500">
                    PIN berlaku · {formatRemainingDuration(pinRemainingSec)}
                  </span>
                )}
              </div>
              <input
                type="password"
                inputMode="numeric"
                maxLength={6}
                required
                autoFocus
                value={pin}
                onChange={(e) => setPin(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="••••••"
                className="w-full px-3.5 py-3 rounded-lg bg-zinc-950 border border-zinc-700 text-center text-2xl font-mono tracking-[0.5em] text-zinc-100 focus:outline-none focus:border-emerald-500"
              />
              {quickUnlock.remainingAttempts < quickUnlock.maxAttempts && (
                <p className="text-[11px] text-amber-300 mt-1.5">
                  Sisa percobaan sebelum PIN lokal dihapus: {quickUnlock.remainingAttempts} dari {quickUnlock.maxAttempts}
                </p>
              )}
            </div>

            <button
              type="submit"
              disabled={busy || pin.length !== 6}
              className="w-full py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Membuka Vault Lokal...' : 'Buka dengan PIN'}
            </button>

            <div className="flex items-center justify-between gap-2 pt-1 text-xs">
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setMode('passphrase');
                }}
                className="text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Pakai Master Passphrase
              </button>
              <button
                type="button"
                onClick={() => {
                  clearQuickUnlockPin();
                  setError(null);
                  setPin('');
                  setMode('passphrase');
                }}
                className="inline-flex items-center gap-1 text-zinc-500 hover:text-rose-300 cursor-pointer"
              >
                <Trash2 className="w-3 h-3" />
                Hapus PIN browser ini
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={handlePassphraseUnlock} className="space-y-4">
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-zinc-300">Master Passphrase Vault</label>
                {quickUnlock.enabled && (
                  <button
                    type="button"
                    onClick={() => {
                      setError(null);
                      setMode('pin');
                    }}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    Kembali ke PIN
                  </button>
                )}
              </div>
              <input
                type="password"
                required
                autoFocus
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Masukkan Master Passphrase..."
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-700 text-sm text-zinc-100 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="p-3 rounded-xl bg-zinc-950/70 border border-zinc-800 space-y-3">
              <label className="flex items-start gap-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableQuickPin}
                  onChange={(e) => setEnableQuickPin(e.target.checked)}
                  className="mt-0.5 accent-emerald-500"
                />
                <span>
                  {quickUnlock.enabled
                    ? 'Perbarui PIN Unlock cepat (6 digit) di browser ini'
                    : 'Aktifkan PIN Unlock cepat (6 digit) di browser ini'}
                  <span className="block text-[11px] text-zinc-500 mt-0.5">
                    Saat refresh, cukup masukkan 6 digit PIN tanpa mengetik ulang Master Passphrase panjang.
                  </span>
                </span>
              </label>

              {enableQuickPin && (
                <div className="space-y-2.5 pt-2 border-t border-zinc-800/80 text-xs">
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-zinc-400 mb-1">PIN Baru (6 digit)</label>
                      <input
                        type="password"
                        inputMode="numeric"
                        maxLength={6}
                        required
                        value={newPin}
                        onChange={(e) => setNewPin(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="000000"
                        className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 text-center font-mono tracking-[0.25em] text-zinc-100 focus:outline-none focus:border-emerald-500"
                      />
                    </div>
                    <div>
                      <label className="block text-zinc-400 mb-1">Ulangi PIN</label>
                      <input
                        type="password"
                        inputMode="numeric"
                        maxLength={6}
                        required
                        value={confirmNewPin}
                        onChange={(e) => setConfirmNewPin(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="000000"
                        className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 text-center font-mono tracking-[0.25em] text-zinc-100 focus:outline-none focus:border-emerald-500"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-zinc-400 mb-1">Batas Waktu PIN</label>
                    <select
                      value={pinTtlSec}
                      onChange={(e) => setPinTtlSec(Number(e.target.value))}
                      className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 text-zinc-100 focus:outline-none focus:border-emerald-500"
                    >
                      {PIN_TTL_OPTIONS.map((opt) => (
                        <option key={opt.sec} value={opt.sec}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              )}
            </div>

            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Mendekripsi Lokal (PBKDF2 600k)...' : 'Unlock Vault'}
            </button>
          </form>
        )}

        <div className="mt-5 pt-4 border-t border-zinc-800 flex justify-center">
          <button
            type="button"
            onClick={() => void logout()}
            className="inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-rose-300 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Logout dari sesi ini
          </button>
        </div>
      </div>
    </div>
  );
}
