import React, { useState } from 'react';
import { KeyRound, LogOut, ShieldCheck } from 'lucide-react';
import { useApp } from '../context/AppContext';

export function VaultUnlockPage() {
  const { status, unlockVault, logout } = useApp();
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await unlockVault(passphrase);
      setPassphrase('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal mendekripsi vault.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-5">
          <div className="w-11 h-11 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center">
            <KeyRound className="w-6 h-6 text-amber-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">Buka Zero-Knowledge Vault</h1>
            <p className="text-xs text-slate-400">
              Sesi login aktif sebagai <strong className="text-slate-200">{status?.username}</strong>
            </p>
          </div>
        </div>

        <div className="mb-5 p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-xs text-slate-400 leading-relaxed flex gap-2.5">
          <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
          <span>
            Ciphertext vault diunduh dari VPS dan didekripsi <strong>100% lokal di RAM browser Anda</strong> menggunakan PBKDF2-SHA256 + AES-256-GCM. Passphrase tidak pernah dikirim ke server.
          </span>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleUnlock} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Master Passphrase Vault</label>
            <input
              type="password"
              required
              autoFocus
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Masukkan Master Passphrase..."
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <button
            type="submit"
            disabled={busy}
            className="w-full py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-50"
          >
            {busy ? 'Mendekripsi Lokal (PBKDF2 600k)...' : 'Unlock Vault'}
          </button>
        </form>

        <div className="mt-5 pt-4 border-t border-slate-800 flex justify-center">
          <button
            type="button"
            onClick={() => void logout()}
            className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-rose-300 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Logout dari sesi ini
          </button>
        </div>
      </div>
    </div>
  );
}
