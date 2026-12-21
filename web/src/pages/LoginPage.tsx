import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { apiClient } from '../api/client';
import { useApp } from '../context/AppContext';

export function LoginPage() {
  const { runtime, refreshStatus } = useApp();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await apiClient.login({
        username: username.trim(),
        password,
        totpCode: useRecovery ? undefined : totpCode.trim(),
        recoveryCode: useRecovery ? recoveryCode.trim() : undefined,
      });
      await refreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login gagal.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
              <ShieldCheck className="w-6 h-6 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-100">WG-Panel Login</h1>
              <p className="text-xs text-slate-400">Zero-Knowledge Blind UDP Relay</p>
            </div>
          </div>
          <span className="text-[11px] px-2 py-1 rounded-md bg-slate-800 text-cyan-300 border border-slate-700 font-medium">
            {runtime.mode === 'local-ui' ? 'Local UI' : 'VPS HTTPS'}
          </span>
        </div>

        {runtime.mode === 'local-ui' && (
          <div className="mb-4 p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-300">
            Terhubung aman via Local Offline UI → <span className="font-mono">{runtime.remoteUrl}</span>{' '}
            {runtime.tlsPinned && '(TLS Cert Pinned)'}
          </div>
        )}

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Username</label>
            <input
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          {!useRecovery ? (
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-slate-300">Kode 2FA (Authenticator)</label>
                <button
                  type="button"
                  onClick={() => setUseRecovery(true)}
                  className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  Pakai Recovery Code
                </button>
              </div>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                placeholder="000000"
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-center text-lg font-mono tracking-[0.35em] text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          ) : (
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-slate-300">Single-Use Recovery Code</label>
                <button
                  type="button"
                  onClick={() => setUseRecovery(false)}
                  className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  Kembali ke TOTP
                </button>
              </div>
              <input
                type="text"
                required
                value={recoveryCode}
                onChange={(e) => setRecoveryCode(e.target.value.toUpperCase())}
                placeholder="XXXX-XXXX-XXXX"
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-center font-mono text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full py-2.5 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
          >
            <Lock className="w-4 h-4" />
            {busy ? 'Memverifikasi...' : 'Masuk Panel'}
          </button>
        </form>
      </div>
    </div>
  );
}
