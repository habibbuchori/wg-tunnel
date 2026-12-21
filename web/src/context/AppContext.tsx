import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { ApiError, apiClient, getRuntimeMeta, type RuntimeMeta } from '../api/client';
import { decryptVault, DEFAULT_KDF_ITERATIONS, encryptVault } from '../crypto/vaultCrypto';
import type {
  EncryptedVaultPayload,
  RelayInfo,
  ServerStatus,
  VaultData,
} from '../types/vault';

const AUTO_LOCK_MS = 15 * 60 * 1000; // 15 minutes inactivity auto-lock

interface AppContextValue {
  loading: boolean;
  error: string | null;
  clearError: () => void;
  runtime: RuntimeMeta;
  status: ServerStatus | null;
  refreshStatus: () => Promise<ServerStatus | null>;

  // Unlocked Zero-Knowledge Vault state (held strictly in browser RAM)
  vault: VaultData | null;
  vaultMeta: { salt: string; iterations: number; version: number; updatedAt?: string } | null;
  vaultLocked: boolean;
  savingVault: boolean;
  relays: RelayInfo[];
  portRange: { min: number; max: number };

  unlockVault: (passphrase: string) => Promise<void>;
  lockVault: () => void;
  logout: () => Promise<void>;
  setUnlockedAfterSetup: (data: VaultData, payload: EncryptedVaultPayload, passphrase: string) => void;

  saveVault: (mutator: (draft: VaultData) => VaultData) => Promise<VaultData>;
  changeMasterPassphrase: (currentPassphrase: string, newPassphrase: string) => Promise<void>;
  exportEncryptedBackup: () => Promise<EncryptedVaultPayload>;
  importEncryptedBackup: (backup: EncryptedVaultPayload, backupPassphrase: string) => Promise<{ created: number; updated: number }>;
  refreshRelays: () => Promise<void>;
}

const AppContext = createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: React.ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<ServerStatus | null>(null);
  const [vault, setVault] = useState<VaultData | null>(null);
  const [vaultMeta, setVaultMeta] = useState<{
    salt: string;
    iterations: number;
    version: number;
    updatedAt?: string;
  } | null>(null);
  const [savingVault, setSavingVault] = useState(false);
  const [relays, setRelays] = useState<RelayInfo[]>([]);
  const [portRange, setPortRange] = useState<{ min: number; max: number }>({ min: 40000, max: 49999 });

  // Master passphrase lives ONLY in volatile React ref (never localStorage/sessionStorage/cookies)
  const passphraseRef = useRef<string | null>(null);
  const lastActivityRef = useRef<number>(Date.now());
  const runtime = getRuntimeMeta();

  const clearError = useCallback(() => setError(null), []);

  const lockVault = useCallback(() => {
    passphraseRef.current = null;
    setVault(null);
    setVaultMeta(null);
    setRelays([]);
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const s = await apiClient.getStatus();
      setStatus(s);
      if (s.security) {
        setPortRange({ min: s.security.relayPortMin, max: s.security.relayPortMax });
      }
      if (!s.authenticated) {
        lockVault();
      }
      return s;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Gagal menghubungi server VPS';
      setError(msg);
      return null;
    }
  }, [lockVault]);

  const refreshRelays = useCallback(async () => {
    try {
      const resp = await apiClient.listRelays();
      setRelays(resp.relays);
      setPortRange(resp.portRange);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        lockVault();
        await refreshStatus();
      }
    }
  }, [lockVault, refreshStatus]);

  useEffect(() => {
    (async () => {
      setLoading(true);
      await refreshStatus();
      setLoading(false);
    })();
  }, [refreshStatus]);

  // Poll live Blind UDP Relay telemetry every 5s while unlocked
  useEffect(() => {
    if (!vault || !status?.authenticated) return;
    void refreshRelays();
    const timer = window.setInterval(() => {
      void refreshRelays();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [vault, status?.authenticated, refreshRelays]);

  // Auto-lock vault after 15 minutes of user inactivity
  useEffect(() => {
    if (!vault) return;
    const bump = () => {
      lastActivityRef.current = Date.now();
    };
    const events = ['mousemove', 'keydown', 'click', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, bump, { passive: true }));
    const checker = window.setInterval(() => {
      if (Date.now() - lastActivityRef.current > AUTO_LOCK_MS) {
        lockVault();
      }
    }, 15_000);
    return () => {
      events.forEach((ev) => window.removeEventListener(ev, bump));
      window.clearInterval(checker);
    };
  }, [vault, lockVault]);

  const unlockVault = useCallback(async (passphrase: string) => {
    const encrypted = await apiClient.getVault();
    const decrypted = await decryptVault(encrypted, passphrase);
    passphraseRef.current = passphrase;
    lastActivityRef.current = Date.now();
    setVault(decrypted);
    setVaultMeta({
      salt: encrypted.salt,
      iterations: encrypted.iterations,
      version: encrypted.version,
      updatedAt: encrypted.updatedAt,
    });
    await refreshRelays();
  }, [refreshRelays]);

  const setUnlockedAfterSetup = useCallback(
    (data: VaultData, payload: EncryptedVaultPayload, passphrase: string) => {
      passphraseRef.current = passphrase;
      lastActivityRef.current = Date.now();
      setVault(data);
      setVaultMeta({
        salt: payload.salt,
        iterations: payload.iterations,
        version: payload.version || 1,
        updatedAt: new Date().toISOString(),
      });
    },
    [],
  );

  const logout = useCallback(async () => {
    try {
      await apiClient.logout();
    } finally {
      lockVault();
      await refreshStatus();
    }
  }, [lockVault, refreshStatus]);

  const saveVault = useCallback(
    async (mutator: (draft: VaultData) => VaultData): Promise<VaultData> => {
      if (!vault || !vaultMeta || !passphraseRef.current) {
        throw new Error('Vault terkunci. Silakan unlock terlebih dahulu.');
      }
      setSavingVault(true);
      try {
        const cloned = JSON.parse(JSON.stringify(vault)) as VaultData;
        const nextData = mutator(cloned);
        const encrypted = await encryptVault(nextData, passphraseRef.current, {
          saltB64: vaultMeta.salt,
          iterations: vaultMeta.iterations,
          version: vaultMeta.version,
        });
        const res = await apiClient.putVault({
          ciphertext: encrypted.ciphertext,
          iv: encrypted.iv,
          salt: encrypted.salt,
          iterations: encrypted.iterations,
          expectedVersion: vaultMeta.version,
        });
        setVault(nextData);
        setVaultMeta({
          ...vaultMeta,
          version: res.version,
          updatedAt: res.updatedAt,
        });
        return nextData;
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          lockVault();
          await refreshStatus();
        }
        throw err;
      } finally {
        setSavingVault(false);
      }
    },
    [vault, vaultMeta, lockVault, refreshStatus],
  );

  const changeMasterPassphrase = useCallback(
    async (currentPassphrase: string, newPassphrase: string) => {
      if (!vault || !vaultMeta || !passphraseRef.current) {
        throw new Error('Vault terkunci.');
      }
      if (currentPassphrase !== passphraseRef.current) {
        throw new Error('Master Passphrase saat ini tidak cocok.');
      }
      if (newPassphrase.length < 10) {
        throw new Error('Master Passphrase baru minimal 10 karakter.');
      }
      setSavingVault(true);
      try {
        // Fresh random 32-byte salt + 600k iterations
        const encrypted = await encryptVault(vault, newPassphrase, {
          iterations: DEFAULT_KDF_ITERATIONS,
          version: vaultMeta.version,
        });
        const res = await apiClient.putVault({
          ciphertext: encrypted.ciphertext,
          iv: encrypted.iv,
          salt: encrypted.salt,
          iterations: encrypted.iterations,
          expectedVersion: vaultMeta.version,
        });
        passphraseRef.current = newPassphrase;
        setVaultMeta({
          salt: encrypted.salt,
          iterations: encrypted.iterations,
          version: res.version,
          updatedAt: res.updatedAt,
        });
      } finally {
        setSavingVault(false);
      }
    },
    [vault, vaultMeta],
  );

  const exportEncryptedBackup = useCallback(async () => {
    return apiClient.getVault();
  }, []);

  const importEncryptedBackup = useCallback(
    async (backup: EncryptedVaultPayload, backupPassphrase: string) => {
      if (!vaultMeta || !passphraseRef.current) {
        throw new Error('Vault harus dalam keadaan unlocked untuk restore backup.');
      }
      // Verify backup locally with backupPassphrase first
      const restoredData = await decryptVault(backup, backupPassphrase);
      // Re-encrypt with current active session master passphrase & push to VPS
      const encrypted = await encryptVault(restoredData, passphraseRef.current, {
        saltB64: vaultMeta.salt,
        iterations: vaultMeta.iterations,
        version: vaultMeta.version,
      });
      const res = await apiClient.putVault({
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv,
        salt: encrypted.salt,
        iterations: encrypted.iterations,
        expectedVersion: vaultMeta.version,
      });
      setVault(restoredData);
      setVaultMeta({
        ...vaultMeta,
        version: res.version,
        updatedAt: res.updatedAt,
      });
      // Reconcile opaque UDP relay port pairs on VPS so MikroTik/clients reconnect immediately!
      const reconcileResult = await apiClient.reconcileRelays(
        restoredData.tunnels.map((t) => ({
          id: t.relayId,
          portA: t.portA,
          portB: t.portB,
          enabled: t.enabled,
        })),
      );
      await refreshRelays();
      return reconcileResult;
    },
    [vaultMeta, refreshRelays],
  );

  return (
    <AppContext.Provider
      value={{
        loading,
        error,
        clearError,
        runtime,
        status,
        refreshStatus,
        vault,
        vaultMeta,
        vaultLocked: Boolean(status?.authenticated && !vault),
        savingVault,
        relays,
        portRange,
        unlockVault,
        lockVault,
        logout,
        setUnlockedAfterSetup,
        saveVault,
        changeMasterPassphrase,
        exportEncryptedBackup,
        importEncryptedBackup,
        refreshRelays,
      }}
    >
      {children}
    </AppContext.Provider>
  );
}

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}
