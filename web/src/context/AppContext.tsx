import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { ApiError, apiClient, getRuntimeMeta, type RuntimeMeta } from '../api/client';
import { decryptVault, DEFAULT_KDF_ITERATIONS, encryptVault } from '../crypto/vaultCrypto';
import { computeRelayRates, buildVpsHubSyncPayload } from '../generators/networkUtils';
import {
  clearQuickUnlockRecord,
  createQuickUnlockRecord,
  loadQuickUnlockRecord,
  QUICK_PIN_MAX_ATTEMPTS,
  QuickUnlockError,
  recordQuickUnlockFailure,
  saveQuickUnlockRecord,
  unwrapQuickUnlockRecord,
} from '../crypto/quickUnlock';
import type {
  ArchitectureMode,
  EncryptedVaultPayload,
  HubStatusResponse,
  QuickUnlockStatus,
  RelayInfo,
  RelayLiveRate,
  ServerStatus,
  TrafficActivityEvent,
  TrafficHistoryPoint,
  VaultData,
} from '../types/vault';

const DEFAULT_AUTO_LOCK_MINUTES = 15;
const MAX_HISTORY_POINTS = 30; // ~60 seconds at 2s interval
const MAX_TRAFFIC_EVENTS = 50;

const EMPTY_QUICK_UNLOCK: QuickUnlockStatus = {
  enabled: false,
  expiresAt: null,
  remainingAttempts: QUICK_PIN_MAX_ATTEMPTS,
  maxAttempts: QUICK_PIN_MAX_ATTEMPTS,
  vaultSalt: null,
};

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
  architectureMode: ArchitectureMode;
  hubStatus: HubStatusResponse | null;
  relays: RelayInfo[];
  liveRates: Record<string, RelayLiveRate>;
  trafficHistory: TrafficHistoryPoint[];
  trafficEvents: TrafficActivityEvent[];
  clearTrafficEvents: () => void;
  portRange: { min: number; max: number };
  sessionRemainingSec: number | null;
  vaultAutoLockMinutes: number;
  quickUnlock: QuickUnlockStatus;

  unlockVault: (passphrase: string, quickPinOpts?: { pin: string; ttlSec: number }) => Promise<void>;
  unlockVaultWithPin: (pin: string) => Promise<void>;
  setupQuickUnlockPin: (pin: string, ttlSec: number) => Promise<void>;
  clearQuickUnlockPin: () => void;
  lockVault: () => void;
  logout: () => Promise<void>;
  setUnlockedAfterSetup: (data: VaultData, payload: EncryptedVaultPayload, passphrase: string) => void;

  saveVault: (mutator: (draft: VaultData) => VaultData) => Promise<VaultData>;
  changeMasterPassphrase: (currentPassphrase: string, newPassphrase: string) => Promise<void>;
  exportEncryptedBackup: () => Promise<EncryptedVaultPayload>;
  importEncryptedBackup: (backup: EncryptedVaultPayload, backupPassphrase: string) => Promise<{ created: number; updated: number }>;
  refreshRelays: () => Promise<void>;
  refreshHubStatus: () => Promise<HubStatusResponse | null>;
  switchArchitectureMode: (mode: ArchitectureMode, hubListenPort?: number) => Promise<void>;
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
  const [hubStatus, setHubStatus] = useState<HubStatusResponse | null>(null);
  const [relays, setRelays] = useState<RelayInfo[]>([]);
  const [liveRates, setLiveRates] = useState<Record<string, RelayLiveRate>>({});
  const [trafficHistory, setTrafficHistory] = useState<TrafficHistoryPoint[]>([]);
  const [trafficEvents, setTrafficEvents] = useState<TrafficActivityEvent[]>([]);
  const [portRange, setPortRange] = useState<{ min: number; max: number }>({ min: 40000, max: 49999 });
  const [sessionRemainingSec, setSessionRemainingSec] = useState<number | null>(null);
  const [quickUnlock, setQuickUnlock] = useState<QuickUnlockStatus>(EMPTY_QUICK_UNLOCK);

  const architectureMode: ArchitectureMode =
    status?.security?.architectureMode === 'vps_hub' ? 'vps_hub' : 'zero_knowledge';
  const vaultAutoLockMinutes = Math.max(
    1,
    Math.min(480, vault?.settings.vaultAutoLockMinutes ?? DEFAULT_AUTO_LOCK_MINUTES),
  );

  // Master passphrase & live telemetry baselines live ONLY in volatile React refs
  const passphraseRef = useRef<string | null>(null);
  const lastActivityRef = useRef<number>(Date.now());
  const prevRelaysRef = useRef<Map<string, RelayInfo>>(new Map());
  const prevPollAtRef = useRef<number>(0);
  const runtime = getRuntimeMeta();

  const clearError = useCallback(() => setError(null), []);
  const clearTrafficEvents = useCallback(() => setTrafficEvents([]), []);

  const syncQuickUnlockState = useCallback(
    (username?: string) => {
      if (!username) {
        setQuickUnlock(EMPTY_QUICK_UNLOCK);
        return;
      }
      const rec = loadQuickUnlockRecord(runtime.basePath, username);
      if (!rec) {
        setQuickUnlock(EMPTY_QUICK_UNLOCK);
        return;
      }
      setQuickUnlock({
        enabled: true,
        expiresAt: rec.expiresAt,
        remainingAttempts: Math.max(0, rec.maxAttempts - rec.failedAttempts),
        maxAttempts: rec.maxAttempts,
        vaultSalt: rec.vaultSalt,
      });
    },
    [runtime.basePath],
  );

  const computeQuickPinExpiresAt = useCallback(
    (ttlSec: number) => {
      const now = Date.now();
      const serverExpMs = status?.session?.expiresAt ? Date.parse(status.session.expiresAt) : NaN;
      const desiredMs = ttlSec <= 0
        ? (Number.isFinite(serverExpMs) ? serverExpMs : now + 24 * 3600 * 1000)
        : now + ttlSec * 1000;
      if (Number.isFinite(serverExpMs)) {
        return Math.min(desiredMs, serverExpMs);
      }
      return desiredMs;
    },
    [status?.session?.expiresAt],
  );

  const clearQuickUnlockPin = useCallback(() => {
    if (status?.username) {
      clearQuickUnlockRecord(runtime.basePath, status.username);
    } else {
      clearQuickUnlockRecord(runtime.basePath);
    }
    setQuickUnlock(EMPTY_QUICK_UNLOCK);
  }, [runtime.basePath, status?.username]);

  const lockVault = useCallback(() => {
    passphraseRef.current = null;
    prevRelaysRef.current = new Map();
    prevPollAtRef.current = 0;
    setVault(null);
    setVaultMeta(null);
    setHubStatus(null);
    setRelays([]);
    setLiveRates({});
    setTrafficHistory([]);
    setTrafficEvents([]);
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
        clearQuickUnlockRecord(runtime.basePath);
        setQuickUnlock(EMPTY_QUICK_UNLOCK);
        setSessionRemainingSec(null);
      } else {
        if (s.session?.expiresAt) {
          const expMs = Date.parse(s.session.expiresAt);
          setSessionRemainingSec(
            Number.isFinite(expMs) ? Math.max(0, Math.floor((expMs - Date.now()) / 1000)) : s.session.remainingSec,
          );
        } else {
          setSessionRemainingSec(null);
        }
        syncQuickUnlockState(s.username);
      }
      return s;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Gagal menghubungi server VPS';
      setError(msg);
      return null;
    }
  }, [lockVault, runtime.basePath, syncQuickUnlockState]);

  const refreshRelays = useCallback(async () => {
    try {
      const resp = await apiClient.listRelays();
      const nowMs = Date.now();
      const dtSec = prevPollAtRef.current > 0 ? (nowMs - prevPollAtRef.current) / 1000 : 2;
      const prevMap = prevRelaysRef.current;

      const rates = computeRelayRates(prevMap, resp.relays, dtSec);
      setLiveRates(rates);

      let sumAtoB = 0;
      let sumBtoA = 0;
      let activeCount = 0;
      const newEvents: TrafficActivityEvent[] = [];
      const nowIso = new Date(nowMs).toISOString();

      for (const r of resp.relays) {
        const rate = rates[r.id];
        if (rate) {
          sumAtoB += rate.aToBBps;
          sumBtoA += rate.bToABps;
        }
        if (r.enabled && r.stats.diagnosis === 'CONNECTED_E2EE') {
          activeCount++;
        }

        const prev = prevMap.get(r.id);
        const totalBytes = r.stats.sideARxBytes + r.stats.sideBRxBytes;
        if (prev) {
          if (prev.stats.diagnosis !== 'CONNECTED_E2EE' && r.stats.diagnosis === 'CONNECTED_E2EE') {
            newEvents.push({
              id: `${nowMs}-conn-${r.id}`,
              timeIso: nowIso,
              relayId: r.id,
              kind: 'connected',
              deltaBytes: (rate?.deltaBytesA ?? 0) + (rate?.deltaBytesB ?? 0),
              deltaPackets: rate?.deltaPackets ?? 0,
              totalBytes,
              rttMs: r.stats.handshakeRttMs >= 0 ? r.stats.handshakeRttMs : undefined,
            });
          } else if (r.stats.handshakeCount > prev.stats.handshakeCount) {
            newEvents.push({
              id: `${nowMs}-hs-${r.id}`,
              timeIso: nowIso,
              relayId: r.id,
              kind: 'handshake',
              deltaBytes: (rate?.deltaBytesA ?? 0) + (rate?.deltaBytesB ?? 0),
              deltaPackets: rate?.deltaPackets ?? 0,
              totalBytes,
              rttMs: r.stats.handshakeRttMs >= 0 ? r.stats.handshakeRttMs : undefined,
            });
          } else if (rate && (rate.deltaBytesA > 0 || rate.deltaBytesB > 0)) {
            newEvents.push({
              id: `${nowMs}-tx-${r.id}`,
              timeIso: nowIso,
              relayId: r.id,
              kind: 'traffic',
              deltaBytes: rate.deltaBytesA + rate.deltaBytesB,
              deltaPackets: rate.deltaPackets,
              totalBytes,
            });
          }
        }
      }

      if (prevPollAtRef.current > 0) {
        setTrafficHistory((hist) => [
          ...hist.slice(-(MAX_HISTORY_POINTS - 1)),
          {
            ts: nowMs,
            totalBps: sumAtoB + sumBtoA,
            aToBBps: sumAtoB,
            bToABps: sumBtoA,
            activeTunnels: activeCount,
          },
        ]);
      }

      if (newEvents.length > 0) {
        setTrafficEvents((existing) => [...newEvents, ...existing].slice(0, MAX_TRAFFIC_EVENTS));
      }

      prevRelaysRef.current = new Map(resp.relays.map((r) => [r.id, r]));
      prevPollAtRef.current = nowMs;
      setRelays(resp.relays);
      setPortRange(resp.portRange);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        lockVault();
        await refreshStatus();
      }
    }
  }, [lockVault, refreshStatus]);

  const refreshHubStatus = useCallback(async () => {
    try {
      const hs = await apiClient.getHubStatus();
      setHubStatus(hs);
      return hs;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        lockVault();
        await refreshStatus();
      }
      return null;
    }
  }, [lockVault, refreshStatus]);

  useEffect(() => {
    (async () => {
      setLoading(true);
      await refreshStatus();
      setLoading(false);
    })();
  }, [refreshStatus]);

  // Poll live telemetry every 2s while unlocked (Blind Relays in zero_knowledge, VPS Hub in vps_hub)
  useEffect(() => {
    if (!vault || !status?.authenticated) return;
    if (architectureMode === 'vps_hub') {
      void refreshHubStatus();
    } else {
      void refreshRelays();
    }
    const timer = window.setInterval(() => {
      if (architectureMode === 'vps_hub') {
        void refreshHubStatus();
      } else {
        void refreshRelays();
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [vault, status?.authenticated, architectureMode, refreshRelays, refreshHubStatus]);

  // Refresh session countdown & local Quick Unlock PIN expiry every 30s
  useEffect(() => {
    if (!status?.authenticated) return;
    const tick = () => {
      syncQuickUnlockState(status.username);
      if (status.session?.expiresAt) {
        const expMs = Date.parse(status.session.expiresAt);
        if (Number.isFinite(expMs)) {
          const rem = Math.max(0, Math.floor((expMs - Date.now()) / 1000));
          setSessionRemainingSec(rem);
          if (rem === 0) {
            void refreshStatus();
          }
        }
      }
    };
    const timer = window.setInterval(tick, 30_000);
    return () => window.clearInterval(timer);
  }, [status?.authenticated, status?.username, status?.session?.expiresAt, syncQuickUnlockState, refreshStatus]);

  // Auto-lock vault after configured user inactivity timeout
  useEffect(() => {
    if (!vault) return;
    const autoLockMs = vaultAutoLockMinutes * 60 * 1000;
    lastActivityRef.current = Date.now();
    const bump = () => {
      lastActivityRef.current = Date.now();
    };
    const events = ['mousemove', 'keydown', 'click', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, bump, { passive: true }));
    const checker = window.setInterval(() => {
      if (Date.now() - lastActivityRef.current > autoLockMs) {
        lockVault();
      }
    }, 15_000);
    return () => {
      events.forEach((ev) => window.removeEventListener(ev, bump));
      window.clearInterval(checker);
    };
  }, [vault, vaultAutoLockMinutes, lockVault]);

  const applyUnlockedVault = useCallback(
    async (encrypted: EncryptedVaultPayload, decrypted: VaultData, passphrase: string) => {
      passphraseRef.current = passphrase;
      lastActivityRef.current = Date.now();
      setVault(decrypted);
      setVaultMeta({
        salt: encrypted.salt,
        iterations: encrypted.iterations,
        version: encrypted.version,
        updatedAt: encrypted.updatedAt,
      });
      if (architectureMode === 'vps_hub') {
        const hs = await refreshHubStatus();
        if (hs?.hub?.publicKey) {
          setVault((prev) =>
            prev
              ? {
                  ...prev,
                  settings: {
                    ...prev.settings,
                    hub: {
                      publicKey: hs.hub.publicKey,
                      listenPort: hs.hub.listenPort,
                      hubIp: hs.hub.hubIp,
                    },
                  },
                }
              : prev,
          );
        }
      } else {
        await refreshRelays();
      }
    },
    [architectureMode, refreshHubStatus, refreshRelays],
  );

  const unlockVault = useCallback(
    async (passphrase: string, quickPinOpts?: { pin: string; ttlSec: number }) => {
      let encrypted: EncryptedVaultPayload;
      try {
        encrypted = await apiClient.getVault();
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          lockVault();
          await refreshStatus();
        }
        throw err;
      }
      const decrypted = await decryptVault(encrypted, passphrase);
      if (quickPinOpts && status?.username) {
        const expiresAt = computeQuickPinExpiresAt(quickPinOpts.ttlSec);
        if (expiresAt > Date.now()) {
          const rec = await createQuickUnlockRecord({
            passphrase,
            pin: quickPinOpts.pin,
            username: status.username,
            vaultSalt: encrypted.salt,
            expiresAt,
          });
          saveQuickUnlockRecord(runtime.basePath, rec);
          syncQuickUnlockState(status.username);
        }
      } else if (status?.username) {
        const existing = loadQuickUnlockRecord(runtime.basePath, status.username);
        if (existing && existing.vaultSalt !== encrypted.salt) {
          clearQuickUnlockRecord(runtime.basePath, status.username);
          setQuickUnlock(EMPTY_QUICK_UNLOCK);
        }
      }
      await applyUnlockedVault(encrypted, decrypted, passphrase);
    },
    [
      applyUnlockedVault,
      computeQuickPinExpiresAt,
      lockVault,
      refreshStatus,
      runtime.basePath,
      status?.username,
      syncQuickUnlockState,
    ],
  );

  const unlockVaultWithPin = useCallback(
    async (pin: string) => {
      const username = status?.username;
      if (!username) {
        throw new Error('Sesi login tidak ditemukan. Silakan login ulang.');
      }
      const rec = loadQuickUnlockRecord(runtime.basePath, username);
      if (!rec) {
        setQuickUnlock(EMPTY_QUICK_UNLOCK);
        throw new Error('PIN Unlock tidak tersedia atau sudah kedaluwarsa. Masukkan Master Passphrase.');
      }

      let encrypted: EncryptedVaultPayload;
      try {
        encrypted = await apiClient.getVault();
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          lockVault();
          await refreshStatus();
        }
        throw err;
      }

      let passphrase: string;
      try {
        passphrase = await unwrapQuickUnlockRecord(rec, pin, encrypted.salt);
      } catch (err) {
        if (err instanceof QuickUnlockError) {
          if (err.code === 'wrong_pin') {
            const fail = recordQuickUnlockFailure(runtime.basePath, rec);
            syncQuickUnlockState(username);
            if (fail.wiped) {
              throw new Error(
                'PIN salah 5 kali — PIN lokal telah dihapus demi keamanan. Masukkan Master Passphrase.',
              );
            }
            throw new Error(`PIN Unlock salah. Sisa percobaan: ${fail.remainingAttempts} kali.`);
          }
          if (
            err.code === 'expired' ||
            err.code === 'locked_out' ||
            err.code === 'vault_salt_mismatch' ||
            err.code === 'corrupted'
          ) {
            clearQuickUnlockRecord(runtime.basePath, username);
            setQuickUnlock(EMPTY_QUICK_UNLOCK);
          }
        }
        throw err;
      }

      const decrypted = await decryptVault(encrypted, passphrase);
      await applyUnlockedVault(encrypted, decrypted, passphrase);
    },
    [applyUnlockedVault, lockVault, refreshStatus, runtime.basePath, status?.username, syncQuickUnlockState],
  );

  const setupQuickUnlockPin = useCallback(
    async (pin: string, ttlSec: number) => {
      if (!vault || !vaultMeta || !passphraseRef.current || !status?.username) {
        throw new Error('Vault harus terbuka untuk mengaktifkan PIN Unlock.');
      }
      const expiresAt = computeQuickPinExpiresAt(ttlSec);
      if (expiresAt <= Date.now()) {
        throw new Error('Sisa masa berlaku sesi terlalu singkat. Silakan login ulang.');
      }
      const rec = await createQuickUnlockRecord({
        passphrase: passphraseRef.current,
        pin,
        username: status.username,
        vaultSalt: vaultMeta.salt,
        expiresAt,
      });
      saveQuickUnlockRecord(runtime.basePath, rec);
      syncQuickUnlockState(status.username);
    },
    [computeQuickPinExpiresAt, runtime.basePath, status?.username, syncQuickUnlockState, vault, vaultMeta],
  );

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
      clearQuickUnlockRecord(runtime.basePath);
      setQuickUnlock(EMPTY_QUICK_UNLOCK);
      setSessionRemainingSec(null);
      lockVault();
      await refreshStatus();
    }
  }, [lockVault, refreshStatus, runtime.basePath]);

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
        if (architectureMode === 'vps_hub') {
          try {
            const synced = await apiClient.syncHub(buildVpsHubSyncPayload(nextData));
            setHubStatus(synced);
          } catch {
            // non-fatal; hub sync can be retried
          }
        }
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
    [vault, vaultMeta, architectureMode, lockVault, refreshStatus],
  );

  const switchArchitectureMode = useCallback(
    async (mode: ArchitectureMode, hubListenPort?: number) => {
      if (!vault) throw new Error('Vault harus unlocked untuk mengganti mode.');
      const res = await apiClient.switchArchitectureMode({
        mode,
        hubListenPort,
        vpnCidr: vault.settings.vpnCidr,
      });
      await refreshStatus();
      if (res.architectureMode === 'vps_hub' && res.hub) {
        const updatedVault = await saveVault((draft) => {
          draft.settings.hub = {
            publicKey: res.hub!.publicKey,
            listenPort: res.hub!.listenPort,
            hubIp: res.hub!.hubIp,
          };
          return draft;
        });
        const synced = await apiClient.syncHub(buildVpsHubSyncPayload(updatedVault));
        setHubStatus(synced);
      } else {
        setHubStatus(null);
        await saveVault((draft) => {
          draft.settings.hub = undefined;
          return draft;
        });
        await refreshRelays();
      }
    },
    [vault, refreshStatus, saveVault, refreshRelays],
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
        clearQuickUnlockRecord(runtime.basePath);
        setQuickUnlock(EMPTY_QUICK_UNLOCK);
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
    [runtime.basePath, vault, vaultMeta],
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
        architectureMode,
        hubStatus,
        relays,
        liveRates,
        trafficHistory,
        trafficEvents,
        clearTrafficEvents,
        portRange,
        sessionRemainingSec,
        vaultAutoLockMinutes,
        quickUnlock,
        unlockVault,
        unlockVaultWithPin,
        setupQuickUnlockPin,
        clearQuickUnlockPin,
        lockVault,
        logout,
        setUnlockedAfterSetup,
        saveVault,
        changeMasterPassphrase,
        exportEncryptedBackup,
        importEncryptedBackup,
        refreshRelays,
        refreshHubStatus,
        switchArchitectureMode,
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
