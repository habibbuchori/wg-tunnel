import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { ApiError, apiClient, getRuntimeMeta, type RuntimeMeta } from '../api/client';
import { decryptVault, DEFAULT_KDF_ITERATIONS, encryptVault } from '../crypto/vaultCrypto';
import { computeRelayRates, buildVpsHubSyncPayload } from '../generators/networkUtils';
import type {
  ArchitectureMode,
  EncryptedVaultPayload,
  HubStatusResponse,
  RelayInfo,
  RelayLiveRate,
  ServerStatus,
  TrafficActivityEvent,
  TrafficHistoryPoint,
  VaultData,
} from '../types/vault';

const AUTO_LOCK_MS = 15 * 60 * 1000; // 15 minutes inactivity auto-lock
const MAX_HISTORY_POINTS = 30; // ~60 seconds at 2s interval
const MAX_TRAFFIC_EVENTS = 50;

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

  unlockVault: (passphrase: string) => Promise<void>;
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

  const architectureMode: ArchitectureMode =
    status?.security?.architectureMode === 'vps_hub' ? 'vps_hub' : 'zero_knowledge';

  // Master passphrase & live telemetry baselines live ONLY in volatile React refs
  const passphraseRef = useRef<string | null>(null);
  const lastActivityRef = useRef<number>(Date.now());
  const prevRelaysRef = useRef<Map<string, RelayInfo>>(new Map());
  const prevPollAtRef = useRef<number>(0);
  const runtime = getRuntimeMeta();

  const clearError = useCallback(() => setError(null), []);
  const clearTrafficEvents = useCallback(() => setTrafficEvents([]), []);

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
  }, [architectureMode, refreshHubStatus, refreshRelays]);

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
        architectureMode,
        hubStatus,
        relays,
        liveRates,
        trafficHistory,
        trafficEvents,
        clearTrafficEvents,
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
