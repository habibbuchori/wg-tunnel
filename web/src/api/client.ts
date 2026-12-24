import type {
  ArchitectureMode,
  AuditLogEntry,
  EncryptedVaultPayload,
  HubFlowsResponse,
  HubStatusResponse,
  HubSyncPayload,
  MikroTikConnectionsResponse,
  MikroTikSyncPayload,
  MikroTikSyncResult,
  MikroTikTestResult,
  MonitoringHealthResponse,
  MonitoringRange,
  RelayInfo,
  RelayProbeResult,
  ServerStatus,
  SessionPolicy,
  VpsHubSettings,
} from '../types/vault';

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface RuntimeMeta {
  basePath: string;
  mode: 'vps' | 'local-ui';
  remoteUrl: string;
  tlsPinned: boolean;
}

export function getRuntimeMeta(): RuntimeMeta {
  if (typeof document === 'undefined') {
    return { basePath: '', mode: 'vps', remoteUrl: '', tlsPinned: false };
  }
  const readMeta = (name: string) =>
    document.querySelector(`meta[name="${name}"]`)?.getAttribute('content') ?? '';

  const basePath = readMeta('wgp-base').replace(/\/+$/, '');
  const mode = readMeta('wgp-mode') === 'local-ui' ? 'local-ui' : 'vps';
  const remoteUrl = readMeta('wgp-remote');
  const tlsPinned = readMeta('wgp-pinned') === 'true';
  return { basePath, mode, remoteUrl, tlsPinned };
}

function apiUrl(path: string): string {
  const { basePath } = getRuntimeMeta();
  return `${basePath}${path}`;
}

async function requestRaw<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'include',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }

  if (!res.ok) {
    const errMsg =
      typeof data === 'object' && data !== null && 'error' in data && typeof (data as { error: unknown }).error === 'string'
        ? (data as { error: string }).error
        : `HTTP ${res.status}`;
    throw new ApiError(res.status, errMsg);
  }

  return data as T;
}

function request<T>(path: string, init?: RequestInit): Promise<T> {
  return requestRaw<T>(apiUrl(path), init);
}

export const apiClient = {
  getStatus(): Promise<ServerStatus> {
    return request<ServerStatus>('/api/status');
  },

  initSetup(username: string): Promise<{ setupToken: string; totpSecret: string; otpauthUri: string }> {
    return request('/api/setup/init', {
      method: 'POST',
      body: JSON.stringify({ username }),
    });
  },

  completeSetup(payload: {
    setupToken: string;
    username: string;
    password: string;
    totpCode: string;
    initialVault: EncryptedVaultPayload;
    architectureMode?: ArchitectureMode;
    hubListenPort?: number;
    vpnCidr?: string;
  }): Promise<{
    username: string;
    recoveryCodes: string[];
    architectureMode?: ArchitectureMode;
    hub?: VpsHubSettings & { vpnCidr?: string };
  }> {
    return request('/api/setup/complete', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  login(payload: {
    username: string;
    password: string;
    totpCode?: string;
    recoveryCode?: string;
    sessionDurationSec?: number;
  }): Promise<{
    authenticated: boolean;
    username: string;
    remainingRecoveryCodes: number;
    sessionExpiresAt?: string;
    sessionDurationSec?: number;
  }> {
    return request('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  logout(): Promise<{ ok: boolean }> {
    return request('/api/auth/logout', { method: 'POST' });
  },

  getVault(): Promise<EncryptedVaultPayload> {
    return request('/api/vault');
  },

  putVault(payload: {
    ciphertext: string;
    iv: string;
    salt: string;
    iterations: number;
    expectedVersion: number;
  }): Promise<{ version: number; updatedAt: string }> {
    return request('/api/vault', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  listRelays(): Promise<{ relays: RelayInfo[]; portRange: { min: number; max: number } }> {
    return request('/api/relays');
  },

  createRelay(payload?: { id?: string; portA?: number; portB?: number; enabled?: boolean; maxBps?: number }): Promise<RelayInfo> {
    return request('/api/relays', {
      method: 'POST',
      body: JSON.stringify(payload ?? {}),
    });
  },

  reconcileRelays(relays: Array<{ id: string; portA: number; portB: number; enabled: boolean; maxBps?: number }>): Promise<{ created: number; updated: number }> {
    return request('/api/relays/reconcile', {
      method: 'POST',
      body: JSON.stringify({ relays }),
    });
  },

  patchRelay(id: string, payload: { enabled?: boolean; maxBps?: number }): Promise<RelayInfo> {
    return request(`/api/relays/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  deleteRelay(id: string): Promise<{ deleted: boolean }> {
    return request(`/api/relays/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },

  probeRelay(id: string): Promise<RelayProbeResult> {
    return request(`/api/relays/${encodeURIComponent(id)}/probe`, { method: 'POST' });
  },

  getMonitoringHealth(
    range: MonitoringRange = '24h',
    relayId?: string,
  ): Promise<MonitoringHealthResponse> {
    const params = new URLSearchParams({ range });
    if (relayId) params.set('relayId', relayId);
    return request<MonitoringHealthResponse>(`/api/monitoring/health?${params.toString()}`);
  },

  changePassword(payload: { currentPassword: string; totpCode: string; newPassword: string }): Promise<{ ok: boolean }> {
    return request('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  regenerateRecoveryCodes(payload: { currentPassword: string; totpCode: string }): Promise<{ recoveryCodes: string[] }> {
    return request('/api/auth/recovery-codes/regenerate', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  updateSessionPolicy(payload: { defaultMaxTtlSec: number; idleTtlSec: number }): Promise<SessionPolicy> {
    return request<SessionPolicy>('/api/security/session-policy', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  revokeOtherSessions(): Promise<{ ok: boolean; activeCount: number }> {
    return request<{ ok: boolean; activeCount: number }>('/api/auth/sessions/revoke-others', {
      method: 'POST',
    });
  },

  getAuditLogs(): Promise<{ logs: AuditLogEntry[] }> {
    return request('/api/security/audit');
  },

  getHubStatus(): Promise<HubStatusResponse> {
    return request<HubStatusResponse>('/api/hub/status');
  },

  getHubFlows(params: {
    range?: MonitoringRange;
    srcIp?: string;
    dstIp?: string;
    port?: number;
    proto?: string;
    blocked?: 'all' | 'allowed' | 'blocked';
    limit?: number;
  } = {}): Promise<HubFlowsResponse> {
    const q = new URLSearchParams();
    q.set('range', params.range ?? '24h');
    if (params.srcIp) q.set('srcIp', params.srcIp);
    if (params.dstIp) q.set('dstIp', params.dstIp);
    if (params.port && params.port > 0) q.set('port', String(params.port));
    if (params.proto && params.proto !== 'all') q.set('proto', params.proto);
    if (params.blocked && params.blocked !== 'all') q.set('blocked', params.blocked);
    if (params.limit) q.set('limit', String(params.limit));
    return request<HubFlowsResponse>(`/api/hub/flows?${q.toString()}`);
  },

  syncHub(payload: HubSyncPayload): Promise<HubStatusResponse> {
    return request<HubStatusResponse>('/api/hub/sync', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  switchArchitectureMode(payload: {
    mode: ArchitectureMode;
    hubListenPort?: number;
    vpnCidr?: string;
  }): Promise<{
    architectureMode: ArchitectureMode;
    hub?: VpsHubSettings & { vpnCidr?: string };
  }> {
    return request('/api/system/mode', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  // Local-UI ONLY endpoints (handled on 127.0.0.1 by wg-panel local-ui, NEVER sent to VPS!)
  localTestMikroTik(target: {
    url: string;
    username: string;
    password: string;
    insecureTls: boolean;
  }): Promise<MikroTikTestResult> {
    return requestRaw<MikroTikTestResult>('/local-api/mikrotik/test', {
      method: 'POST',
      body: JSON.stringify(target),
    });
  },

  localSyncMikroTik(payload: MikroTikSyncPayload): Promise<MikroTikSyncResult> {
    return requestRaw<MikroTikSyncResult>('/local-api/mikrotik/sync', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  localFetchMikroTikConnections(payload: {
    target: {
      url: string;
      username: string;
      password: string;
      insecureTls: boolean;
    };
    filterCidrs: string[];
    includeAll: boolean;
    aggregateByService: boolean;
    limit?: number;
  }): Promise<MikroTikConnectionsResponse> {
    return requestRaw<MikroTikConnectionsResponse>('/local-api/mikrotik/connections', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
};
