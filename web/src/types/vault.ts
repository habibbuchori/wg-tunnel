export type NodeRole = 'hub' | 'branch' | 'client';
export type NodePlatform = 'mikrotik_v7' | 'linux_server' | 'wg_client';

export interface NetworkSettings {
  vpsPublicHost: string; // Public IP or DNS hostname of the VPS Blind Relay
  vpnCidr: string;       // e.g. "10.100.0.0/24"
  defaultDns: string;    // e.g. "1.1.1.1"
  defaultKeepalive: number; // default 25s
}

export interface NodeItem {
  id: string;
  name: string;
  role: NodeRole;
  platform: NodePlatform;
  tunnelIp: string;        // e.g. "10.100.0.1"
  lanSubnets: string[];    // e.g. ["192.168.1.0/24"]
  listenPort: number;      // e.g. 51820
  publicKey: string;       // 44-char base64 Curve25519 public key
  privateKey?: string;     // Optional; stored ONLY inside client-side AES-256-GCM vault
  storePrivateKey: boolean;
  notes: string;
  createdAt: string;
}

export interface TunnelItem {
  id: string;
  relayId: string;         // Opaque UUID matching VPS SQLite relays.id
  nodeAId: string;         // Typically Hub / Pusat
  nodeBId: string;         // Branch (MikroTik) or Client
  portA: number;           // VPS UDP port for Side A
  portB: number;           // VPS UDP port for Side B
  presharedKey: string;    // 32-byte base64 WireGuard PSK (post-quantum symmetric resistance)
  allowALanToB: boolean;   // Allow Side B to reach Side A's LAN subnets
  allowBLanToA: boolean;   // Allow Side A to reach Side B's LAN subnets
  allowSpokeRoutingViaA: boolean; // Propagate other spokes' subnets to Side B via Hub A
  customAllowedAtoB: string[];    // Extra CIDRs reachable from A -> B
  customAllowedBtoA: string[];    // Extra CIDRs reachable from B -> A
  keepalive: number;       // PersistentKeepalive seconds
  enabled: boolean;
  description: string;
  createdAt: string;
}

export interface VaultData {
  schemaVersion: number;
  settings: NetworkSettings;
  nodes: NodeItem[];
  tunnels: TunnelItem[];
}

export interface EncryptedVaultPayload {
  ciphertext: string;
  iv: string;
  salt: string;
  iterations: number;
  version: number;
  updatedAt?: string;
}

export type DiagnosisCode =
  | 'RELAY_DISABLED'
  | 'SOCKET_NOT_BOUND'
  | 'CONNECTED_E2EE'
  | 'HANDSHAKE_FAILED_KEY_MISMATCH'
  | 'WAITING_SIDE_A'
  | 'WAITING_SIDE_B'
  | 'NO_TRAFFIC';

export interface RelayStats {
  listening: boolean;
  handshakeVerified: boolean;
  lastHandshakeAt?: string;
  handshakeRttMs: number;
  handshakeCount: number;
  diagnosis: DiagnosisCode;

  sideAConnected: boolean;
  sideALastSeen?: string;
  sideARxBytes: number;
  sideATxBytes: number;
  sideAPackets: number;
  sideAInitPackets: number;
  sideARespPackets: number;
  sideADataPackets: number;
  sideADroppedPackets: number;

  sideBConnected: boolean;
  sideBLastSeen?: string;
  sideBRxBytes: number;
  sideBTxBytes: number;
  sideBPackets: number;
  sideBInitPackets: number;
  sideBRespPackets: number;
  sideBDataPackets: number;
  sideBDroppedPackets: number;
}

export interface RelayProbeResult {
  relayId: string;
  portA: number;
  portB: number;
  enabled: boolean;
  checkedAt: string;
  probeDurationMs: number;
  deltaSideAPackets: number;
  deltaSideBPackets: number;
  deltaHandshakes: number;
  stats: RelayStats;
}

export interface RelayLiveRate {
  aToBBps: number;
  bToABps: number;
  totalBps: number;
  deltaBytesA: number;
  deltaBytesB: number;
  deltaPackets: number;
  flowingAtoB: boolean;
  flowingBtoA: boolean;
}

export interface TrafficHistoryPoint {
  ts: number;
  totalBps: number;
  aToBBps: number;
  bToABps: number;
  activeTunnels: number;
}

export interface TrafficActivityEvent {
  id: string;
  timeIso: string;
  relayId: string;
  kind: 'handshake' | 'traffic' | 'connected';
  deltaBytes: number;
  deltaPackets: number;
  totalBytes: number;
  rttMs?: number;
}

export interface RelayInfo {
  id: string;
  portA: number;
  portB: number;
  enabled: boolean;
  maxBps: number;
  createdAt: string;
  stats: RelayStats;
}

export interface SecurityPosture {
  tlsEnabled: boolean;
  mtlsEnabled: boolean;
  blockLocalhost: boolean;
  ipAllowlistActive: boolean;
  secretPathActive: boolean;
  apiOnly: boolean;
  certFingerprintSha256: string;
  relayPortMin: number;
  relayPortMax: number;
}

export interface ServerStatus {
  initialized: boolean;
  authenticated: boolean;
  username: string;
  security: SecurityPosture;
}

export interface AuditLogEntry {
  id: number;
  eventType: string;
  detail: string;
  createdAt: string;
}

export function createEmptyVault(vpsPublicHost = '', vpnCidr = '10.100.0.0/24'): VaultData {
  return {
    schemaVersion: 1,
    settings: {
      vpsPublicHost,
      vpnCidr,
      defaultDns: '1.1.1.1',
      defaultKeepalive: 25,
    },
    nodes: [],
    tunnels: [],
  };
}
