export type ArchitectureMode = 'zero_knowledge' | 'vps_hub';
export type NodeRole = 'hub' | 'branch' | 'client';
export type NodePlatform = 'mikrotik_v7' | 'linux_server' | 'wg_client';
export type HubAccessMode = 'gateway_only' | 'specific_targets' | 'all_hub_lan';

export interface MikroTikApiConfig {
  url: string;           // e.g. "http://192.168.0.1" or "https://10.100.0.1"
  username: string;      // e.g. "admin"
  password?: string;     // Stored ONLY inside AES-256-GCM Vault (never plaintext on VPS)
  interfaceName?: string;// e.g. "wg-pusat"
  insecureTls?: boolean; // Allow self-signed RouterOS www-ssl certificate
}

export interface VpsHubSettings {
  publicKey: string;
  listenPort: number;
  hubIp: string;
}

export interface AccessGroup {
  id: string;
  name: string;
  hubNodeId: string;
  hubAccessMode: HubAccessMode;
  allowedHubTargets: string[]; // Normalized CIDRs (e.g. "192.168.0.111/32", "192.168.0.0/24")
  allowMemberLan: boolean;     // For MikroTik/Router members (not end-user clients)
  allowInterMember: boolean;   // Inter-branch routing via Hub
  enforceFirewallAcl: boolean; // Auto strict RouterOS v7 accept-above-drop ACL on Hub
  enableNatToLan: boolean;     // Auto srcnat masquerade to allowed targets on Hub
  description: string;
  createdAt: string;
}

export interface NetworkSettings {
  vpsPublicHost: string; // Public IP or DNS hostname of the VPS
  vpnCidr: string;       // e.g. "10.100.0.0/24"
  defaultDns: string;    // e.g. "1.1.1.1"
  defaultKeepalive: number; // default 25s
  vaultAutoLockMinutes?: number; // Browser Vault inactivity auto-lock (minutes, default 15)
  hub?: VpsHubSettings;  // Populated when architectureMode === 'vps_hub'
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
  mikrotikApi?: MikroTikApiConfig; // Optional; stored ONLY inside client-side AES-256-GCM vault
  notes: string;
  createdAt: string;
}

export interface TunnelItem {
  id: string;
  relayId: string;         // Opaque UUID matching VPS SQLite relays.id
  groupId?: string;        // Optional NetBird-style AccessGroup ID (inherits group policy dynamically)
  nodeAId: string;         // Typically Hub / Pusat
  nodeBId: string;         // Branch (MikroTik) or Client
  portA: number;           // VPS UDP port for Side A
  portB: number;           // VPS UDP port for Side B
  presharedKey: string;    // 32-byte base64 WireGuard PSK (post-quantum symmetric resistance)
  allowALanToB: boolean;   // Allow Side B to reach Side A's LAN subnets (used when groupId unset)
  allowBLanToA: boolean;   // Allow Side A to reach Side B's LAN subnets (used when groupId unset)
  allowSpokeRoutingViaA: boolean; // Propagate other spokes' subnets to Side B via Hub A
  customAllowedAtoB: string[];    // Extra CIDRs reachable from A -> B
  customAllowedBtoA: string[];    // Extra CIDRs reachable from B -> A
  enforceFirewallAcl?: boolean;   // Strict Hub ACL for custom tunnels without a group
  enableNatToLan?: boolean;       // Auto-NAT to allowed Hub targets for custom tunnels without a group
  keepalive: number;       // PersistentKeepalive seconds
  enabled: boolean;
  description: string;
  createdAt: string;
}

export interface VaultData {
  schemaVersion: number;
  settings: NetworkSettings;
  groups?: AccessGroup[];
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
  sideARttMs?: number;
  sideAJitterMs?: number;
  sideALossPct?: number;
  sideALostPackets?: number;
  sideAReorderedPackets?: number;
  sideARoamCount?: number;

  sideBConnected: boolean;
  sideBLastSeen?: string;
  sideBRxBytes: number;
  sideBTxBytes: number;
  sideBPackets: number;
  sideBInitPackets: number;
  sideBRespPackets: number;
  sideBDataPackets: number;
  sideBDroppedPackets: number;
  sideBRttMs?: number;
  sideBJitterMs?: number;
  sideBLossPct?: number;
  sideBLostPackets?: number;
  sideBReorderedPackets?: number;
  sideBRoamCount?: number;
}

export type MonitoringRange = '1h' | '6h' | '24h' | '7d';

export interface HealthBucketPoint {
  bucketTs: number;
  samplesTotal: number;
  samplesOnline: number;
  avgRttMs: number;
  minRttMs: number;
  maxRttMs: number;
  avgJitterMs: number;
  lossPct: number;
  rxDataPkts: number;
  lostPkts: number;
  roamCount: number;
  rxBytes: number;
  txBytes: number;
}

export interface RelaySideHealth {
  relayId: string;
  side: 'A' | 'B';
  enabled: boolean;
  online: boolean;
  everSeen: boolean;
  lastSeen?: string;
  currentRttMs: number;
  currentJitterMs: number;
  currentLossPct: number;
  uptimePct: number;
  samplesTotal: number;
  samplesOnline: number;
  avgRttMs: number;
  minRttMs: number;
  maxRttMs: number;
  avgJitterMs: number;
  lossPct: number;
  rxDataPkts: number;
  lostPkts: number;
  roamCount: number;
  rxBytes: number;
  txBytes: number;
  outageCount: number;
  totalDowntimeSec: number;
  longestOutageSec: number;
  lastDownAt: number;
  ongoingOutageSec: number;
  buckets: HealthBucketPoint[];
}

export interface RelayOutageEvent {
  id: number;
  relayId: string;
  side: 'A' | 'B';
  startedAt: number;
  endedAt: number;
  durationSec: number;
}

export interface MonitoringHealthResponse {
  range: MonitoringRange;
  sinceTs: number;
  nowTs: number;
  bucketSec: number;
  onlineThresholdSec: number;
  sides: RelaySideHealth[];
  outages: RelayOutageEvent[];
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
  architectureMode?: ArchitectureMode;
}

export interface HubPeerConfig {
  nodeId: string;
  name?: string;
  publicKey: string;
  presharedKey?: string;
  allowedIps: string[];
  keepaliveSec?: number;
}

export interface HubACLRule {
  srcCidrs: string[];
  dstCidrs: string[];
}

export interface HubSyncPayload {
  vpnCidr: string;
  hubIp?: string;
  listenPort?: number;
  enforceAcl: boolean;
  peers: HubPeerConfig[];
  aclRules: HubACLRule[];
}

export interface HubPeerStats {
  publicKey: string;
  connected: boolean;
  hasEndpoint: boolean;
  lastHandshakeAt?: string;
  rxBytes: number;
  txBytes: number;
}

export interface HubStatus {
  running: boolean;
  listenPort: number;
  publicKey: string;
  hubIp: string;
  vpnCidr: string;
  peerCount: number;
  forwardedPackets: number;
  aclDroppedPackets: number;
  icmpReplies: number;
  peers: HubPeerStats[];
}

export interface HubStatusResponse {
  architectureMode: ArchitectureMode;
  hub: HubStatus;
}

export interface MikroTikTestResult {
  ok: boolean;
  identity: string;
  version: string;
  boardName: string;
  wireGuardInterfaces: string[];
  peerCount: number;
}

export interface MikroTikSyncStep {
  action: string;
  detail: string;
  ok: boolean;
}

export interface MikroTikSyncResult {
  ok: boolean;
  routerIdentity: string;
  routerVersion: string;
  interfaceCreated: boolean;
  interfaceUpdated: boolean;
  addressAdded: boolean;
  peersAdded: number;
  peersUpdated: number;
  peersRemoved: number;
  routesAdded: number;
  aclRulesApplied: number;
  natRulesApplied: number;
  steps: MikroTikSyncStep[];
}

export interface MikroTikSyncPayload {
  target: {
    url: string;
    username: string;
    password: string;
    insecureTls: boolean;
  };
  interfaceName: string;
  mode: 'full' | 'sync';
  listenPort: number;
  privateKey?: string;
  tunnelAddressCidr: string;
  nodeComment: string;
  peers: Array<{
    name: string;
    publicKey: string;
    presharedKey?: string;
    endpointAddress: string;
    endpointPort: number;
    allowedAddress: string;
    keepaliveSec: number;
    comment: string;
  }>;
  routes: Array<{
    dstAddress: string;
    comment: string;
  }>;
  includeFirewall: boolean;
  pruneRemovedPeers: boolean;
  acl?: {
    tag: string;
    addressLists: Array<{ list: string; address: string; comment: string }>;
    filterRules: Array<{
      chain: string;
      inInterface?: string;
      outInterface?: string;
      connectionState?: string;
      srcAddressList?: string;
      dstAddressList?: string;
      action: string;
      comment: string;
    }>;
    natRules: Array<{
      chain: string;
      outInterface?: string;
      srcAddressList?: string;
      dstAddressList?: string;
      action: string;
      comment: string;
    }>;
  };
}

export interface TrafficFlowItem {
  srcIp: string;
  dstIp: string;
  proto: number;
  protocol: string;
  dstPort: number;
  blocked: boolean;
  txBytes: number;
  rxBytes: number;
  totalBytes: number;
  txPackets: number;
  rxPackets: number;
  totalPackets: number;
  firstSeen: number;
  lastSeen: number;
}

export interface HubFlowsResponse {
  range: MonitoringRange;
  sinceTs: number;
  nowTs: number;
  totalFlows: number;
  blockedFlows: number;
  totalBytes: number;
  totalPackets: number;
  flows: TrafficFlowItem[];
}

export interface MikroTikLiveConnection {
  srcIp: string;
  dstIp: string;
  protocol: string;
  dstPort: number;
  origBytes: number;
  replBytes: number;
  totalBytes: number;
  origPackets: number;
  replPackets: number;
  connectionCount: number;
  tcpState?: string;
  timeout?: string;
  seenReply: boolean;
}

export interface MikroTikConnectionsResponse {
  ok: boolean;
  routerIdentity: string;
  routerVersion: string;
  totalRawCount: number;
  matchedCount: number;
  totalBytes: number;
  totalPackets: number;
  connections: MikroTikLiveConnection[];
}

export interface SessionInfo {
  expiresAt: string;
  createdAt: string;
  idleTtlSec: number;
  remainingSec: number;
  activeCount: number;
}

export interface SessionPolicy {
  defaultMaxTtlSec: number;
  idleTtlSec: number;
  minMaxTtlSec: number;
  maxMaxTtlSec: number;
}

export interface QuickUnlockStatus {
  enabled: boolean;
  expiresAt: number | null;
  remainingAttempts: number;
  maxAttempts: number;
  vaultSalt: string | null;
}

export interface ServerStatus {
  initialized: boolean;
  authenticated: boolean;
  username: string;
  session?: SessionInfo;
  sessionPolicy?: SessionPolicy;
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
    groups: [],
    nodes: [],
    tunnels: [],
  };
}
