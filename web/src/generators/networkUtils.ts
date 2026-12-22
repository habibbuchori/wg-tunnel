import type {
  AccessGroup,
  ArchitectureMode,
  HubACLRule,
  HubPeerConfig,
  HubSyncPayload,
  NodeItem,
  RelayInfo,
  RelayLiveRate,
  TunnelItem,
  VaultData,
} from '../types/vault';

export function isValidIPv4(ip: string): boolean {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d+$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255 && String(n) === p;
  });
}

export function isValidIPv4CIDR(cidr: string): boolean {
  const [ip, prefixStr] = cidr.trim().split('/');
  if (!ip || !prefixStr || cidr.split('/').length !== 2) return false;
  if (!isValidIPv4(ip)) return false;
  if (!/^\d+$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  return prefix >= 0 && prefix <= 32;
}

/**
 * Accepts either a plain IPv4 address ("192.168.0.111" -> "192.168.0.111/32")
 * or a valid IPv4 CIDR ("192.168.0.0/23"). Returns null if invalid.
 */
export function normalizeTargetCidr(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (isValidIPv4(trimmed)) {
    return `${trimmed}/32`;
  }
  if (isValidIPv4CIDR(trimmed)) {
    return trimmed;
  }
  return null;
}

export function ipv4ToInt(ip: string): number {
  const [a, b, c, d] = ip.split('.').map(Number);
  return (((a << 24) >>> 0) + (b << 16) + (c << 8) + d) >>> 0;
}

export function intToIPv4(num: number): string {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

export function parsePrefixLength(cidr: string, fallback = 24): number {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return fallback;
  const p = Number(parts[1]);
  return Number.isInteger(p) && p >= 8 && p <= 30 ? p : fallback;
}

/**
 * Allocates the next available host IP inside vpnCidr (skipping network & broadcast).
 */
export function allocateNextTunnelIp(vpnCidr: string, existingNodes: NodeItem[]): string {
  if (!isValidIPv4CIDR(vpnCidr)) return '10.100.0.1';
  const [baseIp, prefixStr] = vpnCidr.trim().split('/');
  const prefix = Number(prefixStr);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const network = (ipv4ToInt(baseIp) & mask) >>> 0;
  const hostCount = Math.pow(2, 32 - prefix);
  const used = new Set(existingNodes.map((n) => n.tunnelIp.trim()));

  const maxScan = Math.min(hostCount - 2, 65534);
  for (let offset = 1; offset <= maxScan; offset++) {
    const candidate = intToIPv4((network + offset) >>> 0);
    if (!used.has(candidate)) {
      return candidate;
    }
  }
  return intToIPv4((network + 1) >>> 0);
}

export interface ResolvedTunnelPolicy {
  group?: AccessGroup;
  /** Local IPs/subnets behind Side A (Hub) that Side B (User/Cabang) is allowed to reach */
  allowedHubTargetsForB: string[];
  /** Local subnets behind Side B (MikroTik Cabang/Router) that Side A (Hub) is allowed to reach */
  allowedMemberLanForA: string[];
  /** Whether inter-branch routing via Hub A is enabled */
  allowInterMember: boolean;
  /** Whether Hub MikroTik should enforce strict whitelist ACL (accept targets, drop others) */
  enforceFirewallAcl: boolean;
  /** Whether Hub MikroTik should NAT masquerade VPN traffic to allowed local targets */
  enableNatToLan: boolean;
}

export interface PeerLinkView {
  tunnel: TunnelItem;
  localSide: 'A' | 'B';
  remoteNode: NodeItem;
  localVpsPort: number;
  remoteVpsPort: number;
  allowedIps: string[];
  remoteLanRoutes: string[];
  policy: ResolvedTunnelPolicy;
}

export function dedupeCidrs(list: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of list) {
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

/**
 * Resolves the effective access & routing policy for a tunnel, inheriting dynamically
 * from its AccessGroup when tunnel.groupId is assigned, or falling back to custom fields.
 */
export function resolveTunnelPolicy(
  tunnel: TunnelItem,
  vault: VaultData,
  nodeA?: NodeItem,
  nodeB?: NodeItem,
): ResolvedTunnelPolicy {
  const group = tunnel.groupId
    ? (vault.groups ?? []).find((g) => g.id === tunnel.groupId)
    : undefined;

  if (group) {
    let hubTargets: string[] = [];
    if (group.hubAccessMode === 'all_hub_lan') {
      hubTargets = [...(nodeA?.lanSubnets ?? [])];
    } else if (group.hubAccessMode === 'specific_targets') {
      hubTargets = [...group.allowedHubTargets];
    }

    const memberLan: string[] =
      group.allowMemberLan && nodeB && nodeB.role !== 'client'
        ? [...nodeB.lanSubnets]
        : [];

    return {
      group,
      allowedHubTargetsForB: dedupeCidrs(hubTargets),
      allowedMemberLanForA: dedupeCidrs(memberLan),
      allowInterMember: group.allowInterMember,
      enforceFirewallAcl: group.enforceFirewallAcl,
      enableNatToLan: group.enableNatToLan,
    };
  }

  // Standalone / legacy custom tunnel policy
  const hubTargets: string[] = [];
  if (tunnel.allowALanToB && nodeA) {
    hubTargets.push(...nodeA.lanSubnets);
  }
  hubTargets.push(...tunnel.customAllowedBtoA);

  const memberLan: string[] = [];
  if (tunnel.allowBLanToA && nodeB && nodeB.role !== 'client') {
    memberLan.push(...nodeB.lanSubnets);
  }
  memberLan.push(...tunnel.customAllowedAtoB);

  return {
    allowedHubTargetsForB: dedupeCidrs(hubTargets),
    allowedMemberLanForA: dedupeCidrs(memberLan),
    allowInterMember: tunnel.allowSpokeRoutingViaA,
    enforceFirewallAcl: Boolean(tunnel.enforceFirewallAcl),
    enableNatToLan: Boolean(tunnel.enableNatToLan),
  };
}

/**
 * Computes all connected peer links, exact WireGuard AllowedIPs, and LAN static routes
 * for a given node.
 *
 * - In `zero_knowledge` mode: returns 1 direct E2EE peer link per connected tunnel via Blind UDP Relay.
 * - In `vps_hub` mode: returns 1 single peer link pointing to the VPS WireGuard Hub so
 *   MikroTik Pusat only ever needs 1 peer regardless of how many users are added.
 */
export function computeNodePeerLinks(
  node: NodeItem,
  vault: VaultData,
  mode: ArchitectureMode = 'zero_knowledge',
): PeerLinkView[] {
  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));

  if (mode === 'vps_hub') {
    const hubMeta = vault.settings.hub;
    const hubPort = hubMeta?.listenPort || 40000;
    const hubIp = hubMeta?.hubIp || '10.100.0.254';
    const hubPubKey = hubMeta?.publicKey || '<VPS_HUB_PUBLIC_KEY>';

    const syntheticHubNode: NodeItem = {
      id: '__vps_hub__',
      name: 'VPS-Hub',
      role: 'hub',
      platform: 'linux_server',
      tunnelIp: hubIp,
      lanSubnets: [],
      listenPort: hubPort,
      publicKey: hubPubKey,
      storePrivateKey: false,
      notes: 'VPS Userspace WireGuard Hub',
      createdAt: '',
    };

    const allowed: string[] = [];
    const lanRoutes: string[] = [];

    if (node.role === 'hub') {
      // Gateway/Pusat only ever needs 1 peer to VPS Hub covering the whole VPN CIDR + branch LANs!
      if (isValidIPv4CIDR(vault.settings.vpnCidr)) {
        allowed.push(vault.settings.vpnCidr);
      } else {
        allowed.push(`${hubIp}/32`);
      }
      for (const tun of vault.tunnels) {
        if (!tun.enabled || tun.nodeAId !== node.id) continue;
        const nodeB = nodeMap.get(tun.nodeBId);
        if (!nodeB) continue;
        const pol = resolveTunnelPolicy(tun, vault, node, nodeB);
        for (const cidr of pol.allowedMemberLanForA) {
          allowed.push(cidr);
          lanRoutes.push(cidr);
        }
      }
    } else {
      // Branch / End-User connects with 1 peer to VPS Hub carrying allowed Hub targets & inter-member routes
      allowed.push(`${hubIp}/32`);
      const attached = vault.tunnels.filter(
        (t) => t.enabled && (t.nodeAId === node.id || t.nodeBId === node.id),
      );
      for (const tun of attached) {
        const isA = tun.nodeAId === node.id;
        const nodeA = nodeMap.get(tun.nodeAId);
        const nodeB = nodeMap.get(tun.nodeBId);
        const remote = isA ? nodeB : nodeA;
        if (!remote) continue;
        const pol = resolveTunnelPolicy(tun, vault, nodeA, nodeB);
        allowed.push(`${remote.tunnelIp}/32`);

        if (!isA) {
          for (const cidr of pol.allowedHubTargetsForB) {
            allowed.push(cidr);
            lanRoutes.push(cidr);
          }
          if (pol.allowInterMember && nodeA) {
            if (isValidIPv4CIDR(vault.settings.vpnCidr)) {
              allowed.push(vault.settings.vpnCidr);
            }
            for (const otherTun of vault.tunnels) {
              if (!otherTun.enabled || otherTun.id === tun.id || otherTun.nodeAId !== nodeA.id) continue;
              if (pol.group && otherTun.groupId !== pol.group.id) continue;
              const otherSpoke = nodeMap.get(otherTun.nodeBId);
              if (!otherSpoke || otherSpoke.id === node.id) continue;
              const otherPol = resolveTunnelPolicy(otherTun, vault, nodeA, otherSpoke);
              if (otherPol.allowInterMember && otherPol.allowedMemberLanForA.length > 0) {
                for (const cidr of otherPol.allowedMemberLanForA) {
                  allowed.push(cidr);
                  lanRoutes.push(cidr);
                }
              }
            }
          }
        } else {
          for (const cidr of pol.allowedMemberLanForA) {
            allowed.push(cidr);
            lanRoutes.push(cidr);
          }
        }
      }
    }

    const syntheticTunnel: TunnelItem = {
      id: `__hub_link_${node.id}`,
      relayId: '',
      nodeAId: node.id,
      nodeBId: syntheticHubNode.id,
      portA: hubPort,
      portB: hubPort,
      presharedKey: '',
      allowALanToB: true,
      allowBLanToA: true,
      allowSpokeRoutingViaA: false,
      customAllowedAtoB: [],
      customAllowedBtoA: [],
      keepalive: vault.settings.defaultKeepalive || 25,
      enabled: true,
      description: 'VPS WireGuard Hub',
      createdAt: '',
    };

    return [
      {
        tunnel: syntheticTunnel,
        localSide: 'B',
        remoteNode: syntheticHubNode,
        localVpsPort: hubPort,
        remoteVpsPort: hubPort,
        allowedIps: dedupeCidrs(allowed),
        remoteLanRoutes: dedupeCidrs(lanRoutes),
        policy: {
          allowedHubTargetsForB: dedupeCidrs(lanRoutes),
          allowedMemberLanForA: [],
          allowInterMember: false,
          enforceFirewallAcl: false,
          enableNatToLan: node.role === 'hub',
        },
      },
    ];
  }

  const links: PeerLinkView[] = [];

  for (const tunnel of vault.tunnels) {
    const isA = tunnel.nodeAId === node.id;
    const isB = tunnel.nodeBId === node.id;
    if (!isA && !isB) continue;

    const nodeA = nodeMap.get(tunnel.nodeAId);
    const nodeB = nodeMap.get(tunnel.nodeBId);
    const remoteNode = isA ? nodeB : nodeA;
    if (!remoteNode) continue;

    const policy = resolveTunnelPolicy(tunnel, vault, nodeA, nodeB);
    const localSide: 'A' | 'B' = isA ? 'A' : 'B';
    const localVpsPort = isA ? tunnel.portA : tunnel.portB;
    const remoteVpsPort = isA ? tunnel.portB : tunnel.portA;

    const allowed: string[] = [`${remoteNode.tunnelIp}/32`];
    const lanRoutes: string[] = [];

    if (isA) {
      // Local is Side A (Hub/Pusat) -> routes into Side B (only if Side B exposes a LAN)
      for (const cidr of policy.allowedMemberLanForA) {
        allowed.push(cidr);
        lanRoutes.push(cidr);
      }
    } else {
      // Local is Side B (User/Cabang) -> allowed targets on Hub A
      for (const cidr of policy.allowedHubTargetsForB) {
        allowed.push(cidr);
        lanRoutes.push(cidr);
      }

      // Inter-branch routing via Hub A (scoped to same group if grouped, or ungrouped peers)
      if (policy.allowInterMember && nodeA) {
        if (isValidIPv4CIDR(vault.settings.vpnCidr)) {
          allowed.push(vault.settings.vpnCidr);
        }
        for (const otherTun of vault.tunnels) {
          if (otherTun.id === tunnel.id || otherTun.nodeAId !== nodeA.id) continue;
          if (policy.group && otherTun.groupId !== policy.group.id) continue;
          const otherSpoke = nodeMap.get(otherTun.nodeBId);
          if (!otherSpoke || otherSpoke.id === node.id) continue;
          const otherPolicy = resolveTunnelPolicy(otherTun, vault, nodeA, otherSpoke);
          if (otherPolicy.allowInterMember && otherPolicy.allowedMemberLanForA.length > 0) {
            for (const cidr of otherPolicy.allowedMemberLanForA) {
              allowed.push(cidr);
              lanRoutes.push(cidr);
            }
          }
        }
      }
    }

    links.push({
      tunnel,
      localSide,
      remoteNode,
      localVpsPort,
      remoteVpsPort,
      allowedIps: dedupeCidrs(allowed),
      remoteLanRoutes: dedupeCidrs(lanRoutes),
      policy,
    });
  }

  return links;
}

/**
 * Compiles Vault nodes, Access Groups, and tunnels into a VPS Hub sync payload
 * (peers + cryptokey routing AllowedIPs + stateful L3 ACL rules).
 */
export function buildVpsHubSyncPayload(vault: VaultData): HubSyncPayload {
  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const groups = vault.groups ?? [];

  // 1. Compile WireGuard peers for the VPS Hub
  const peers: HubPeerConfig[] = vault.nodes.map((node) => {
    const allowed: string[] = [`${node.tunnelIp}/32`];
    if (node.role !== 'client') {
      allowed.push(...node.lanSubnets);
    }
    if (node.role === 'hub') {
      // Also advertise any explicit target IPs configured in AccessGroups / tunnels for this Hub
      for (const grp of groups) {
        if (grp.hubNodeId === node.id && grp.hubAccessMode === 'specific_targets') {
          allowed.push(...grp.allowedHubTargets);
        }
      }
      for (const tun of vault.tunnels) {
        if (tun.enabled && tun.nodeAId === node.id) {
          allowed.push(...tun.customAllowedBtoA);
        }
      }
    }
    return {
      nodeId: node.id,
      name: node.name,
      publicKey: node.publicKey,
      allowedIps: dedupeCidrs(allowed),
      keepaliveSec: vault.settings.defaultKeepalive || 25,
    };
  });

  // 2. Compile L3 ACL rules from all enabled tunnels & Access Groups
  const aclRules: HubACLRule[] = [];
  let anyStrictAcl = false;

  for (const tun of vault.tunnels) {
    if (!tun.enabled) continue;
    const nodeA = nodeMap.get(tun.nodeAId);
    const nodeB = nodeMap.get(tun.nodeBId);
    if (!nodeA || !nodeB) continue;

    const pol = resolveTunnelPolicy(tun, vault, nodeA, nodeB);
    if (pol.enforceFirewallAcl) {
      anyStrictAcl = true;
    }

    const srcB = dedupeCidrs([`${nodeB.tunnelIp}/32`, ...pol.allowedMemberLanForA]);
    const dstA = dedupeCidrs([`${nodeA.tunnelIp}/32`, ...pol.allowedHubTargetsForB]);
    if (srcB.length > 0 && dstA.length > 0) {
      aclRules.push({ srcCidrs: srcB, dstCidrs: dstA });
    }

    // Allow Hub/Pusat (and Hub LAN) to initiate connections to Side B (tunnel IP + allowed branch LAN)
    const srcA = dedupeCidrs([`${nodeA.tunnelIp}/32`, ...nodeA.lanSubnets]);
    if (srcA.length > 0 && srcB.length > 0) {
      aclRules.push({ srcCidrs: srcA, dstCidrs: srcB });
    }

    // Inter-member routing within same Hub / same group
    if (pol.allowInterMember) {
      for (const other of vault.tunnels) {
        if (!other.enabled || other.id === tun.id || other.nodeAId !== nodeA.id) continue;
        if (pol.group && other.groupId !== pol.group.id) continue;
        const otherB = nodeMap.get(other.nodeBId);
        if (!otherB) continue;
        const otherPol = resolveTunnelPolicy(other, vault, nodeA, otherB);
        if (!otherPol.allowInterMember) continue;
        const dstOther = dedupeCidrs([`${otherB.tunnelIp}/32`, ...otherPol.allowedMemberLanForA]);
        if (srcB.length > 0 && dstOther.length > 0) {
          aclRules.push({ srcCidrs: srcB, dstCidrs: dstOther });
        }
      }
    }
  }

  return {
    vpnCidr: vault.settings.vpnCidr,
    hubIp: vault.settings.hub?.hubIp,
    listenPort: vault.settings.hub?.listenPort,
    enforceAcl: anyStrictAcl,
    peers,
    aclRules,
  };
}

export interface AllowedIpConflict {
  cidr: string;
  peerNames: string[];
}

/**
 * Detects duplicate AllowedIPs CIDRs across multiple WireGuard peers on the same node
 * (e.g. a single mobile client connected to two Hubs that advertise the same LAN subnet).
 */
export function detectAllowedIpConflicts(links: PeerLinkView[]): AllowedIpConflict[] {
  if (links.length < 2) return [];
  const cidrToPeers = new Map<string, string[]>();

  for (const link of links) {
    const peerName = link.remoteNode.name;
    for (const rawCidr of link.allowedIps) {
      const cidr = rawCidr.trim();
      if (!cidr) continue;
      const peers = cidrToPeers.get(cidr) ?? [];
      if (!peers.includes(peerName)) {
        peers.push(peerName);
      }
      cidrToPeers.set(cidr, peers);
    }
  }

  const conflicts: AllowedIpConflict[] = [];
  for (const [cidr, peerNames] of cidrToPeers.entries()) {
    if (peerNames.length > 1) {
      conflicts.push({ cidr, peerNames });
    }
  }
  return conflicts;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val < 10 && i > 0 ? val.toFixed(2) : val.toFixed(1)} ${units[i]}`;
}

export function formatBitrateOrBps(bytesPerSec: number): string {
  if (!bytesPerSec || bytesPerSec <= 0) return '0 B/s';
  if (bytesPerSec < 1024) return `${Math.round(bytesPerSec)} B/s`;
  const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
  let val = bytesPerSec;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val < 10 ? val.toFixed(2) : val.toFixed(1)} ${units[i]}`;
}

/**
 * Computes instantaneous per-relay throughput (bytes/sec) and packet deltas
 * between two consecutive /api/relays snapshots.
 */
export function computeRelayRates(
  prevMap: Map<string, RelayInfo>,
  nextRelays: RelayInfo[],
  dtSeconds: number,
): Record<string, RelayLiveRate> {
  const safeDt = Math.max(0.5, dtSeconds);
  const out: Record<string, RelayLiveRate> = {};

  for (const curr of nextRelays) {
    const prev = prevMap.get(curr.id);
    if (!prev) {
      out[curr.id] = {
        aToBBps: 0,
        bToABps: 0,
        totalBps: 0,
        deltaBytesA: 0,
        deltaBytesB: 0,
        deltaPackets: 0,
        flowingAtoB: false,
        flowingBtoA: false,
      };
      continue;
    }

    const dA = Math.max(0, curr.stats.sideARxBytes - prev.stats.sideARxBytes);
    const dB = Math.max(0, curr.stats.sideBRxBytes - prev.stats.sideBRxBytes);
    const dPktA = Math.max(0, curr.stats.sideAPackets - prev.stats.sideAPackets);
    const dPktB = Math.max(0, curr.stats.sideBPackets - prev.stats.sideBPackets);

    const aToBBps = dA / safeDt;
    const bToABps = dB / safeDt;

    out[curr.id] = {
      aToBBps,
      bToABps,
      totalBps: aToBBps + bToABps,
      deltaBytesA: dA,
      deltaBytesB: dB,
      deltaPackets: dPktA + dPktB,
      flowingAtoB: dA > 0 || dPktA > 0,
      flowingBtoA: dB > 0 || dPktB > 0,
    };
  }
  return out;
}
