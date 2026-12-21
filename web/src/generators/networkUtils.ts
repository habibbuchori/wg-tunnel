import type { NodeItem, RelayInfo, RelayLiveRate, TunnelItem, VaultData } from '../types/vault';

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

export interface PeerLinkView {
  tunnel: TunnelItem;
  localSide: 'A' | 'B';
  remoteNode: NodeItem;
  localVpsPort: number;
  remoteVpsPort: number;
  allowedIps: string[];
  remoteLanRoutes: string[];
}

function dedupeCidrs(list: string[]): string[] {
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
 * Computes all connected peer links, exact WireGuard AllowedIPs, and LAN static routes
 * for a given node, including inter-spoke routing propagated via a Hub node.
 */
export function computeNodePeerLinks(node: NodeItem, vault: VaultData): PeerLinkView[] {
  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const links: PeerLinkView[] = [];

  for (const tunnel of vault.tunnels) {
    const isA = tunnel.nodeAId === node.id;
    const isB = tunnel.nodeBId === node.id;
    if (!isA && !isB) continue;

    const remoteNode = nodeMap.get(isA ? tunnel.nodeBId : tunnel.nodeAId);
    if (!remoteNode) continue;

    const localSide: 'A' | 'B' = isA ? 'A' : 'B';
    const localVpsPort = isA ? tunnel.portA : tunnel.portB;
    const remoteVpsPort = isA ? tunnel.portB : tunnel.portA;

    const allowed: string[] = [`${remoteNode.tunnelIp}/32`];
    const lanRoutes: string[] = [];

    if (isA) {
      // Local is Side A -> can reach Side B's LAN if allowed
      if (tunnel.allowBLanToA) {
        for (const cidr of remoteNode.lanSubnets) {
          allowed.push(cidr);
          lanRoutes.push(cidr);
        }
      }
      for (const cidr of tunnel.customAllowedAtoB) {
        allowed.push(cidr);
        lanRoutes.push(cidr);
      }
    } else {
      // Local is Side B -> can reach Side A's LAN if allowed
      if (tunnel.allowALanToB) {
        for (const cidr of remoteNode.lanSubnets) {
          allowed.push(cidr);
          lanRoutes.push(cidr);
        }
      }
      for (const cidr of tunnel.customAllowedBtoA) {
        allowed.push(cidr);
        lanRoutes.push(cidr);
      }
      // Hub-and-Spoke propagation: if routing through Hub (Side A) is enabled,
      // include VPN subnet and other spokes' LAN subnets connected to the same Hub A!
      if (tunnel.allowSpokeRoutingViaA) {
        if (isValidIPv4CIDR(vault.settings.vpnCidr)) {
          allowed.push(vault.settings.vpnCidr);
        }
        for (const otherTun of vault.tunnels) {
          if (otherTun.id === tunnel.id) continue;
          if (otherTun.nodeAId === remoteNode.id && otherTun.allowSpokeRoutingViaA && otherTun.allowBLanToA) {
            const otherSpoke = nodeMap.get(otherTun.nodeBId);
            if (otherSpoke && otherSpoke.id !== node.id) {
              for (const cidr of otherSpoke.lanSubnets) {
                allowed.push(cidr);
                lanRoutes.push(cidr);
              }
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
    });
  }

  return links;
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
