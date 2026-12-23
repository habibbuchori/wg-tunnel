import type { NodeRole, VaultData } from '../types/vault';
import { dedupeCidrs, ipv4ToInt, isValidIPv4, isValidIPv4CIDR } from './networkUtils';

export interface IpOwnerMatch {
  label: string;
  nodeName?: string;
  role?: NodeRole;
  kind: 'tunnel' | 'lan' | 'hub' | 'external';
  matchedCidr?: string;
}

const SERVICE_PORT_MAP: Record<number, string> = {
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  110: 'POP3',
  123: 'NTP',
  143: 'IMAP',
  161: 'SNMP',
  443: 'HTTPS',
  445: 'SMB',
  465: 'SMTPS',
  587: 'SMTP-TLS',
  993: 'IMAPS',
  1433: 'MSSQL',
  1521: 'Oracle',
  1723: 'PPTP',
  1812: 'RADIUS',
  3000: 'Web/App',
  3306: 'MySQL',
  3389: 'RDP',
  5060: 'SIP',
  5432: 'PostgreSQL',
  5900: 'VNC',
  6379: 'Redis',
  8000: 'HTTP-Alt',
  8080: 'HTTP-Alt',
  8291: 'Winbox',
  8443: 'HTTPS-Alt',
  8728: 'MikroTik-API',
  8729: 'MikroTik-API-SSL',
  9000: 'App',
  9100: 'Printer/Metrics',
  51820: 'WireGuard',
};

export function getServicePortLabel(proto: string, port: number): string {
  const p = proto.toLowerCase();
  if (p === 'icmp') return 'ICMP Ping';
  if (!port || port <= 0) return p.toUpperCase();
  return SERVICE_PORT_MAP[port] ?? '';
}

function ipInCidr(ipInt: number, cidr: string): number | null {
  if (!isValidIPv4CIDR(cidr)) return null;
  const [baseIp, prefixStr] = cidr.trim().split('/');
  const prefix = Number(prefixStr);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const net = (ipv4ToInt(baseIp) & mask) >>> 0;
  if (((ipInt & mask) >>> 0) === net) {
    return prefix;
  }
  return null;
}

/**
 * Resolves an IPv4 address to the owning node/branch from the decrypted Vault
 * using exact tunnel IP match, VPS Hub IP match, or longest-prefix LAN CIDR match.
 */
export function resolveIpOwner(ip: string, vault: VaultData): IpOwnerMatch {
  const clean = ip.trim();
  if (!isValidIPv4(clean)) {
    return { label: 'Tidak dikenal', kind: 'external' };
  }

  // 1. Exact VPS Hub IP
  if (vault.settings.hub?.hubIp && vault.settings.hub.hubIp.trim() === clean) {
    return { label: 'VPS Hub', nodeName: 'VPS-Hub', role: 'hub', kind: 'hub' };
  }

  // 2. Exact node tunnel IP
  for (const node of vault.nodes) {
    if (node.tunnelIp.trim() === clean) {
      return {
        label: node.name,
        nodeName: node.name,
        role: node.role,
        kind: 'tunnel',
      };
    }
  }

  // 3. Longest-prefix match against node LAN subnets
  const ipInt = ipv4ToInt(clean);
  let bestPrefix = -1;
  let bestMatch: IpOwnerMatch | null = null;
  for (const node of vault.nodes) {
    for (const cidr of node.lanSubnets) {
      const matchedLen = ipInCidr(ipInt, cidr);
      if (matchedLen !== null && matchedLen > bestPrefix) {
        bestPrefix = matchedLen;
        bestMatch = {
          label: `LAN ${node.name}`,
          nodeName: node.name,
          role: node.role,
          kind: 'lan',
          matchedCidr: cidr,
        };
      }
    }
  }
  if (bestMatch) return bestMatch;

  return { label: 'Eksternal / Lainnya', kind: 'external' };
}

/**
 * Returns the VPN tunnel CIDR and all remote branch LAN subnets to filter
 * MikroTik /ip/firewall/connection so unrelated internet traffic is excluded.
 */
export function collectVpnFilterCidrs(vault: VaultData): string[] {
  const list: string[] = [];
  if (isValidIPv4CIDR(vault.settings.vpnCidr)) {
    list.push(vault.settings.vpnCidr.trim());
  }
  for (const node of vault.nodes) {
    if (node.role === 'branch') {
      list.push(...node.lanSubnets);
    }
  }
  return dedupeCidrs(list);
}

export interface GenericFlowLike {
  srcIp: string;
  dstIp: string;
  protocol: string;
  dstPort: number;
  totalBytes: number;
}

export interface TopTalkersSummary {
  topSource: { ip: string; totalBytes: number } | null;
  topDest: { endpoint: string; protocol: string; totalBytes: number } | null;
}

export function summarizeTopTalkers(flows: GenericFlowLike[]): TopTalkersSummary {
  const bySrc = new Map<string, number>();
  const byDst = new Map<string, { protocol: string; totalBytes: number }>();

  for (const f of flows) {
    bySrc.set(f.srcIp, (bySrc.get(f.srcIp) ?? 0) + f.totalBytes);
    const ep = f.protocol.toLowerCase() === 'icmp' || f.dstPort <= 0
      ? f.dstIp
      : `${f.dstIp}:${f.dstPort}`;
    const prev = byDst.get(ep);
    byDst.set(ep, {
      protocol: f.protocol,
      totalBytes: (prev?.totalBytes ?? 0) + f.totalBytes,
    });
  }

  let topSource: TopTalkersSummary['topSource'] = null;
  for (const [ip, totalBytes] of bySrc.entries()) {
    if (!topSource || totalBytes > topSource.totalBytes) {
      topSource = { ip, totalBytes };
    }
  }

  let topDest: TopTalkersSummary['topDest'] = null;
  for (const [endpoint, val] of byDst.entries()) {
    if (!topDest || val.totalBytes > topDest.totalBytes) {
      topDest = { endpoint, protocol: val.protocol, totalBytes: val.totalBytes };
    }
  }

  return { topSource, topDest };
}
