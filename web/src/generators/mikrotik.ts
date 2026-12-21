import type { NodeItem, TunnelItem, VaultData } from '../types/vault';
import { computeNodePeerLinks, parsePrefixLength } from './networkUtils';

export interface MikroTikOptions {
  interfaceName?: string;
  includeFirewall?: boolean;
  includeMasquerade?: boolean;
}

/**
 * Sanitizes strings placed inside RouterOS v7 quoted literals to prevent script injection.
 */
function sanitizeRouterOSValue(input: string): string {
  return input.replace(/["\\$\r\n;`]/g, '').trim();
}

function sanitizeInterfaceName(name: string): string {
  const cleaned = name.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 32);
  return cleaned || 'wg-panel';
}

export function generateMikroTikFullScript(
  node: NodeItem,
  vault: VaultData,
  options: MikroTikOptions = {},
): string {
  const iface = sanitizeInterfaceName(
    options.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'),
  );
  const vpsHost = sanitizeRouterOSValue(vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>');
  const prefix = parsePrefixLength(vault.settings.vpnCidr, 24);
  const privKey = node.storePrivateKey && node.privateKey
    ? sanitizeRouterOSValue(node.privateKey)
    : '<PASTE_YOUR_PRIVATE_KEY_HERE>';
  const nodeComment = sanitizeRouterOSValue(`WG-Panel: ${node.name}`);
  const links = computeNodePeerLinks(node, vault);

  const lines: string[] = [
    `# ==============================================================================`,
    `# WG-Panel — MikroTik RouterOS v7 Full WireGuard Script`,
    `# Node       : ${sanitizeRouterOSValue(node.name)} (${node.role.toUpperCase()})`,
    `# Tunnel IP  : ${node.tunnelIp}/${prefix}`,
    `# Relay VPS  : ${vpsHost} (Zero-Knowledge Blind UDP Relay — E2EE)`,
    `# ==============================================================================`,
    ``,
    `# 1. Buat Interface WireGuard`,
    `/interface/wireguard/add name="${iface}" listen-port=${node.listenPort || 51820} private-key="${privKey}" comment="${nodeComment}"`,
    ``,
    `# 2. Pasang IP Tunnel WireGuard`,
    `/ip/address/add address=${node.tunnelIp}/${prefix} interface="${iface}" comment="${nodeComment}"`,
    ``,
  ];

  if (links.length === 0) {
    lines.push(`# (Belum ada tunnel terhubung ke node ini. Tambahkan tunnel di menu Tunnels & Relay.)`);
  } else {
    lines.push(`# 3. Tambahkan WireGuard Peers (melalui VPS Blind UDP Relay)`);
    for (const link of links) {
      const peerComment = sanitizeRouterOSValue(
        `To ${link.remoteNode.name} (VPS UDP:${link.localVpsPort})`,
      );
      const pubKey = sanitizeRouterOSValue(link.remoteNode.publicKey);
      const psk = sanitizeRouterOSValue(link.tunnel.presharedKey);
      const allowed = link.allowedIps.join(',');
      const keepalive = link.tunnel.keepalive || vault.settings.defaultKeepalive || 25;

      let cmd = `/interface/wireguard/peers/add interface="${iface}" public-key="${pubKey}"`;
      if (psk) {
        cmd += ` preshared-key="${psk}"`;
      }
      cmd += ` endpoint-address="${vpsHost}" endpoint-port=${link.localVpsPort}`;
      cmd += ` allowed-address=${allowed} persistent-keepalive=${keepalive}s comment="${peerComment}"`;
      lines.push(cmd);
    }

    const uniqueRoutes = new Set<string>();
    const routeLines: string[] = [];
    for (const link of links) {
      for (const cidr of link.remoteLanRoutes) {
        if (uniqueRoutes.has(cidr)) continue;
        uniqueRoutes.add(cidr);
        const rc = sanitizeRouterOSValue(`WG Route via ${link.remoteNode.name}`);
        routeLines.push(`/ip/route/add dst-address=${cidr} gateway="${iface}" comment="${rc}"`);
      }
    }

    if (routeLines.length > 0) {
      lines.push(``);
      lines.push(`# 4. Static Route ke Subnet LAN Remote`);
      lines.push(...routeLines);
    }
  }

  if (options.includeFirewall) {
    lines.push(``);
    lines.push(`# 5. Firewall Filter — Izinkan akses Input (Ping/WinBox) & Forward antar LAN WireGuard`);
    lines.push(
      `/ip/firewall/filter/add chain=input in-interface="${iface}" action=accept place-before=0 comment="Allow WG-Panel Input (Ping/WinBox)"`,
    );
    lines.push(
      `/ip/firewall/filter/add chain=forward in-interface="${iface}" action=accept place-before=0 comment="Allow WG-Panel IN"`,
    );
    lines.push(
      `/ip/firewall/filter/add chain=forward out-interface="${iface}" action=accept place-before=0 comment="Allow WG-Panel OUT"`,
    );
  }

  if (options.includeMasquerade) {
    lines.push(``);
    lines.push(`# 6. Opsional: NAT Masquerade keluar interface WireGuard (jika remote tidak punya return route)`);
    lines.push(
      `/ip/firewall/nat/add chain=srcnat out-interface="${iface}" action=masquerade comment="WG-Panel Masquerade"`,
    );
  }

  lines.push(``);
  return lines.join('\n');
}

/**
 * Generates an incremental RouterOS v7 script to append ONLY a single peer + its routes
 * to an already-configured MikroTik router (e.g., when adding a new Cabang/Client to MikroTik Pusat).
 */
export function generateMikroTikIncrementalPeerScript(
  node: NodeItem,
  tunnel: TunnelItem,
  vault: VaultData,
  options: MikroTikOptions = {},
): string {
  const iface = sanitizeInterfaceName(
    options.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'),
  );
  const vpsHost = sanitizeRouterOSValue(vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>');
  const link = computeNodePeerLinks(node, vault).find((l) => l.tunnel.id === tunnel.id);
  if (!link) {
    return `# Tunnel tidak terhubung dengan node ${sanitizeRouterOSValue(node.name)}`;
  }

  const peerComment = sanitizeRouterOSValue(
    `To ${link.remoteNode.name} (VPS UDP:${link.localVpsPort})`,
  );
  const pubKey = sanitizeRouterOSValue(link.remoteNode.publicKey);
  const psk = sanitizeRouterOSValue(link.tunnel.presharedKey);
  const allowed = link.allowedIps.join(',');
  const keepalive = link.tunnel.keepalive || vault.settings.defaultKeepalive || 25;

  const lines: string[] = [
    `# WG-Panel — Tambah Peer Incremental pada ${sanitizeRouterOSValue(node.name)}`,
    `# Peer Baru : ${sanitizeRouterOSValue(link.remoteNode.name)} (${link.remoteNode.tunnelIp})`,
    `/interface/wireguard/peers/add interface="${iface}" public-key="${pubKey}"${psk ? ` preshared-key="${psk}"` : ''} endpoint-address="${vpsHost}" endpoint-port=${link.localVpsPort} allowed-address=${allowed} persistent-keepalive=${keepalive}s comment="${peerComment}"`,
  ];

  for (const cidr of link.remoteLanRoutes) {
    const rc = sanitizeRouterOSValue(`WG Route to ${link.remoteNode.name}`);
    lines.push(`/ip/route/add dst-address=${cidr} gateway="${iface}" comment="${rc}"`);
  }

  lines.push(``);
  return lines.join('\n');
}
