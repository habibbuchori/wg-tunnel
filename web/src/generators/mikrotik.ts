import type { NodeItem, TunnelItem, VaultData } from '../types/vault';
import { computeNodePeerLinks, parsePrefixLength, type PeerLinkView } from './networkUtils';

export interface MikroTikOptions {
  interfaceName?: string;
  includeFirewall?: boolean;
  includeMasquerade?: boolean;
  /** Defaults to true: emits single-line :if (... find ...) do={ add } else={ set } safe to re-paste without duplicates or errors. */
  idempotent?: boolean;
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

function formatPeerCommand(
  iface: string,
  vpsHost: string,
  link: PeerLinkView,
  defaultKeepalive: number,
  idempotent: boolean,
): string {
  const peerComment = sanitizeRouterOSValue(
    `To ${link.remoteNode.name} (VPS UDP:${link.localVpsPort})`,
  );
  const pubKey = sanitizeRouterOSValue(link.remoteNode.publicKey);
  const psk = sanitizeRouterOSValue(link.tunnel.presharedKey);
  const allowed = link.allowedIps.join(',');
  const keepalive = link.tunnel.keepalive || defaultKeepalive || 25;

  const commonParams = `${psk ? `preshared-key="${psk}" ` : ''}endpoint-address="${vpsHost}" endpoint-port=${link.localVpsPort} allowed-address=${allowed} persistent-keepalive=${keepalive}s comment="${peerComment}"`;
  const addCmd = `/interface/wireguard/peers/add interface="${iface}" public-key="${pubKey}" ${commonParams}`;

  if (!idempotent) {
    return addCmd;
  }
  const setCmd = `/interface/wireguard/peers/set [/interface/wireguard/peers/find interface="${iface}" public-key="${pubKey}"] ${commonParams}`;
  return `:if ([:len [/interface/wireguard/peers/find interface="${iface}" public-key="${pubKey}"]] = 0) do={ ${addCmd} } else={ ${setCmd} }`;
}

function formatRouteCommand(cidr: string, iface: string, comment: string, idempotent: boolean): string {
  const addCmd = `/ip/route/add dst-address=${cidr} gateway="${iface}" comment="${comment}"`;
  if (!idempotent) {
    return addCmd;
  }
  return `:if ([:len [/ip/route/find dst-address="${cidr}" gateway="${iface}"]] = 0) do={ ${addCmd} }`;
}

function formatFirewallFilterCommand(
  chain: 'input' | 'forward',
  dirParam: string,
  comment: string,
  idempotent: boolean,
): string {
  const addTop = `/ip/firewall/filter/add chain=${chain} ${dirParam} action=accept place-before=0 comment="${comment}"`;
  const addPlain = `/ip/firewall/filter/add chain=${chain} ${dirParam} action=accept comment="${comment}"`;
  if (!idempotent) {
    return addTop;
  }
  // Guard both duplicate rule creation AND empty filter table (where place-before=0 errors with "no such item")
  return `:if ([:len [/ip/firewall/filter/find comment="${comment}"]] = 0) do={ :if ([:len [/ip/firewall/filter/find]] > 0) do={ ${addTop} } else={ ${addPlain} } }`;
}

export function generateMikroTikFullScript(
  node: NodeItem,
  vault: VaultData,
  options: MikroTikOptions = {},
): string {
  const idempotent = options.idempotent !== false;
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
  const listenPort = node.listenPort || 51820;

  const ifaceAdd = `/interface/wireguard/add name="${iface}" listen-port=${listenPort} private-key="${privKey}" comment="${nodeComment}"`;
  const ifaceSet = `/interface/wireguard/set [/interface/wireguard/find name="${iface}"] listen-port=${listenPort} private-key="${privKey}" comment="${nodeComment}"`;
  const ifaceLine = idempotent
    ? `:if ([:len [/interface/wireguard/find name="${iface}"]] = 0) do={ ${ifaceAdd} } else={ ${ifaceSet} }`
    : ifaceAdd;

  const addrAdd = `/ip/address/add address=${node.tunnelIp}/${prefix} interface="${iface}" comment="${nodeComment}"`;
  const addrLine = idempotent
    ? `:if ([:len [/ip/address/find interface="${iface}" address="${node.tunnelIp}/${prefix}"]] = 0) do={ ${addrAdd} }`
    : addrAdd;

  const lines: string[] = [
    `# ==============================================================================`,
    `# WG-Panel — MikroTik RouterOS v7 WireGuard Script${idempotent ? ' (Idempotent — Aman Paste Ulang)' : ''}`,
    `# Node       : ${sanitizeRouterOSValue(node.name)} (${node.role.toUpperCase()})`,
    `# Tunnel IP  : ${node.tunnelIp}/${prefix}`,
    `# Relay VPS  : ${vpsHost} (Zero-Knowledge Blind UDP Relay — E2EE)`,
    `# ==============================================================================`,
    ``,
    `# 1. Buat / Update Interface WireGuard`,
    ifaceLine,
    ``,
    `# 2. Pasang IP Tunnel WireGuard`,
    addrLine,
    ``,
  ];

  if (links.length === 0) {
    lines.push(`# (Belum ada tunnel terhubung ke node ini. Tambahkan tunnel dulu agar peer ter-generate.)`);
  } else {
    lines.push(`# 3. Tambah / Update WireGuard Peers (melalui VPS Blind UDP Relay)`);
    for (const link of links) {
      lines.push(formatPeerCommand(iface, vpsHost, link, vault.settings.defaultKeepalive || 25, idempotent));
    }

    const uniqueRoutes = new Set<string>();
    const routeLines: string[] = [];
    for (const link of links) {
      for (const cidr of link.remoteLanRoutes) {
        if (uniqueRoutes.has(cidr)) continue;
        uniqueRoutes.add(cidr);
        const rc = sanitizeRouterOSValue(`WG Route via ${link.remoteNode.name}`);
        routeLines.push(formatRouteCommand(cidr, iface, rc, idempotent));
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
      formatFirewallFilterCommand('input', `in-interface="${iface}"`, `Allow WG-Panel Input (${iface})`, idempotent),
    );
    lines.push(
      formatFirewallFilterCommand('forward', `in-interface="${iface}"`, `Allow WG-Panel IN (${iface})`, idempotent),
    );
    lines.push(
      formatFirewallFilterCommand('forward', `out-interface="${iface}"`, `Allow WG-Panel OUT (${iface})`, idempotent),
    );
  }

  if (options.includeMasquerade) {
    const natComment = `WG-Panel Masquerade (${iface})`;
    const natAdd = `/ip/firewall/nat/add chain=srcnat out-interface="${iface}" action=masquerade comment="${natComment}"`;
    lines.push(``);
    lines.push(`# 6. Opsional: NAT Masquerade keluar interface WireGuard`);
    lines.push(
      idempotent
        ? `:if ([:len [/ip/firewall/nat/find comment="${natComment}"]] = 0) do={ ${natAdd} }`
        : natAdd,
    );
  }

  lines.push(``);
  return lines.join('\n');
}

/**
 * Generates a script to add or update ONLY a single peer + its routes on an existing MikroTik router.
 */
export function generateMikroTikIncrementalPeerScript(
  node: NodeItem,
  tunnel: TunnelItem,
  vault: VaultData,
  options: MikroTikOptions = {},
): string {
  const idempotent = options.idempotent !== false;
  const iface = sanitizeInterfaceName(
    options.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'),
  );
  const vpsHost = sanitizeRouterOSValue(vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>');
  const link = computeNodePeerLinks(node, vault).find((l) => l.tunnel.id === tunnel.id);
  if (!link) {
    return `# Tunnel tidak terhubung dengan node ${sanitizeRouterOSValue(node.name)}`;
  }

  const lines: string[] = [
    `# WG-Panel — Tambah / Update 1 Peer pada ${sanitizeRouterOSValue(node.name)}${idempotent ? ' (Idempotent)' : ''}`,
    `# Peer : ${sanitizeRouterOSValue(link.remoteNode.name)} (${link.remoteNode.tunnelIp}) -> VPS:${link.localVpsPort}`,
    formatPeerCommand(iface, vpsHost, link, vault.settings.defaultKeepalive || 25, idempotent),
  ];

  for (const cidr of link.remoteLanRoutes) {
    const rc = sanitizeRouterOSValue(`WG Route to ${link.remoteNode.name}`);
    lines.push(formatRouteCommand(cidr, iface, rc, idempotent));
  }

  lines.push(``);
  return lines.join('\n');
}

/**
 * Generates an idempotent sync script for ALL peers & routes attached to node
 * without touching the WireGuard interface or IP address.
 */
export function generateMikroTikPeersSyncScript(
  node: NodeItem,
  vault: VaultData,
  options: MikroTikOptions = {},
): string {
  const idempotent = options.idempotent !== false;
  const iface = sanitizeInterfaceName(
    options.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'),
  );
  const vpsHost = sanitizeRouterOSValue(vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>');
  const links = computeNodePeerLinks(node, vault);

  if (links.length === 0) {
    return `# Belum ada peer/tunnel yang terhubung ke ${sanitizeRouterOSValue(node.name)}.`;
  }

  const lines: string[] = [
    `# WG-Panel — Sync Semua Peers & Routes pada ${sanitizeRouterOSValue(node.name)} (${links.length} peers)`,
    `# Interface "${iface}" tidak diubah — aman di-paste ulang kapan saja.`,
    ``,
  ];

  for (const link of links) {
    lines.push(formatPeerCommand(iface, vpsHost, link, vault.settings.defaultKeepalive || 25, idempotent));
  }

  const uniqueRoutes = new Set<string>();
  for (const link of links) {
    for (const cidr of link.remoteLanRoutes) {
      if (uniqueRoutes.has(cidr)) continue;
      uniqueRoutes.add(cidr);
      const rc = sanitizeRouterOSValue(`WG Route via ${link.remoteNode.name}`);
      lines.push(formatRouteCommand(cidr, iface, rc, idempotent));
    }
  }

  lines.push(``);
  return lines.join('\n');
}
