import type { NodeItem, TunnelItem, VaultData } from '../types/vault';
import {
  computeNodePeerLinks,
  dedupeCidrs,
  parsePrefixLength,
  type PeerLinkView,
} from './networkUtils';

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

function slugifyListName(input: string): string {
  const s = input
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 20);
  return s || 'GRP';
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

function addFilterAtTop(addWithoutPlaceBefore: string): string {
  return `:if ([:len [/ip/firewall/filter/find]] > 0) do={ ${addWithoutPlaceBefore} place-before=0 } else={ ${addWithoutPlaceBefore} }`;
}

interface AclBucket {
  slug: string;
  label: string;
  memberAddrs: string[];
  targetAddrs: string[];
  allowInterMember: boolean;
  enforceStrictAcl: boolean;
  enableNatToLan: boolean;
}

/**
 * Generates a self-healing, strictly ordered MikroTik RouterOS v7 Firewall ACL & NAT block
 * tagged with `WGP-ACL:<iface>`.
 *
 * Guarantees exact final top-to-bottom RouterOS filter order by inserting rules in reverse
 * using place-before=0:
 *   #0 chain=input in-interface=<iface> accept
 *   #1 chain=forward connection-state=established,related in-interface=<iface> accept
 *   #2 chain=forward out-interface=<iface> accept
 *   #3..#K per-group / per-tunnel accept rules (src=WGP-MEM-<slug>, dst=WGP-DST-<slug>)
 *   #LAST chain=forward in-interface=<iface> drop (when strict ACL is enabled)
 */
export function generateMikroTikFirewallAclBlock(
  node: NodeItem,
  iface: string,
  links: PeerLinkView[],
  includeMasqueradeOverride = false,
): string[] {
  const tag = `WGP-ACL:${iface}`;
  const lines: string[] = [
    ``,
    `# Firewall ACL & Auto-NAT (${tag} — otomatis hapus & bangun ulang agar urutan accept selalu di atas drop)`,
    `/ip/firewall/filter/remove [find comment~"^${tag}"]`,
    `/ip/firewall/nat/remove [find comment~"^${tag}"]`,
    `/ip/firewall/address-list/remove [find comment~"^${tag}"]`,
  ];

  // For non-Hub (Branch MikroTik), keep clean simple Input + Forward allow rules
  if (node.role !== 'hub') {
    const orderedFilters = [
      `/ip/firewall/filter/add chain=input in-interface="${iface}" action=accept comment="${tag} input"`,
      `/ip/firewall/filter/add chain=forward in-interface="${iface}" action=accept comment="${tag} fwd-in"`,
      `/ip/firewall/filter/add chain=forward out-interface="${iface}" action=accept comment="${tag} fwd-out"`,
    ];
    for (let i = orderedFilters.length - 1; i >= 0; i--) {
      lines.push(addFilterAtTop(orderedFilters[i]));
    }
    if (includeMasqueradeOverride) {
      lines.push(
        `/ip/firewall/nat/add chain=srcnat out-interface="${iface}" action=masquerade comment="${tag} nat-out"`,
      );
    }
    return lines;
  }

  // Group Hub-side links into ACL buckets (per AccessGroup, or per standalone tunnel)
  const bucketMap = new Map<string, AclBucket>();
  const usedSlugs = new Set<string>();
  const makeUniqueSlug = (base: string) => {
    let s = slugifyListName(base);
    let n = 2;
    while (usedSlugs.has(s)) {
      s = `${slugifyListName(base).slice(0, 17)}-${n++}`;
    }
    usedSlugs.add(s);
    return s;
  };

  for (const link of links) {
    if (link.localSide !== 'A') continue;
    const grp = link.policy.group;
    const key = grp ? `grp:${grp.id}` : `tun:${link.tunnel.id}`;
    let bucket = bucketMap.get(key);
    if (!bucket) {
      const label = grp ? grp.name : link.remoteNode.name;
      bucket = {
        slug: makeUniqueSlug(label),
        label: sanitizeRouterOSValue(label),
        memberAddrs: [],
        targetAddrs: [...link.policy.allowedHubTargetsForB],
        allowInterMember: link.policy.allowInterMember,
        enforceStrictAcl: link.policy.enforceFirewallAcl,
        enableNatToLan: link.policy.enableNatToLan,
      };
      bucketMap.set(key, bucket);
    }
    bucket.memberAddrs.push(`${link.remoteNode.tunnelIp}/32`);
    if (link.policy.allowedMemberLanForA.length > 0) {
      bucket.memberAddrs.push(...link.policy.allowedMemberLanForA);
    }
    bucket.targetAddrs.push(...link.policy.allowedHubTargetsForB);
  }

  const buckets = Array.from(bucketMap.values()).map((b) => ({
    ...b,
    memberAddrs: dedupeCidrs(b.memberAddrs),
    targetAddrs: dedupeCidrs(b.targetAddrs),
  }));

  const anyStrictAcl = buckets.some((b) => b.enforceStrictAcl);

  // 1. Populate address-lists
  for (const b of buckets) {
    const memList = `WGP-MEM-${b.slug}`;
    const dstList = `WGP-DST-${b.slug}`;
    for (const addr of b.memberAddrs) {
      lines.push(
        `/ip/firewall/address-list/add list="${memList}" address=${addr} comment="${tag} member ${b.label}"`,
      );
    }
    for (const dst of b.targetAddrs) {
      lines.push(
        `/ip/firewall/address-list/add list="${dstList}" address=${dst} comment="${tag} target ${b.label}"`,
      );
    }
  }

  // 2. Build desired FINAL top-to-bottom filter list
  const desiredTopToBottom: string[] = [
    `/ip/firewall/filter/add chain=input in-interface="${iface}" action=accept comment="${tag} input"`,
    `/ip/firewall/filter/add chain=forward connection-state=established,related in-interface="${iface}" action=accept comment="${tag} established"`,
    `/ip/firewall/filter/add chain=forward out-interface="${iface}" action=accept comment="${tag} fwd-out"`,
  ];

  if (buckets.length === 0 || !anyStrictAcl) {
    // No strict ACL enforced on any group/tunnel: allow standard forward in
    desiredTopToBottom.push(
      `/ip/firewall/filter/add chain=forward in-interface="${iface}" action=accept comment="${tag} fwd-in"`,
    );
  } else {
    for (const b of buckets) {
      const memList = `WGP-MEM-${b.slug}`;
      const dstList = `WGP-DST-${b.slug}`;
      if (b.targetAddrs.length > 0) {
        desiredTopToBottom.push(
          `/ip/firewall/filter/add chain=forward in-interface="${iface}" src-address-list="${memList}" dst-address-list="${dstList}" action=accept comment="${tag} allow ${b.label}"`,
        );
      } else if (!b.enforceStrictAcl) {
        desiredTopToBottom.push(
          `/ip/firewall/filter/add chain=forward in-interface="${iface}" src-address-list="${memList}" action=accept comment="${tag} allow-all ${b.label}"`,
        );
      }
      if (b.allowInterMember) {
        desiredTopToBottom.push(
          `/ip/firewall/filter/add chain=forward in-interface="${iface}" out-interface="${iface}" src-address-list="${memList}" dst-address-list="${memList}" action=accept comment="${tag} inter-member ${b.label}"`,
        );
      }
    }
    // Strict DROP rule placed LAST (below all WG-Panel accept rules!)
    desiredTopToBottom.push(
      `/ip/firewall/filter/add chain=forward in-interface="${iface}" action=drop comment="${tag} drop-others"`,
    );
  }

  // Emit in REVERSE order with place-before=0 so final RouterOS table matches desiredTopToBottom!
  for (let i = desiredTopToBottom.length - 1; i >= 0; i--) {
    lines.push(addFilterAtTop(desiredTopToBottom[i]));
  }

  // 3. Auto-NAT Masquerade to allowed local Hub targets (so Windows Firewall / LAN hosts reply cleanly)
  for (const b of buckets) {
    if (b.enableNatToLan && b.targetAddrs.length > 0) {
      const memList = `WGP-MEM-${b.slug}`;
      const dstList = `WGP-DST-${b.slug}`;
      lines.push(
        `/ip/firewall/nat/add chain=srcnat src-address-list="${memList}" dst-address-list="${dstList}" action=masquerade comment="${tag} nat ${b.label}"`,
      );
    }
  }

  if (includeMasqueradeOverride) {
    lines.push(
      `/ip/firewall/nat/add chain=srcnat out-interface="${iface}" action=masquerade comment="${tag} nat-out"`,
    );
  }

  return lines;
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
    lines.push(
      ...generateMikroTikFirewallAclBlock(node, iface, links, Boolean(options.includeMasquerade)),
    );
  } else if (options.includeMasquerade) {
    const natComment = `WGP-ACL:${iface} nat-out`;
    const natAdd = `/ip/firewall/nat/add chain=srcnat out-interface="${iface}" action=masquerade comment="${natComment}"`;
    lines.push(``);
    lines.push(`# Opsional: NAT Masquerade keluar interface WireGuard`);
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
 * Generates a script to add/update ONLY a single peer + its routes, and (on Hub nodes
 * when includeFirewall !== false) refreshes WG-Panel's managed Firewall ACL & Auto-NAT rules.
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
  const allLinks = computeNodePeerLinks(node, vault);
  const link = allLinks.find((l) => l.tunnel.id === tunnel.id);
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

  const shouldSyncAcl =
    node.role === 'hub' &&
    options.includeFirewall !== false &&
    (link.policy.enforceFirewallAcl || link.policy.enableNatToLan || Boolean(link.policy.group));
  if (shouldSyncAcl) {
    lines.push(...generateMikroTikFirewallAclBlock(node, iface, allLinks, false));
  }

  lines.push(``);
  return lines.join('\n');
}

/**
 * Generates an idempotent sync script for ALL peers, routes, and Hub Firewall ACL/NAT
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
    `# WG-Panel — Sync Semua Peers, Routes & Firewall ACL pada ${sanitizeRouterOSValue(node.name)} (${links.length} peers)`,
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

  if (options.includeFirewall !== false) {
    lines.push(
      ...generateMikroTikFirewallAclBlock(node, iface, links, Boolean(options.includeMasquerade)),
    );
  }

  lines.push(``);
  return lines.join('\n');
}
