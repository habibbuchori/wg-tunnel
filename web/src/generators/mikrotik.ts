import type {
  ArchitectureMode,
  MikroTikSyncPayload,
  NodeItem,
  TunnelItem,
  VaultData,
} from '../types/vault';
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
  mode?: ArchitectureMode;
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

type MikroTikAclSpec = NonNullable<MikroTikSyncPayload['acl']>;

/**
 * Shared single source of truth for MikroTik RouterOS v7 Firewall ACL & Auto-NAT rules,
 * consumed by BOTH the text .rsc script generator and the 1-Click REST API Push client.
 */
export function buildMikroTikAclSpec(
  node: NodeItem,
  iface: string,
  links: PeerLinkView[],
  includeMasqueradeOverride = false,
  mode: ArchitectureMode = 'zero_knowledge',
): MikroTikAclSpec {
  const tag = `WGP-ACL:${iface}`;
  const addressLists: MikroTikAclSpec['addressLists'] = [];
  const filterRules: MikroTikAclSpec['filterRules'] = [];
  const natRules: MikroTikAclSpec['natRules'] = [];

  // Non-Hub MikroTik (Branch) OR Hub in vps_hub mode (where ACL is enforced centrally on VPS Hub!)
  if (node.role !== 'hub' || mode === 'vps_hub') {
    filterRules.push(
      { chain: 'input', inInterface: iface, action: 'accept', comment: `${tag} input` },
      { chain: 'forward', inInterface: iface, action: 'accept', comment: `${tag} fwd-in` },
      { chain: 'forward', outInterface: iface, action: 'accept', comment: `${tag} fwd-out` },
    );
    if (mode === 'vps_hub' && node.role === 'hub') {
      // Auto-NAT on MikroTik Pusat so LAN hosts reply cleanly to VPS Hub VPN subnet
      natRules.push({
        chain: 'srcnat',
        outInterface: '',
        action: 'masquerade',
        comment: `${tag} nat-vps-hub`,
      });
    }
    if (includeMasqueradeOverride) {
      natRules.push({
        chain: 'srcnat',
        outInterface: iface,
        action: 'masquerade',
        comment: `${tag} nat-out`,
      });
    }
    return { tag, addressLists, filterRules, natRules };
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

  for (const b of buckets) {
    const memList = `WGP-MEM-${b.slug}`;
    const dstList = `WGP-DST-${b.slug}`;
    for (const addr of b.memberAddrs) {
      addressLists.push({ list: memList, address: addr, comment: `${tag} member ${b.label}` });
    }
    for (const dst of b.targetAddrs) {
      addressLists.push({ list: dstList, address: dst, comment: `${tag} target ${b.label}` });
    }
  }

  filterRules.push(
    { chain: 'input', inInterface: iface, action: 'accept', comment: `${tag} input` },
    { chain: 'forward', connectionState: 'established,related', inInterface: iface, action: 'accept', comment: `${tag} established` },
    { chain: 'forward', outInterface: iface, action: 'accept', comment: `${tag} fwd-out` },
  );

  if (buckets.length === 0 || !anyStrictAcl) {
    filterRules.push({
      chain: 'forward',
      inInterface: iface,
      action: 'accept',
      comment: `${tag} fwd-in`,
    });
  } else {
    for (const b of buckets) {
      const memList = `WGP-MEM-${b.slug}`;
      const dstList = `WGP-DST-${b.slug}`;
      if (b.targetAddrs.length > 0) {
        filterRules.push({
          chain: 'forward',
          inInterface: iface,
          srcAddressList: memList,
          dstAddressList: dstList,
          action: 'accept',
          comment: `${tag} allow ${b.label}`,
        });
      } else if (!b.enforceStrictAcl) {
        filterRules.push({
          chain: 'forward',
          inInterface: iface,
          srcAddressList: memList,
          action: 'accept',
          comment: `${tag} allow-all ${b.label}`,
        });
      }
      if (b.allowInterMember) {
        filterRules.push({
          chain: 'forward',
          inInterface: iface,
          outInterface: iface,
          srcAddressList: memList,
          dstAddressList: memList,
          action: 'accept',
          comment: `${tag} inter-member ${b.label}`,
        });
      }
    }
    filterRules.push({
      chain: 'forward',
      inInterface: iface,
      action: 'drop',
      comment: `${tag} drop-others`,
    });
  }

  for (const b of buckets) {
    if (b.enableNatToLan && b.targetAddrs.length > 0) {
      natRules.push({
        chain: 'srcnat',
        srcAddressList: `WGP-MEM-${b.slug}`,
        dstAddressList: `WGP-DST-${b.slug}`,
        action: 'masquerade',
        comment: `${tag} nat ${b.label}`,
      });
    }
  }

  if (includeMasqueradeOverride) {
    natRules.push({
      chain: 'srcnat',
      outInterface: iface,
      action: 'masquerade',
      comment: `${tag} nat-out`,
    });
  }

  return { tag, addressLists, filterRules, natRules };
}

function formatFilterRuleCommand(r: MikroTikAclSpec['filterRules'][number]): string {
  const parts = [`/ip/firewall/filter/add chain=${r.chain}`];
  if (r.connectionState) parts.push(`connection-state=${r.connectionState}`);
  if (r.inInterface) parts.push(`in-interface="${r.inInterface}"`);
  if (r.outInterface) parts.push(`out-interface="${r.outInterface}"`);
  if (r.srcAddressList) parts.push(`src-address-list="${r.srcAddressList}"`);
  if (r.dstAddressList) parts.push(`dst-address-list="${r.dstAddressList}"`);
  parts.push(`action=${r.action}`, `comment="${r.comment}"`);
  return parts.join(' ');
}

function formatNatRuleCommand(n: MikroTikAclSpec['natRules'][number]): string {
  const parts = [`/ip/firewall/nat/add chain=${n.chain}`];
  if (n.outInterface) parts.push(`out-interface="${n.outInterface}"`);
  if (n.srcAddressList) parts.push(`src-address-list="${n.srcAddressList}"`);
  if (n.dstAddressList) parts.push(`dst-address-list="${n.dstAddressList}"`);
  parts.push(`action=${n.action}`, `comment="${n.comment}"`);
  return parts.join(' ');
}

/**
 * Generates a self-healing, strictly ordered MikroTik RouterOS v7 Firewall ACL & NAT block
 * tagged with `WGP-ACL:<iface>`.
 */
export function generateMikroTikFirewallAclBlock(
  node: NodeItem,
  iface: string,
  links: PeerLinkView[],
  includeMasqueradeOverride = false,
  mode: ArchitectureMode = 'zero_knowledge',
): string[] {
  const spec = buildMikroTikAclSpec(node, iface, links, includeMasqueradeOverride, mode);
  const lines: string[] = [
    ``,
    `# Firewall ACL & Auto-NAT (${spec.tag} — otomatis hapus & bangun ulang agar urutan accept selalu di atas drop)`,
    `/ip/firewall/filter/remove [find comment~"^${spec.tag}"]`,
    `/ip/firewall/nat/remove [find comment~"^${spec.tag}"]`,
    `/ip/firewall/address-list/remove [find comment~"^${spec.tag}"]`,
  ];

  for (const item of spec.addressLists) {
    lines.push(
      `/ip/firewall/address-list/add list="${item.list}" address=${item.address} comment="${item.comment}"`,
    );
  }

  // Emit in REVERSE order with place-before=0 so final RouterOS table matches spec.filterRules top-to-bottom!
  for (let i = spec.filterRules.length - 1; i >= 0; i--) {
    lines.push(addFilterAtTop(formatFilterRuleCommand(spec.filterRules[i])));
  }

  for (const nat of spec.natRules) {
    lines.push(formatNatRuleCommand(nat));
  }

  return lines;
}

/**
 * Builds the structured JSON sync payload consumed by `POST /local-api/mikrotik/sync`
 * on `wg-panel local-ui` (127.0.0.1 — never transmitted to VPS).
 */
export function buildMikroTikSyncPayload(
  node: NodeItem,
  vault: VaultData,
  target: MikroTikSyncPayload['target'],
  options: MikroTikOptions & { syncMode?: 'full' | 'sync'; pruneRemovedPeers?: boolean } = {},
): MikroTikSyncPayload {
  const mode: ArchitectureMode = options.mode ?? 'zero_knowledge';
  const iface = sanitizeInterfaceName(
    options.interfaceName || node.mikrotikApi?.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'),
  );
  const vpsHost = sanitizeRouterOSValue(vault.settings.vpsPublicHost || '');
  const prefix = parsePrefixLength(vault.settings.vpnCidr, 24);
  const links = computeNodePeerLinks(node, vault, mode);

  const peers: MikroTikSyncPayload['peers'] = links.map((link) => ({
    name: link.remoteNode.name,
    publicKey: sanitizeRouterOSValue(link.remoteNode.publicKey),
    presharedKey: sanitizeRouterOSValue(link.tunnel.presharedKey),
    endpointAddress: vpsHost,
    endpointPort: link.localVpsPort,
    allowedAddress: link.allowedIps.join(','),
    keepaliveSec: link.tunnel.keepalive || vault.settings.defaultKeepalive || 25,
    comment: sanitizeRouterOSValue(`To ${link.remoteNode.name} (VPS UDP:${link.localVpsPort})`),
  }));

  const uniqueRoutes = new Set<string>();
  const routes: MikroTikSyncPayload['routes'] = [];
  for (const link of links) {
    for (const cidr of link.remoteLanRoutes) {
      if (uniqueRoutes.has(cidr)) continue;
      uniqueRoutes.add(cidr);
      routes.push({
        dstAddress: cidr,
        comment: sanitizeRouterOSValue(`WG Route via ${link.remoteNode.name}`),
      });
    }
  }

  const includeFirewall = options.includeFirewall !== false;
  return {
    target,
    interfaceName: iface,
    mode: options.syncMode ?? 'sync',
    listenPort: node.listenPort || 51820,
    privateKey: node.storePrivateKey && node.privateKey ? sanitizeRouterOSValue(node.privateKey) : undefined,
    tunnelAddressCidr: `${node.tunnelIp}/${prefix}`,
    nodeComment: sanitizeRouterOSValue(`WG-Panel: ${node.name}`),
    peers,
    routes,
    includeFirewall,
    pruneRemovedPeers: Boolean(options.pruneRemovedPeers),
    acl: includeFirewall
      ? buildMikroTikAclSpec(node, iface, links, Boolean(options.includeMasquerade), mode)
      : undefined,
  };
}

export function generateMikroTikFullScript(
  node: NodeItem,
  vault: VaultData,
  options: MikroTikOptions = {},
): string {
  const mode: ArchitectureMode = options.mode ?? 'zero_knowledge';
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
  const links = computeNodePeerLinks(node, vault, mode);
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

  const modeLabel =
    mode === 'vps_hub'
      ? 'VPS WireGuard Hub — 1 Peer di Pusat'
      : 'Zero-Knowledge Blind UDP Relay — E2EE';

  const lines: string[] = [
    `# ==============================================================================`,
    `# WG-Panel — MikroTik RouterOS v7 WireGuard Script${idempotent ? ' (Idempotent — Aman Paste Ulang)' : ''}`,
    `# Node       : ${sanitizeRouterOSValue(node.name)} (${node.role.toUpperCase()})`,
    `# Tunnel IP  : ${node.tunnelIp}/${prefix}`,
    `# Relay VPS  : ${vpsHost} (${modeLabel})`,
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
    lines.push(
      mode === 'vps_hub'
        ? `# 3. Tambah / Update 1 WireGuard Peer ke VPS Hub (otomatis menangani semua user)`
        : `# 3. Tambah / Update WireGuard Peers (melalui VPS Blind UDP Relay)`,
    );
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
      ...generateMikroTikFirewallAclBlock(node, iface, links, Boolean(options.includeMasquerade), mode),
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
  const mode: ArchitectureMode = options.mode ?? 'zero_knowledge';
  const idempotent = options.idempotent !== false;
  const iface = sanitizeInterfaceName(
    options.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'),
  );
  const vpsHost = sanitizeRouterOSValue(vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>');
  const links = computeNodePeerLinks(node, vault, mode);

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
      ...generateMikroTikFirewallAclBlock(node, iface, links, Boolean(options.includeMasquerade), mode),
    );
  }

  lines.push(``);
  return lines.join('\n');
}
