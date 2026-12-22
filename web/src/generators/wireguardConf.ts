import type { ArchitectureMode, NodeItem, VaultData } from '../types/vault';
import { computeNodePeerLinks, parsePrefixLength } from './networkUtils';

export interface LinuxServerOptions {
  enableForwarding?: boolean;
  outInterface?: string;
  mode?: ArchitectureMode;
}

export function generateWireGuardClientConf(
  node: NodeItem,
  vault: VaultData,
  mode: ArchitectureMode = 'zero_knowledge',
): string {
  const vpsHost = vault.settings.vpsPublicHost.trim() || '<VPS_PUBLIC_IP>';
  const prefix = node.role === 'client' ? 32 : parsePrefixLength(vault.settings.vpnCidr, 24);
  const privKey = node.storePrivateKey && node.privateKey
    ? node.privateKey
    : '<PASTE_YOUR_PRIVATE_KEY_HERE>';
  const links = computeNodePeerLinks(node, vault, mode);

  const lines: string[] = [
    `# WG-Panel — WireGuard Client Config (${node.name})`,
    mode === 'vps_hub'
      ? `# VPS WireGuard Hub: ${vpsHost}`
      : `# Zero-Knowledge Blind UDP Relay: ${vpsHost}`,
    `[Interface]`,
    `PrivateKey = ${privKey}`,
    `Address = ${node.tunnelIp}/${prefix}`,
  ];

  if (vault.settings.defaultDns.trim()) {
    lines.push(`DNS = ${vault.settings.defaultDns.trim()}`);
  }

  for (const link of links) {
    const keepalive = link.tunnel.keepalive || vault.settings.defaultKeepalive || 25;
    lines.push(``);
    lines.push(`# Peer: ${link.remoteNode.name}`);
    lines.push(`[Peer]`);
    lines.push(`PublicKey = ${link.remoteNode.publicKey}`);
    if (link.tunnel.presharedKey) {
      lines.push(`PresharedKey = ${link.tunnel.presharedKey}`);
    }
    lines.push(`Endpoint = ${vpsHost}:${link.localVpsPort}`);
    lines.push(`AllowedIPs = ${link.allowedIps.join(', ')}`);
    lines.push(`PersistentKeepalive = ${keepalive}`);
  }

  lines.push(``);
  return lines.join('\n');
}

export function generateLinuxServerConf(
  node: NodeItem,
  vault: VaultData,
  options: LinuxServerOptions = {},
): string {
  const mode: ArchitectureMode = options.mode ?? 'zero_knowledge';
  const vpsHost = vault.settings.vpsPublicHost.trim() || '<VPS_PUBLIC_IP>';
  const prefix = parsePrefixLength(vault.settings.vpnCidr, 24);
  const privKey = node.storePrivateKey && node.privateKey
    ? node.privateKey
    : '<PASTE_YOUR_PRIVATE_KEY_HERE>';
  const outIface = (options.outInterface || 'eth0').replace(/[^a-zA-Z0-9._-]/g, '');
  const links = computeNodePeerLinks(node, vault, mode);

  const lines: string[] = [
    `# ==============================================================================`,
    `# WG-Panel — Linux Server WireGuard Config (/etc/wireguard/wg0.conf)`,
    `# Node      : ${node.name} (${node.role.toUpperCase()})`,
    mode === 'vps_hub'
      ? `# VPS Hub   : ${vpsHost} (VPS WireGuard Hub — 1 Peer)`
      : `# Relay VPS : ${vpsHost} (E2EE Blind UDP Relay — VPS tidak memegang key!)`,
    `# Setup     : sudo sysctl -w net.ipv4.ip_forward=1`,
    `#             sudo wg-quick up wg0 && sudo systemctl enable wg-quick@wg0`,
    `# ==============================================================================`,
    `[Interface]`,
    `PrivateKey = ${privKey}`,
    `Address = ${node.tunnelIp}/${prefix}`,
    `ListenPort = ${node.listenPort || 51820}`,
  ];

  if (options.enableForwarding) {
    lines.push(
      `PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${outIface} -j MASQUERADE`,
    );
    lines.push(
      `PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${outIface} -j MASQUERADE`,
    );
  }

  for (const link of links) {
    const keepalive = link.tunnel.keepalive || vault.settings.defaultKeepalive || 25;
    lines.push(``);
    lines.push(`# Peer: ${link.remoteNode.name} (VPS Blind Relay Port ${link.localVpsPort})`);
    lines.push(`[Peer]`);
    lines.push(`PublicKey = ${link.remoteNode.publicKey}`);
    if (link.tunnel.presharedKey) {
      lines.push(`PresharedKey = ${link.tunnel.presharedKey}`);
    }
    lines.push(`Endpoint = ${vpsHost}:${link.localVpsPort}`);
    lines.push(`AllowedIPs = ${link.allowedIps.join(', ')}`);
    lines.push(`PersistentKeepalive = ${keepalive}`);
  }

  lines.push(``);
  return lines.join('\n');
}

export function generateVPSFirewallCommands(portMin: number, portMax: number, httpsPort = 8443): string {
  return [
    `# UFW (Ubuntu / Debian VPS)`,
    `sudo ufw allow ${httpsPort}/tcp comment "WG-Panel HTTPS"`,
    `sudo ufw allow ${portMin}:${portMax}/udp comment "WG-Panel Blind UDP Relay"`,
    `sudo ufw reload`,
    ``,
    `# Atau iptables langsung:`,
    `sudo iptables -A INPUT -p tcp --dport ${httpsPort} -j ACCEPT`,
    `sudo iptables -A INPUT -p udp --dport ${portMin}:${portMax} -j ACCEPT`,
  ].join('\n');
}
