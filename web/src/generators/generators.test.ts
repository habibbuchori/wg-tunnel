import { describe, expect, it } from 'vitest';
import type { RelayInfo, RelayStats, VaultData } from '../types/vault';
import {
  generateMikroTikFullScript,
  generateMikroTikIncrementalPeerScript,
  generateMikroTikPeersSyncScript,
} from './mikrotik';
import { generateLinuxServerConf, generateWireGuardClientConf } from './wireguardConf';
import {
  allocateNextTunnelIp,
  computeRelayRates,
  formatBitrateOrBps,
  normalizeTargetCidr,
} from './networkUtils';
import { evaluateNodeStatus, evaluateTunnelDiagnosis } from './connectionStatus';

const sampleVault: VaultData = {
  schemaVersion: 1,
  settings: {
    vpsPublicHost: '203.0.113.10',
    vpnCidr: '10.100.0.0/24',
    defaultDns: '1.1.1.1',
    defaultKeepalive: 25,
  },
  nodes: [
    {
      id: 'hub-1',
      name: 'MikroTik-Pusat',
      role: 'hub',
      platform: 'mikrotik_v7',
      tunnelIp: '10.100.0.1',
      lanSubnets: ['192.168.1.0/24'],
      listenPort: 51820,
      publicKey: 'HUB_PUB_KEY_BASE64_AAAAAAAAAAAAAAAAAAAAAAA=',
      privateKey: 'HUB_PRIV_KEY_BASE64_BBBBBBBBBBBBBBBBBBBBBB=',
      storePrivateKey: true,
      notes: '',
      createdAt: '2026-01-01T00:00:00Z',
    },
    {
      id: 'branch-1',
      name: 'MikroTik-Cabang-SBY',
      role: 'branch',
      platform: 'mikrotik_v7',
      tunnelIp: '10.100.0.2',
      lanSubnets: ['192.168.10.0/24'],
      listenPort: 51820,
      publicKey: 'BR1_PUB_KEY_BASE64_CCCCCCCCCCCCCCCCCCCCCCC=',
      storePrivateKey: false,
      notes: '',
      createdAt: '2026-01-01T00:00:00Z',
    },
    {
      id: 'branch-2',
      name: 'MikroTik-Cabang-BDG',
      role: 'branch',
      platform: 'mikrotik_v7',
      tunnelIp: '10.100.0.3',
      lanSubnets: ['192.168.20.0/24'],
      listenPort: 51820,
      publicKey: 'BR2_PUB_KEY_BASE64_DDDDDDDDDDDDDDDDDDDDDDD=',
      privateKey: 'BR2_PRIV_KEY_BASE64_EEEEEEEEEEEEEEEEEEEEEE=',
      storePrivateKey: true,
      notes: '',
      createdAt: '2026-01-01T00:00:00Z',
    },
    {
      id: 'client-1',
      name: 'Laptop-Admin',
      role: 'client',
      platform: 'wg_client',
      tunnelIp: '10.100.0.10',
      lanSubnets: [],
      listenPort: 51820,
      publicKey: 'CL1_PUB_KEY_BASE64_FFFFFFFFFFFFFFFFFFFFFFF=',
      privateKey: 'CL1_PRIV_KEY_BASE64_GGGGGGGGGGGGGGGGGGGGGG=',
      storePrivateKey: true,
      notes: '',
      createdAt: '2026-01-01T00:00:00Z',
    },
  ],
  tunnels: [
    {
      id: 'tun-1',
      relayId: 'rel-1',
      nodeAId: 'hub-1',
      nodeBId: 'branch-1',
      portA: 40000,
      portB: 45000,
      presharedKey: 'PSK1_BASE64_111111111111111111111111111111=',
      allowALanToB: true,
      allowBLanToA: true,
      allowSpokeRoutingViaA: true,
      customAllowedAtoB: [],
      customAllowedBtoA: [],
      keepalive: 25,
      enabled: true,
      description: 'Pusat ke SBY',
      createdAt: '2026-01-01T00:00:00Z',
    },
    {
      id: 'tun-2',
      relayId: 'rel-2',
      nodeAId: 'hub-1',
      nodeBId: 'branch-2',
      portA: 40001,
      portB: 45001,
      presharedKey: 'PSK2_BASE64_222222222222222222222222222222=',
      allowALanToB: true,
      allowBLanToA: true,
      allowSpokeRoutingViaA: true,
      customAllowedAtoB: [],
      customAllowedBtoA: [],
      keepalive: 25,
      enabled: true,
      description: 'Pusat ke BDG',
      createdAt: '2026-01-01T00:00:00Z',
    },
    {
      id: 'tun-3',
      relayId: 'rel-3',
      nodeAId: 'hub-1',
      nodeBId: 'client-1',
      portA: 40002,
      portB: 45002,
      presharedKey: 'PSK3_BASE64_333333333333333333333333333333=',
      allowALanToB: true,
      allowBLanToA: false,
      allowSpokeRoutingViaA: false,
      customAllowedAtoB: [],
      customAllowedBtoA: [],
      keepalive: 25,
      enabled: true,
      description: 'Pusat ke Laptop Admin',
      createdAt: '2026-01-01T00:00:00Z',
    },
  ],
};

describe('Config Generators (MikroTik RouterOS v7 & WireGuard)', () => {
  it('generates idempotent full MikroTik RouterOS v7 script by default and plain mode when requested', () => {
    const script = generateMikroTikFullScript(sampleVault.nodes[0], sampleVault, {
      includeFirewall: true,
    });
    expect(script).toContain(':if ([:len [/interface/wireguard/find name="wg-pusat"]] = 0) do={');
    expect(script).toContain('/interface/wireguard/add name="wg-pusat"');
    expect(script).toContain('/interface/wireguard/set [/interface/wireguard/find name="wg-pusat"]');
    expect(script).toContain('private-key="HUB_PRIV_KEY_BASE64_BBBBBBBBBBBBBBBBBBBBBB="');
    expect(script).toContain('endpoint-address="203.0.113.10" endpoint-port=40000');
    expect(script).toContain('endpoint-address="203.0.113.10" endpoint-port=40001');
    expect(script).toContain('endpoint-address="203.0.113.10" endpoint-port=40002');
    expect(script).toContain('/interface/wireguard/peers/set [/interface/wireguard/peers/find interface="wg-pusat"');
    expect(script).toContain('/ip/route/add dst-address=192.168.10.0/24 gateway="wg-pusat"');
    expect(script).toContain('/ip/route/add dst-address=192.168.20.0/24 gateway="wg-pusat"');
    expect(script).toContain('/ip/firewall/filter/add chain=input in-interface="wg-pusat" action=accept');
    expect(script).toContain('/ip/firewall/filter/add chain=forward');

    const plain = generateMikroTikFullScript(sampleVault.nodes[0], sampleVault, {
      idempotent: false,
    });
    expect(plain).not.toContain(':if ([:len');
    expect(plain).toContain('/interface/wireguard/add name="wg-pusat"');

    const syncAll = generateMikroTikPeersSyncScript(sampleVault.nodes[0], sampleVault);
    expect(syncAll).not.toContain('/interface/wireguard/add');
    expect(syncAll).toContain('endpoint-port=40000');
    expect(syncAll).toContain('endpoint-port=40001');
    expect(syncAll).toContain('endpoint-port=40002');
  });

  it('propagates inter-spoke LAN routes for Cabang & uses placeholder when private key not stored', () => {
    const script = generateMikroTikFullScript(sampleVault.nodes[1], sampleVault);
    expect(script).toContain('private-key="<PASTE_YOUR_PRIVATE_KEY_HERE>"');
    expect(script).toContain('endpoint-address="203.0.113.10" endpoint-port=45000');
    // Must include Pusat LAN (192.168.1.0/24) AND other spoke BDG LAN (192.168.20.0/24)!
    expect(script).toContain('192.168.1.0/24');
    expect(script).toContain('192.168.20.0/24');
    expect(script).toContain('/ip/route/add dst-address=192.168.20.0/24 gateway="wg-cabang"');
  });

  it('generates incremental peer script for MikroTik Pusat', () => {
    const script = generateMikroTikIncrementalPeerScript(
      sampleVault.nodes[0],
      sampleVault.tunnels[0],
      sampleVault,
    );
    expect(script).not.toContain('/interface/wireguard/add');
    expect(script).toContain('/interface/wireguard/peers/add interface="wg-pusat"');
    expect(script).toContain('endpoint-port=40000');
    expect(script).toContain('/ip/route/add dst-address=192.168.10.0/24');
  });

  it('generates standard WireGuard client .conf with Port B', () => {
    const conf = generateWireGuardClientConf(sampleVault.nodes[3], sampleVault);
    expect(conf).toContain('PrivateKey = CL1_PRIV_KEY_BASE64_GGGGGGGGGGGGGGGGGGGGGG=');
    expect(conf).toContain('Address = 10.100.0.10/32');
    expect(conf).toContain('Endpoint = 203.0.113.10:45002');
    expect(conf).toContain('AllowedIPs = 10.100.0.1/32, 192.168.1.0/24');
    expect(conf).toContain('PersistentKeepalive = 25');
  });

  it('generates Linux server wg0.conf with forwarding rules', () => {
    const conf = generateLinuxServerConf(sampleVault.nodes[0], sampleVault, {
      enableForwarding: true,
      outInterface: 'ens3',
    });
    expect(conf).toContain('ListenPort = 51820');
    expect(conf).toContain('PostUp = sysctl -w net.ipv4.ip_forward=1');
    expect(conf).toContain('-o ens3 -j MASQUERADE');
    expect(conf).toContain('Endpoint = 203.0.113.10:40000');
  });

  it('allocates next free tunnel IP in CIDR without colliding', () => {
    const nextIp = allocateNextTunnelIp('10.100.0.0/24', sampleVault.nodes);
    expect(nextIp).toBe('10.100.0.4');
  });

  it('evaluates tunnel diagnosis and node live connection status accurately', () => {
    const baseStats: RelayStats = {
      listening: true,
      handshakeVerified: true,
      handshakeRttMs: 28.4,
      handshakeCount: 2,
      diagnosis: 'CONNECTED_E2EE',
      sideAConnected: true,
      sideALastSeen: new Date().toISOString(),
      sideARxBytes: 2048,
      sideATxBytes: 1024,
      sideAPackets: 10,
      sideAInitPackets: 2,
      sideARespPackets: 0,
      sideADataPackets: 8,
      sideADroppedPackets: 0,
      sideBConnected: true,
      sideBLastSeen: new Date().toISOString(),
      sideBRxBytes: 1024,
      sideBTxBytes: 2048,
      sideBPackets: 10,
      sideBInitPackets: 0,
      sideBRespPackets: 2,
      sideBDataPackets: 8,
      sideBDroppedPackets: 0,
    };

    const okDiag = evaluateTunnelDiagnosis(
      sampleVault.tunnels[0],
      baseStats,
      sampleVault.nodes[0],
      sampleVault.nodes[1],
    );
    expect(okDiag.severity).toBe('ok');
    expect(okDiag.badgeLabel).toContain('28 ms');

    const mismatchDiag = evaluateTunnelDiagnosis(
      sampleVault.tunnels[0],
      { ...baseStats, handshakeVerified: false, diagnosis: 'HANDSHAKE_FAILED_KEY_MISMATCH', handshakeRttMs: -1 },
      sampleVault.nodes[0],
      sampleVault.nodes[1],
    );
    expect(mismatchDiag.severity).toBe('error');
    expect(mismatchDiag.badgeLabel).toContain('HANDSHAKE GAGAL');

    const relays: RelayInfo[] = [
      { id: 'rel-1', portA: 40000, portB: 45000, enabled: true, maxBps: 0, createdAt: '', stats: baseStats },
    ];
    const nodeSummary = evaluateNodeStatus(sampleVault.nodes[1], sampleVault, relays);
    expect(nodeSummary.state).toBe('connected');
    expect(nodeSummary.rttMs).toBe(28.4);

    // Rate & delta calculation
    const prevMap = new Map<string, RelayInfo>([
      ['rel-1', { id: 'rel-1', portA: 40000, portB: 45000, enabled: true, maxBps: 0, createdAt: '', stats: baseStats }],
    ]);
    const nextRelays: RelayInfo[] = [
      {
        id: 'rel-1',
        portA: 40000,
        portB: 45000,
        enabled: true,
        maxBps: 0,
        createdAt: '',
        stats: {
          ...baseStats,
          sideARxBytes: baseStats.sideARxBytes + 4096,
          sideBRxBytes: baseStats.sideBRxBytes + 2048,
          sideAPackets: baseStats.sideAPackets + 4,
          sideBPackets: baseStats.sideBPackets + 2,
        },
      },
    ];
    const rates = computeRelayRates(prevMap, nextRelays, 2);
    expect(rates['rel-1'].aToBBps).toBe(2048);
    expect(rates['rel-1'].bToABps).toBe(1024);
    expect(rates['rel-1'].deltaPackets).toBe(6);
    expect(rates['rel-1'].flowingAtoB).toBe(true);
    expect(rates['rel-1'].flowingBtoA).toBe(true);
    expect(formatBitrateOrBps(3072)).toBe('3.00 KB/s');
    expect(formatBitrateOrBps(0)).toBe('0 B/s');
  });

  it('normalizes plain IPv4 targets and generates strict group Firewall ACL + Auto-NAT in exact reverse order', () => {
    expect(normalizeTargetCidr('192.168.0.111')).toBe('192.168.0.111/32');
    expect(normalizeTargetCidr('192.168.0.0/23')).toBe('192.168.0.0/23');
    expect(normalizeTargetCidr('999.1.1.1')).toBeNull();

    const groupedVault: VaultData = {
      ...sampleVault,
      groups: [
        {
          id: 'grp-erp',
          name: 'Staff ERP',
          hubNodeId: 'hub-1',
          hubAccessMode: 'specific_targets',
          allowedHubTargets: ['192.168.0.111/32'],
          allowMemberLan: false,
          allowInterMember: false,
          enforceFirewallAcl: true,
          enableNatToLan: true,
          description: 'Hanya akses server ERP 0.111',
          createdAt: '2026-01-01T00:00:00Z',
        },
      ],
      tunnels: [
        {
          ...sampleVault.tunnels[2], // hub-1 <-> client-1
          groupId: 'grp-erp',
        },
      ],
    };

    // Client config must receive ONLY Hub IP + whitelisted 192.168.0.111/32
    const clientConf = generateWireGuardClientConf(groupedVault.nodes[3], groupedVault);
    expect(clientConf).toContain('AllowedIPs = 10.100.0.1/32, 192.168.0.111/32');
    expect(clientConf).not.toContain('192.168.1.0/24');

    // Hub sync script must create address-lists, emit drop-others BEFORE allow (so place-before=0 puts allow ABOVE drop!), and emit NAT masquerade
    const hubSync = generateMikroTikPeersSyncScript(groupedVault.nodes[0], groupedVault);
    expect(hubSync).toContain('/ip/firewall/address-list/add list="WGP-MEM-STAFF-ERP" address=10.100.0.10/32');
    expect(hubSync).toContain('/ip/firewall/address-list/add list="WGP-DST-STAFF-ERP" address=192.168.0.111/32');
    expect(hubSync).toContain('action=masquerade comment="WGP-ACL:wg-pusat nat Staff ERP"');

    const dropPos = hubSync.indexOf('action=drop comment="WGP-ACL:wg-pusat drop-others"');
    const allowPos = hubSync.indexOf('src-address-list="WGP-MEM-STAFF-ERP" dst-address-list="WGP-DST-STAFF-ERP" action=accept');
    const inputPos = hubSync.indexOf('chain=input in-interface="wg-pusat" action=accept');
    expect(dropPos).toBeGreaterThan(-1);
    expect(allowPos).toBeGreaterThan(dropPos);
    expect(inputPos).toBeGreaterThan(allowPos);
  });
});
