import { describe, expect, it } from 'vitest';
import type { MonitoringHealthResponse, RelayInfo, RelayStats, VaultData } from '../types/vault';
import {
  buildMikroTikSyncPayload,
  generateMikroTikFullScript,
  generateMikroTikIncrementalPeerScript,
  generateMikroTikPeersSyncScript,
} from './mikrotik';
import { generateLinuxServerConf, generateWireGuardClientConf } from './wireguardConf';
import {
  allocateNextTunnelIp,
  buildVpsHubSyncPayload,
  computeNodePeerLinks,
  computeRelayRates,
  detectAllowedIpConflicts,
  formatBitrateOrBps,
  normalizeTargetCidr,
} from './networkUtils';
import { evaluateNodeStatus, evaluateTunnelDiagnosis } from './connectionStatus';
import {
  aggregateMonitoringReport,
  computeNodeQualityScore,
  intersectOutageIntervals,
} from './nodeMonitoring';
import {
  collectVpnFilterCidrs,
  getServicePortLabel,
  resolveIpOwner,
  summarizeTopTalkers,
} from './trafficFlows';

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

  it('isolates Multi-Hub groups (Kantor + Rumah) in 1 vault and detects duplicate AllowedIPs conflicts', () => {
    const multiHubVault: VaultData = {
      schemaVersion: 1,
      settings: {
        vpsPublicHost: '203.0.113.10',
        vpnCidr: '10.100.0.0/24',
        defaultDns: '',
        defaultKeepalive: 25,
      },
      nodes: [
        {
          id: 'hub-kantor',
          name: 'mikrotik-pusat',
          role: 'hub',
          platform: 'mikrotik_v7',
          tunnelIp: '10.100.0.1',
          lanSubnets: ['192.168.0.0/23'],
          listenPort: 51820,
          publicKey: 'KANTOR_HUB_PUB_KEY_AAAAAAAAAAAAAAAAAAAAAAAA=',
          privateKey: 'KANTOR_HUB_PRIV_KEY_BBBBBBBBBBBBBBBBBBBBBBB=',
          storePrivateKey: true,
          notes: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'hub-rumah',
          name: 'mikrotik-rumah',
          role: 'hub',
          platform: 'mikrotik_v7',
          tunnelIp: '10.100.0.10',
          lanSubnets: ['192.168.10.0/24'],
          listenPort: 51820,
          publicKey: 'RUMAH_HUB_PUB_KEY_AAAAAAAAAAAAAAAAAAAAAAAAA=',
          privateKey: 'RUMAH_HUB_PRIV_KEY_BBBBBBBBBBBBBBBBBBBBBBBB=',
          storePrivateKey: true,
          notes: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'branch-a',
          name: 'mikrotik-cabang-a',
          role: 'branch',
          platform: 'mikrotik_v7',
          tunnelIp: '10.100.0.3',
          lanSubnets: ['192.168.20.0/24'],
          listenPort: 51820,
          publicKey: 'CABANG_A_PUB_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAA=',
          privateKey: 'CABANG_A_PRIV_KEY_BBBBBBBBBBBBBBBBBBBBBBBBB=',
          storePrivateKey: true,
          notes: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'hp-habib',
          name: 'HP-Habib',
          role: 'client',
          platform: 'wg_client',
          tunnelIp: '10.100.0.2',
          lanSubnets: [],
          listenPort: 51820,
          publicKey: 'HP_HABIB_PUB_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAA=',
          privateKey: 'HP_HABIB_PRIV_KEY_BBBBBBBBBBBBBBBBBBBBBBBBB=',
          storePrivateKey: true,
          notes: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
      ],
      groups: [
        {
          id: 'grp-kantor-cabang',
          name: 'Kantor-Cabang',
          hubNodeId: 'hub-kantor',
          hubAccessMode: 'all_hub_lan',
          allowedHubTargets: [],
          allowMemberLan: true,
          allowInterMember: true,
          enforceFirewallAcl: true,
          enableNatToLan: false,
          description: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'grp-kantor-users',
          name: 'Kantor-Users',
          hubNodeId: 'hub-kantor',
          hubAccessMode: 'specific_targets',
          allowedHubTargets: ['192.168.0.111/32'],
          allowMemberLan: false,
          allowInterMember: false,
          enforceFirewallAcl: true,
          enableNatToLan: true,
          description: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'grp-akses-rumah',
          name: 'Akses-Rumah',
          hubNodeId: 'hub-rumah',
          hubAccessMode: 'all_hub_lan',
          allowedHubTargets: [],
          allowMemberLan: false,
          allowInterMember: false,
          enforceFirewallAcl: true,
          enableNatToLan: true,
          description: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
      ],
      tunnels: [
        {
          id: 'tun-kantor-cabang',
          relayId: 'rel-kc',
          groupId: 'grp-kantor-cabang',
          nodeAId: 'hub-kantor',
          nodeBId: 'branch-a',
          portA: 40000,
          portB: 45000,
          presharedKey: 'PSK_KC_111111111111111111111111111111111111=',
          allowALanToB: true,
          allowBLanToA: true,
          allowSpokeRoutingViaA: true,
          customAllowedAtoB: [],
          customAllowedBtoA: [],
          keepalive: 25,
          enabled: true,
          description: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'tun-kantor-hp',
          relayId: 'rel-khp',
          groupId: 'grp-kantor-users',
          nodeAId: 'hub-kantor',
          nodeBId: 'hp-habib',
          portA: 40001,
          portB: 45001,
          presharedKey: 'PSK_KH_222222222222222222222222222222222222=',
          allowALanToB: false,
          allowBLanToA: false,
          allowSpokeRoutingViaA: false,
          customAllowedAtoB: [],
          customAllowedBtoA: [],
          keepalive: 25,
          enabled: true,
          description: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'tun-rumah-hp',
          relayId: 'rel-rhp',
          groupId: 'grp-akses-rumah',
          nodeAId: 'hub-rumah',
          nodeBId: 'hp-habib',
          portA: 40002,
          portB: 45002,
          presharedKey: 'PSK_RH_333333333333333333333333333333333333=',
          allowALanToB: true,
          allowBLanToA: false,
          allowSpokeRoutingViaA: false,
          customAllowedAtoB: [],
          customAllowedBtoA: [],
          keepalive: 25,
          enabled: true,
          description: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
      ],
    };

    const hpNode = multiHubVault.nodes[3];
    const hpConf = generateWireGuardClientConf(hpNode, multiHubVault);
    expect(hpConf).toContain('Endpoint = 203.0.113.10:45001');
    expect(hpConf).toContain('AllowedIPs = 10.100.0.1/32, 192.168.0.111/32');
    expect(hpConf).toContain('Endpoint = 203.0.113.10:45002');
    expect(hpConf).toContain('AllowedIPs = 10.100.0.10/32, 192.168.10.0/24');
    expect(detectAllowedIpConflicts(computeNodePeerLinks(hpNode, multiHubVault))).toEqual([]);

    const kantorSync = generateMikroTikPeersSyncScript(multiHubVault.nodes[0], multiHubVault);
    expect(kantorSync).toContain('list="WGP-MEM-KANTOR-CABANG"');
    expect(kantorSync).toContain('list="WGP-MEM-KANTOR-USERS"');
    expect(kantorSync).not.toContain('WGP-MEM-AKSES-RUMAH');
    expect(kantorSync).not.toContain('192.168.10.0/24');

    const rumahSync = generateMikroTikPeersSyncScript(multiHubVault.nodes[1], multiHubVault);
    expect(rumahSync).toContain('list="WGP-MEM-AKSES-RUMAH"');
    expect(rumahSync).toContain('192.168.10.0/24');
    expect(rumahSync).not.toContain('WGP-MEM-KANTOR-CABANG');
    expect(rumahSync).not.toContain('WGP-MEM-KANTOR-USERS');
    expect(rumahSync).not.toContain('192.168.0.111/32');

    // Overlapping identical LAN subnet across both Hubs triggers conflict warning on client
    const overlapVault: VaultData = {
      ...multiHubVault,
      nodes: multiHubVault.nodes.map((n) =>
        n.id === 'hub-kantor' || n.id === 'hub-rumah'
          ? { ...n, lanSubnets: ['192.168.1.0/24'] }
          : n,
      ),
      groups: (multiHubVault.groups ?? []).map((g) =>
        g.id === 'grp-kantor-users'
          ? { ...g, hubAccessMode: 'all_hub_lan', allowedHubTargets: [] }
          : g,
      ),
    };
    const conflicts = detectAllowedIpConflicts(computeNodePeerLinks(overlapVault.nodes[3], overlapVault));
    expect(conflicts).toEqual([
      { cidr: '192.168.1.0/24', peerNames: ['mikrotik-pusat', 'mikrotik-rumah'] },
    ]);
  });

  it('aggregates per-node monitoring quality scores, intersects multi-tunnel Hub outages, and ranks unstable nodes', () => {
    // 1. Outage interval intersection for a multi-tunnel Hub
    const nowTs = 1_766_400_000;
    const intersected = intersectOutageIntervals(
      [
        [{ id: 1, relayId: 'r1', side: 'A', startedAt: nowTs - 1000, endedAt: nowTs - 700, durationSec: 300 }],
        [{ id: 2, relayId: 'r2', side: 'A', startedAt: nowTs - 990, endedAt: nowTs - 710, durationSec: 280 }],
      ],
      nowTs,
    );
    expect(intersected).toHaveLength(1);
    expect(intersected[0].startedAt).toBe(nowTs - 990);
    expect(intersected[0].endedAt).toBe(nowTs - 710);
    expect(intersected[0].durationSec).toBe(280);

    // If one Hub side is healthy (0 outages), Hub itself has 0 outages
    const hubStillUp = intersectOutageIntervals(
      [
        [{ id: 1, relayId: 'r1', side: 'A', startedAt: nowTs - 500, endedAt: 0, durationSec: 500 }],
        [],
      ],
      nowTs,
    );
    expect(hubStillUp).toHaveLength(0);

    // 2. Quality score tiers
    const excellent = computeNodeQualityScore({
      uptimePct: 100,
      outageCount: 0,
      lossPct: 0,
      avgRttMs: 12,
      avgJitterMs: 1.5,
    });
    expect(excellent.grade).toBe('excellent');
    expect(excellent.score).toBe(100);

    const poor = computeNodeQualityScore({
      uptimePct: 72,
      outageCount: 5,
      lossPct: 4.5,
      avgRttMs: 160,
      avgJitterMs: 25,
    });
    expect(poor.grade).toBe('poor');
    expect(poor.score).not.toBeNull();
    expect(poor.score!).toBeLessThan(50);

    const unknown = computeNodeQualityScore({
      uptimePct: null,
      outageCount: 0,
      lossPct: null,
      avgRttMs: null,
      avgJitterMs: null,
    });
    expect(unknown.grade).toBe('unknown');
    expect(unknown.score).toBeNull();

    // 3. Full Zero-Knowledge report aggregation onto sampleVault
    const sinceTs = nowTs - 3600;
    const mockReport: MonitoringHealthResponse = {
      range: '1h',
      sinceTs,
      nowTs,
      bucketSec: 300,
      onlineThresholdSec: 90,
      sides: [
        {
          relayId: 'rel-1',
          side: 'A',
          enabled: true,
          online: true,
          everSeen: true,
          lastSeen: new Date(nowTs * 1000).toISOString(),
          currentRttMs: 8.5,
          currentJitterMs: 0.8,
          currentLossPct: 0,
          uptimePct: 100,
          samplesTotal: 40,
          samplesOnline: 40,
          avgRttMs: 8.5,
          minRttMs: 7.2,
          maxRttMs: 10.1,
          avgJitterMs: 0.8,
          lossPct: 0,
          rxDataPkts: 500,
          lostPkts: 0,
          roamCount: 0,
          rxBytes: 100000,
          txBytes: 100000,
          outageCount: 0,
          totalDowntimeSec: 0,
          longestOutageSec: 0,
          lastDownAt: 0,
          ongoingOutageSec: 0,
          buckets: [
            {
              bucketTs: sinceTs,
              samplesTotal: 20,
              samplesOnline: 20,
              avgRttMs: 8.5,
              minRttMs: 7.2,
              maxRttMs: 10.1,
              avgJitterMs: 0.8,
              lossPct: 0,
              rxDataPkts: 500,
              lostPkts: 0,
              roamCount: 0,
              rxBytes: 100000,
              txBytes: 100000,
            },
          ],
        },
        {
          relayId: 'rel-1',
          side: 'B',
          enabled: true,
          online: false,
          everSeen: true,
          lastSeen: new Date((nowTs - 300) * 1000).toISOString(),
          currentRttMs: 65,
          currentJitterMs: 14,
          currentLossPct: 3.5,
          uptimePct: 75,
          samplesTotal: 40,
          samplesOnline: 30,
          avgRttMs: 65,
          minRttMs: 40,
          maxRttMs: 120,
          avgJitterMs: 14,
          lossPct: 3.5,
          rxDataPkts: 270,
          lostPkts: 10,
          roamCount: 4,
          rxBytes: 40000,
          txBytes: 40000,
          outageCount: 3,
          totalDowntimeSec: 900,
          longestOutageSec: 400,
          lastDownAt: nowTs - 210,
          ongoingOutageSec: 210,
          buckets: [
            {
              bucketTs: sinceTs,
              samplesTotal: 20,
              samplesOnline: 10,
              avgRttMs: 65,
              minRttMs: 40,
              maxRttMs: 120,
              avgJitterMs: 14,
              lossPct: 3.5,
              rxDataPkts: 270,
              lostPkts: 10,
              roamCount: 4,
              rxBytes: 40000,
              txBytes: 40000,
            },
          ],
        },
      ],
      outages: [
        { id: 10, relayId: 'rel-1', side: 'B', startedAt: nowTs - 210, endedAt: 0, durationSec: 210 },
        { id: 9, relayId: 'rel-1', side: 'B', startedAt: nowTs - 1200, endedAt: nowTs - 800, durationSec: 400 },
        { id: 8, relayId: 'rel-1', side: 'B', startedAt: nowTs - 2400, endedAt: nowTs - 2110, durationSec: 290 },
      ],
    };

    const agg = aggregateMonitoringReport(sampleVault, mockReport);
    expect(agg.summary.onlineCount).toBe(1); // MikroTik-Pusat online
    expect(agg.summary.offlineCount).toBe(1); // Cabang-SBY offline
    expect(agg.summary.totalOutages).toBe(3);
    expect(agg.summary.worstNode?.node.id).toBe('branch-1');

    const sby = agg.nodes.find((n) => n.node.id === 'branch-1')!;
    expect(sby.state).toBe('offline');
    expect(sby.outageCount).toBe(3);
    expect(sby.ongoingOutageSec).toBe(210);
    expect(sby.roamCount).toBe(4);
    expect(sby.quality.grade).toBe('poor');
  });

  it('builds structured MikroTik REST push payloads and single-peer VPS Hub configs', () => {
    const hubVault: VaultData = {
      ...sampleVault,
      settings: {
        ...sampleVault.settings,
        hub: {
          publicKey: 'VPS_HUB_PUB_KEY_BASE64_AAAAAAAAAAAAAAAAAAAA=',
          listenPort: 40000,
          hubIp: '10.100.0.254',
        },
      },
      groups: [
        {
          id: 'grp-erp',
          name: 'ERP Users',
          hubNodeId: 'hub-1',
          hubAccessMode: 'specific_targets',
          allowedHubTargets: ['192.168.0.111/32'],
          allowMemberLan: false,
          allowInterMember: false,
          enforceFirewallAcl: true,
          enableNatToLan: true,
          description: '',
          createdAt: '2026-01-01T00:00:00Z',
        },
      ],
      tunnels: [
        sampleVault.tunnels[0],
        { ...sampleVault.tunnels[2], groupId: 'grp-erp' },
      ],
    };

    // 1. Opsi 1: MikroTik REST sync payload in zero_knowledge mode carries exact peers, routes & top-to-bottom ACL
    const pushPayload = buildMikroTikSyncPayload(
      hubVault.nodes[0],
      hubVault,
      { url: 'http://192.168.0.1', username: 'admin', password: 'pw', insecureTls: true },
      { interfaceName: 'wg-pusat', includeFirewall: true, syncMode: 'sync', mode: 'zero_knowledge' },
    );
    expect(pushPayload.peers).toHaveLength(2);
    expect(pushPayload.acl?.tag).toBe('WGP-ACL:wg-pusat');
    const lastFilter = pushPayload.acl!.filterRules[pushPayload.acl!.filterRules.length - 1];
    expect(lastFilter.action).toBe('drop');
    expect(pushPayload.acl!.natRules.some((n) => n.comment.includes('ERP Users'))).toBe(true);

    // 2. VPS Hub mode: MikroTik Pusat gets ONLY 1 peer (VPS Hub) covering 10.100.0.0/24 + branch LAN
    const hubLinks = computeNodePeerLinks(hubVault.nodes[0], hubVault, 'vps_hub');
    expect(hubLinks).toHaveLength(1);
    expect(hubLinks[0].remoteNode.publicKey).toBe('VPS_HUB_PUB_KEY_BASE64_AAAAAAAAAAAAAAAAAAAA=');
    expect(hubLinks[0].localVpsPort).toBe(40000);
    expect(hubLinks[0].allowedIps).toContain('10.100.0.0/24');
    expect(hubLinks[0].allowedIps).toContain('192.168.10.0/24');

    // Client in VPS Hub mode gets 1 peer (VPS Hub) with only allowed ERP IP + Hub IP
    const clientConf = generateWireGuardClientConf(hubVault.nodes[3], hubVault, 'vps_hub');
    expect(clientConf).toContain('PublicKey = VPS_HUB_PUB_KEY_BASE64_AAAAAAAAAAAAAAAAAAAA=');
    expect(clientConf).toContain('Endpoint = 203.0.113.10:40000');
    expect(clientConf).toContain('192.168.0.111/32');
    expect(clientConf).not.toContain('192.168.1.0/24');

    // 3. VPS Hub sync payload compiles all peers + target routes on Hub + strict ACL rules
    const syncPayload = buildVpsHubSyncPayload(hubVault);
    expect(syncPayload.enforceAcl).toBe(true);
    const hubPeer = syncPayload.peers.find((p) => p.nodeId === 'hub-1')!;
    expect(hubPeer.allowedIps).toContain('192.168.1.0/24');
    expect(hubPeer.allowedIps).toContain('192.168.0.111/32');
    expect(
      syncPayload.aclRules.some(
        (r) => r.srcCidrs.includes('10.100.0.10/32') && r.dstCidrs.includes('192.168.0.111/32'),
      ),
    ).toBe(true);
  });

  it('labels flow IPs with longest-prefix match, maps service ports, and summarizes top talkers', () => {
    const ownerVault: VaultData = {
      ...sampleVault,
      settings: {
        ...sampleVault.settings,
        hub: { publicKey: 'K', listenPort: 40000, hubIp: '10.100.0.254' },
      },
      nodes: [
        { ...sampleVault.nodes[0], lanSubnets: ['192.168.0.0/16'] }, // broader /16
        { ...sampleVault.nodes[1], lanSubnets: ['192.168.10.0/24'] }, // more specific /24
        sampleVault.nodes[3],
      ],
    };

    expect(resolveIpOwner('10.100.0.254', ownerVault).kind).toBe('hub');
    expect(resolveIpOwner('10.100.0.10', ownerVault).label).toBe('Laptop-Admin');
    expect(resolveIpOwner('192.168.10.25', ownerVault).label).toBe('LAN MikroTik-Cabang-SBY');
    expect(resolveIpOwner('192.168.50.9', ownerVault).label).toBe('LAN MikroTik-Pusat');
    expect(resolveIpOwner('8.8.8.8', ownerVault).kind).toBe('external');

    expect(getServicePortLabel('tcp', 443)).toBe('HTTPS');
    expect(getServicePortLabel('tcp', 8291)).toBe('Winbox');
    expect(getServicePortLabel('icmp', 0)).toBe('ICMP Ping');

    const cidrs = collectVpnFilterCidrs(ownerVault);
    expect(cidrs).toContain('10.100.0.0/24');
    expect(cidrs).toContain('192.168.10.0/24');
    expect(cidrs).not.toContain('192.168.0.0/16');

    const talkers = summarizeTopTalkers([
      { srcIp: '192.168.10.25', dstIp: '192.168.0.111', protocol: 'tcp', dstPort: 443, totalBytes: 8000 },
      { srcIp: '192.168.10.25', dstIp: '192.168.0.111', protocol: 'tcp', dstPort: 80, totalBytes: 1000 },
      { srcIp: '10.100.0.10', dstIp: '192.168.0.111', protocol: 'tcp', dstPort: 443, totalBytes: 2500 },
    ]);
    expect(talkers.topSource?.ip).toBe('192.168.10.25');
    expect(talkers.topSource?.totalBytes).toBe(9000);
    expect(talkers.topDest?.endpoint).toBe('192.168.0.111:443');
    expect(talkers.topDest?.totalBytes).toBe(10500);
  });
});
