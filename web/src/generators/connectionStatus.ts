import type {
  DiagnosisCode,
  HubStatusResponse,
  NodeItem,
  RelayInfo,
  RelayStats,
  TunnelItem,
  VaultData,
} from '../types/vault';

export interface TunnelDiagnosisView {
  code: DiagnosisCode;
  badgeLabel: string;
  severity: 'ok' | 'warn' | 'error' | 'idle';
  headline: string;
  guidance: string[];
}

export interface NodeConnectionSummary {
  state: 'connected' | 'partial' | 'error' | 'offline' | 'unlinked';
  label: string;
  rttMs: number | null;
  jitterMs: number | null;
  lossPct: number | null;
  roamCount: number;
  totalRxBytes: number;
  totalTxBytes: number;
  lastSeen?: string;
  activeTunnels: number;
  totalTunnels: number;
  primaryTunnelId?: string;
}

export function formatRelativeTime(iso?: string): string {
  if (!iso) return 'belum ada';
  const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (sec < 5) return 'baru saja';
  if (sec < 60) return `${sec} dtk lalu`;
  if (sec < 3600) return `${Math.floor(sec / 60)} mnt lalu`;
  return `${Math.floor(sec / 3600)} jam lalu`;
}

export function formatRttMs(rttMs?: number): string | null {
  if (rttMs === undefined || rttMs === null || rttMs < 0) return null;
  return `${rttMs < 10 ? rttMs.toFixed(1) : Math.round(rttMs)} ms`;
}

export function evaluateTunnelDiagnosis(
  tun: TunnelItem,
  stats: RelayStats | undefined,
  nodeA?: NodeItem,
  nodeB?: NodeItem,
  enabledOverride?: boolean,
): TunnelDiagnosisView {
  const nameA = nodeA?.name ?? 'Sisi A';
  const nameB = nodeB?.name ?? 'Sisi B';
  const isEnabled = enabledOverride ?? tun.enabled;

  const code: DiagnosisCode = !isEnabled
    ? 'RELAY_DISABLED'
    : stats?.diagnosis ?? 'NO_TRAFFIC';

  const rttLabel = formatRttMs(stats?.handshakeRttMs);

  switch (code) {
    case 'CONNECTED_E2EE': {
      const guidance: string[] = [
        `Handshake WireGuard & lalu lintas terenkripsi aktif antara ${nameA} ↔ ${nameB}.`,
      ];
      if (nodeA?.platform === 'mikrotik_v7' || nodeB?.platform === 'mikrotik_v7') {
        guidance.push(
          `Jika ping ke IP Tunnel MikroTik (${nodeA?.tunnelIp ?? '10.100.0.1'}) gagal, pastikan rule firewall chain=input untuk interface WireGuard sudah dipasang.`,
        );
      }
      if (nodeA && nodeA.role === 'hub' && nodeA.lanSubnets.length === 0) {
        guidance.push(
          `Catatan: Subnet LAN pada ${nameA} masih kosong — jika ingin ping ke IP LAN kantor (mis. 192.168.x.x), isi LAN Subnets di menu Nodes lalu export ulang config.`,
        );
      }
      return {
        code,
        badgeLabel: rttLabel ? `TERHUBUNG · ${rttLabel}` : 'TERHUBUNG E2EE',
        severity: 'ok',
        headline: `Koneksi WireGuard E2EE aktif antara ${nameA} dan ${nameB}${rttLabel ? ` (Handshake RTT ${rttLabel})` : ''}.`,
        guidance,
      };
    }

    case 'HANDSHAKE_FAILED_KEY_MISMATCH':
      return {
        code,
        badgeLabel: 'HANDSHAKE GAGAL',
        severity: 'error',
        headline: `Kedua sisi (${nameA} & ${nameB}) sudah mencapai VPS, namun Handshake WireGuard ditolak!`,
        guidance: [
          `Paket UDP sudah menembus firewall VPS, tetapi kedua perangkat gagal menyelesaikan Noise Handshake (Type 1 terkirim tanpa balasan Type 2).`,
          `Periksa kembali Public Key, Private Key, dan PresharedKey (PSK) di ${nameA} dan ${nameB} — export ulang config dari panel ini.`,
          `Pastikan port endpoint tidak tertukar: ${nameA} harus mengarah ke VPS:${tun.portA}, dan ${nameB} harus mengarah ke VPS:${tun.portB}.`,
        ],
      };

    case 'WAITING_SIDE_B':
      return {
        code,
        badgeLabel: `MENUNGGU ${nameB.toUpperCase()}`,
        severity: 'warn',
        headline: `${nameA} sudah masuk ke VPS:${tun.portA}, menunggu paket dari ${nameB} pada VPS:${tun.portB}.`,
        guidance: [
          `Pastikan port UDP ${tun.portB} sudah dibuka di firewall VPS (UFW / Port Forwarding provider VPS).`,
          `Pastikan WireGuard pada ${nameB} sudah diaktifkan (Activate) dan menggunakan Endpoint <VPS>:${tun.portB} dengan PersistentKeepalive = ${tun.keepalive}s.`,
        ],
      };

    case 'WAITING_SIDE_A':
      return {
        code,
        badgeLabel: `MENUNGGU ${nameA.toUpperCase()}`,
        severity: 'warn',
        headline: `${nameB} sudah masuk ke VPS:${tun.portB}, menunggu paket dari ${nameA} pada VPS:${tun.portA}.`,
        guidance: [
          `Pastikan port UDP ${tun.portA} sudah dibuka di firewall VPS (UFW / Port Forwarding provider VPS).`,
          `Pastikan interface & peer WireGuard pada ${nameA} aktif dan mengarah ke Endpoint <VPS>:${tun.portA} dengan persistent-keepalive=${tun.keepalive}s.`,
        ],
      };

    case 'SOCKET_NOT_BOUND':
      return {
        code,
        badgeLabel: 'SOCKET VPS GAGAL',
        severity: 'error',
        headline: `Socket UDP ${tun.portA} / ${tun.portB} tidak aktif di VPS.`,
        guidance: [
          `Coba matikan lalu aktifkan kembali tunnel ini, atau cek apakah port ${tun.portA}/${tun.portB} bentrok dengan proses lain di VPS.`,
        ],
      };

    case 'RELAY_DISABLED':
      return {
        code,
        badgeLabel: 'NONAKTIF',
        severity: 'idle',
        headline: `Tunnel Blind UDP Relay dinonaktifkan.`,
        guidance: [`Aktifkan tombol "Aktif" pada tunnel ini untuk membuka kembali socket UDP ${tun.portA} ↔ ${tun.portB}.`],
      };

    case 'NO_TRAFFIC':
    default:
      return {
        code: 'NO_TRAFFIC',
        badgeLabel: 'BELUM ADA PAKET',
        severity: 'idle',
        headline: `VPS mendengarkan di UDP ${tun.portA} ↔ ${tun.portB}, namun belum ada paket WireGuard yang masuk dari kedua sisi.`,
        guidance: [
          `Pastikan firewall VPS (UFW dan tab Port Forwarding/Firewall panel provider VPS) mengizinkan UDP ${tun.portA} dan ${tun.portB}.`,
          `Pastikan field "IP Publik / Domain VPS" di menu Pengaturan sudah benar sebelum export config ke ${nameA} & ${nameB}.`,
          `Pastikan WireGuard sudah diaktifkan di kedua perangkat (MikroTik & Client).`,
        ],
      };
  }
}

export function evaluateNodeStatus(
  node: NodeItem,
  vault: VaultData,
  relays: RelayInfo[],
  hubStatus?: HubStatusResponse | null,
): NodeConnectionSummary {
  const attached = vault.tunnels.filter(
    (t) => t.nodeAId === node.id || t.nodeBId === node.id,
  );

  // In VPS Hub mode, read live peer status directly from wireguard-go Hub telemetry
  if (hubStatus?.architectureMode === 'vps_hub') {
    const peer = hubStatus.hub.peers.find((p) => p.publicKey === node.publicKey);
    if (!peer) {
      return {
        state: 'offline',
        label: 'BELUM SINKRON',
        rttMs: null,
        jitterMs: null,
        lossPct: null,
        roamCount: 0,
        totalRxBytes: 0,
        totalTxBytes: 0,
        activeTunnels: 0,
        totalTunnels: Math.max(attached.length, 1),
      };
    }
    return {
      state: peer.connected ? 'connected' : 'offline',
      label: peer.connected ? 'TERHUBUNG KE VPS HUB' : 'OFFLINE / IDLE',
      rttMs: null,
      jitterMs: null,
      lossPct: null,
      roamCount: 0,
      totalRxBytes: peer.rxBytes,
      totalTxBytes: peer.txBytes,
      lastSeen: peer.lastHandshakeAt,
      activeTunnels: peer.connected ? 1 : 0,
      totalTunnels: Math.max(attached.length, 1),
    };
  }

  if (attached.length === 0) {
    return {
      state: 'unlinked',
      label: 'Belum Ada Tunnel',
      rttMs: null,
      jitterMs: null,
      lossPct: null,
      roamCount: 0,
      totalRxBytes: 0,
      totalTxBytes: 0,
      activeTunnels: 0,
      totalTunnels: 0,
    };
  }

  const relayMap = new Map(relays.map((r) => [r.id, r]));
  let activeTunnels = 0;
  let partialTunnels = 0;
  let errorTunnels = 0;
  let bestRtt: number | null = null;
  let bestJitter: number | null = null;
  let worstLoss: number | null = null;
  let maxRoams = 0;
  let totalRx = 0;
  let totalTx = 0;
  let latestSeenTs = 0;
  let latestSeenIso: string | undefined;

  for (const tun of attached) {
    const rel = relayMap.get(tun.relayId);
    const stats = rel?.stats;
    const isA = tun.nodeAId === node.id;

    if (stats) {
      totalRx += isA ? stats.sideARxBytes : stats.sideBRxBytes;
      totalTx += isA ? stats.sideATxBytes : stats.sideBTxBytes;
      const seenIso = isA ? stats.sideALastSeen : stats.sideBLastSeen;
      if (seenIso) {
        const ts = new Date(seenIso).getTime();
        if (ts > latestSeenTs) {
          latestSeenTs = ts;
          latestSeenIso = seenIso;
        }
      }
      const sideRtt = isA ? stats.sideARttMs : stats.sideBRttMs;
      const sideJitter = isA ? stats.sideAJitterMs : stats.sideBJitterMs;
      const sideLoss = isA ? stats.sideALossPct : stats.sideBLossPct;
      const sideRoams = isA ? (stats.sideARoamCount ?? 0) : (stats.sideBRoamCount ?? 0);
      if (sideRoams > maxRoams) maxRoams = sideRoams;
      if (sideRtt !== undefined && sideRtt >= 0 && (bestRtt === null || sideRtt < bestRtt)) {
        bestRtt = sideRtt;
      }
      if (sideJitter !== undefined && sideJitter >= 0 && (bestJitter === null || sideJitter < bestJitter)) {
        bestJitter = sideJitter;
      }
      if (sideLoss !== undefined && sideLoss >= 0 && (worstLoss === null || sideLoss > worstLoss)) {
        worstLoss = sideLoss;
      }

      if (rel.enabled && tun.enabled) {
        if (stats.diagnosis === 'CONNECTED_E2EE') {
          activeTunnels++;
          if (bestRtt === null && stats.handshakeRttMs >= 0) {
            bestRtt = stats.handshakeRttMs;
          }
        } else if (stats.diagnosis === 'HANDSHAKE_FAILED_KEY_MISMATCH' || stats.diagnosis === 'SOCKET_NOT_BOUND') {
          errorTunnels++;
        } else if (
          (isA && stats.sideAConnected) ||
          (!isA && stats.sideBConnected) ||
          stats.sideAConnected ||
          stats.sideBConnected
        ) {
          partialTunnels++;
        }
      }
    }
  }

  const primaryTunnelId = attached[0].id;
  if (activeTunnels > 0) {
    const rttText = formatRttMs(bestRtt ?? undefined);
    return {
      state: 'connected',
      label: rttText ? `TERHUBUNG · ${rttText}` : 'TERHUBUNG',
      rttMs: bestRtt,
      jitterMs: bestJitter,
      lossPct: worstLoss,
      roamCount: maxRoams,
      totalRxBytes: totalRx,
      totalTxBytes: totalTx,
      lastSeen: latestSeenIso,
      activeTunnels,
      totalTunnels: attached.length,
      primaryTunnelId,
    };
  }
  if (errorTunnels > 0) {
    return {
      state: 'error',
      label: 'HANDSHAKE GAGAL',
      rttMs: bestRtt,
      jitterMs: bestJitter,
      lossPct: worstLoss,
      roamCount: maxRoams,
      totalRxBytes: totalRx,
      totalTxBytes: totalTx,
      lastSeen: latestSeenIso,
      activeTunnels: 0,
      totalTunnels: attached.length,
      primaryTunnelId,
    };
  }
  if (partialTunnels > 0) {
    return {
      state: 'partial',
      label: '1 SISI AKTIF',
      rttMs: bestRtt,
      jitterMs: bestJitter,
      lossPct: worstLoss,
      roamCount: maxRoams,
      totalRxBytes: totalRx,
      totalTxBytes: totalTx,
      lastSeen: latestSeenIso,
      activeTunnels: 0,
      totalTunnels: attached.length,
      primaryTunnelId,
    };
  }
  return {
    state: 'offline',
    label: 'OFFLINE / IDLE',
    rttMs: bestRtt,
    jitterMs: bestJitter,
    lossPct: worstLoss,
    roamCount: maxRoams,
    totalRxBytes: totalRx,
    totalTxBytes: totalTx,
    lastSeen: latestSeenIso,
    activeTunnels: 0,
    totalTunnels: attached.length,
    primaryTunnelId,
  };
}
