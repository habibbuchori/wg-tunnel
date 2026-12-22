import type {
  HealthBucketPoint,
  MonitoringHealthResponse,
  NodeItem,
  NodeRole,
  RelayOutageEvent,
  RelaySideHealth,
  TunnelItem,
  VaultData,
} from '../types/vault';

export type QualityGrade = 'excellent' | 'good' | 'fair' | 'poor' | 'unknown';

export interface NodeQualityScore {
  score: number | null;
  grade: QualityGrade;
  label: string;
  reasons: string[];
}

export interface NodeTimelineSlot {
  startTs: number;
  endTs: number;
  status: 'up' | 'degraded' | 'down' | 'nodata';
  uptimePct: number | null;
  avgRttMs: number | null;
  maxRttMs: number | null;
  avgJitterMs: number | null;
  lossPct: number | null;
  rxDataPkts: number;
  lostPkts: number;
  roamCount: number;
}

export interface NodeOutageRecord {
  key: string;
  nodeId: string;
  nodeName: string;
  nodeRole: NodeRole;
  startedAt: number;
  endedAt: number;
  durationSec: number;
  ongoing: boolean;
  linkLabel: string;
}

export interface NodeLinkHealth {
  tunnel: TunnelItem;
  relayId: string;
  side: 'A' | 'B';
  port: number;
  peerName: string;
  enabled: boolean;
  online: boolean;
  everSeen: boolean;
  lastSeen?: string;
  currentRttMs: number | null;
  currentJitterMs: number | null;
  currentLossPct: number | null;
  uptimePct: number | null;
  outageCount: number;
  roamCount: number;
}

export interface NodeHealthSummary {
  node: NodeItem;
  state: 'online' | 'offline' | 'unobserved' | 'unlinked';
  everSeen: boolean;
  lastSeen?: string;
  uptimePct: number | null;
  avgRttMs: number | null;
  minRttMs: number | null;
  maxRttMs: number | null;
  currentRttMs: number | null;
  avgJitterMs: number | null;
  lossPct: number | null;
  currentLossPct: number | null;
  rxDataPkts: number;
  lostPkts: number;
  roamCount: number;
  outageCount: number;
  totalDowntimeSec: number;
  longestOutageSec: number;
  lastDownAt: number | null;
  ongoingOutageSec: number;
  quality: NodeQualityScore;
  timeline: NodeTimelineSlot[];
  outages: NodeOutageRecord[];
  links: NodeLinkHealth[];
}

export interface MonitoringDashboardAggregate {
  nodes: NodeHealthSummary[];
  allOutages: NodeOutageRecord[];
  summary: {
    onlineCount: number;
    offlineCount: number;
    observedCount: number;
    totalNodes: number;
    avgUptimePct: number | null;
    totalOutages: number;
    worstNode: NodeHealthSummary | null;
    avgRttMs: number | null;
    avgLossPct: number | null;
  };
}

export interface MergedInterval {
  startedAt: number;
  endedAt: number; // 0 = ongoing
  durationSec: number;
  ongoing: boolean;
}

function round1(v: number): number {
  return Math.round(v * 10) / 10;
}

function round2(v: number): number {
  return Math.round(v * 100) / 100;
}

export function formatDurationCompact(sec: number): string {
  if (!sec || sec <= 0) return '0 dtk';
  const s = Math.floor(sec);
  if (s < 60) return `${s} dtk`;
  const mins = Math.floor(s / 60);
  const remS = s % 60;
  if (mins < 60) {
    return remS > 0 ? `${mins}m ${remS}d` : `${mins}m`;
  }
  const hours = Math.floor(mins / 60);
  const remM = mins % 60;
  if (hours < 24) {
    return remM > 0 ? `${hours}j ${remM}m` : `${hours}j`;
  }
  const days = Math.floor(hours / 24);
  const remH = hours % 24;
  return remH > 0 ? `${days}h ${remH}j` : `${days}h`;
}

export function formatLossPct(pct: number | null | undefined): string {
  if (pct === null || pct === undefined || pct < 0) return '—';
  if (pct === 0) return '0%';
  if (pct < 0.1) return '<0.1%';
  return `${pct < 10 ? pct.toFixed(1) : Math.round(pct)}%`;
}

function normalizeAndMergeIntervals(
  events: RelayOutageEvent[],
  nowTs: number,
): Array<{ start: number; end: number; ongoing: boolean }> {
  if (events.length === 0) return [];
  const raw = events
    .map((ev) => {
      const ongoing = ev.endedAt === 0;
      const end = ongoing ? nowTs : ev.endedAt;
      return { start: ev.startedAt, end: Math.max(ev.startedAt + 1, end), ongoing };
    })
    .sort((a, b) => a.start - b.start);

  const merged: Array<{ start: number; end: number; ongoing: boolean }> = [raw[0]];
  for (let i = 1; i < raw.length; i++) {
    const prev = merged[merged.length - 1];
    const cur = raw[i];
    if (cur.start <= prev.end) {
      if (cur.end > prev.end) {
        prev.end = cur.end;
      }
      prev.ongoing = prev.ongoing || cur.ongoing;
    } else {
      merged.push({ ...cur });
    }
  }
  return merged;
}

/**
 * Computes exact interval intersection across multiple tunnel sides belonging to the
 * same node (e.g. a Hub connected to several branches). A Hub outage is recorded only
 * when ALL of its observed sides were simultaneously offline to the VPS.
 */
export function intersectOutageIntervals(
  perSideOutages: RelayOutageEvent[][],
  nowTs: number,
): MergedInterval[] {
  if (perSideOutages.length === 0) return [];
  if (perSideOutages.length === 1) {
    return normalizeAndMergeIntervals(perSideOutages[0], nowTs)
      .map((iv) => ({
        startedAt: iv.start,
        endedAt: iv.ongoing ? 0 : iv.end,
        durationSec: Math.max(1, iv.end - iv.start),
        ongoing: iv.ongoing,
      }))
      .sort((a, b) => b.startedAt - a.startedAt);
  }

  let acc = normalizeAndMergeIntervals(perSideOutages[0], nowTs);
  if (acc.length === 0) return [];

  for (let s = 1; s < perSideOutages.length; s++) {
    const nextSide = normalizeAndMergeIntervals(perSideOutages[s], nowTs);
    if (nextSide.length === 0) return [];

    const intersected: Array<{ start: number; end: number; ongoing: boolean }> = [];
    let i = 0;
    let j = 0;
    while (i < acc.length && j < nextSide.length) {
      const a = acc[i];
      const b = nextSide[j];
      const start = Math.max(a.start, b.start);
      const end = Math.min(a.end, b.end);
      if (end > start) {
        intersected.push({
          start,
          end,
          ongoing: a.ongoing && b.ongoing && end === nowTs,
        });
      }
      if (a.end < b.end) {
        i++;
      } else {
        j++;
      }
    }
    acc = intersected;
    if (acc.length === 0) return [];
  }

  return acc
    .map((iv) => ({
      startedAt: iv.start,
      endedAt: iv.ongoing ? 0 : iv.end,
      durationSec: Math.max(1, iv.end - iv.start),
      ongoing: iv.ongoing,
    }))
    .sort((a, b) => b.startedAt - a.startedAt);
}

/**
 * Transparent 0-100 node network quality score toward VPS based on uptime,
 * outage frequency, uplink packet loss, RTT, and jitter.
 */
export function computeNodeQualityScore(input: {
  uptimePct: number | null;
  outageCount: number;
  lossPct: number | null;
  avgRttMs: number | null;
  avgJitterMs: number | null;
}): NodeQualityScore {
  const { uptimePct, outageCount, lossPct, avgRttMs, avgJitterMs } = input;
  if (uptimePct === null) {
    return {
      score: null,
      grade: 'unknown',
      label: 'Belum Terukur',
      reasons: ['Node belum pernah mengirim paket ke VPS pada rentang waktu ini.'],
    };
  }

  let score = 100;
  const reasons: string[] = [];

  const uptimePenalty = Math.min(55, Math.max(0, 100 - uptimePct) * 1.5);
  score -= uptimePenalty;
  if (uptimePct < 99) {
    reasons.push(`Uptime ${uptimePct.toFixed(1)}%`);
  }

  const outagePenalty = Math.min(25, Math.max(0, outageCount) * 4);
  score -= outagePenalty;
  if (outageCount > 0) {
    reasons.push(`Tercatat ${outageCount}x down`);
  }

  if (lossPct !== null && lossPct > 0) {
    const lossPenalty = Math.min(30, lossPct * 5);
    score -= lossPenalty;
    if (lossPct >= 0.5) {
      reasons.push(`Packet loss ${formatLossPct(lossPct)}`);
    }
  }

  if (avgRttMs !== null && avgRttMs > 40) {
    const rttPenalty = Math.min(20, (avgRttMs - 40) / 10);
    score -= rttPenalty;
    if (avgRttMs >= 80) {
      reasons.push(`Latensi ke VPS tinggi (${Math.round(avgRttMs)} ms)`);
    }
  }

  if (avgJitterMs !== null && avgJitterMs > 10) {
    const jitterPenalty = Math.min(10, (avgJitterMs - 10) / 5);
    score -= jitterPenalty;
    if (avgJitterMs >= 15) {
      reasons.push(`Jitter fluktuatif (±${avgJitterMs.toFixed(1)} ms)`);
    }
  }

  const finalScore = Math.max(0, Math.min(100, Math.round(score)));

  if (finalScore >= 90) {
    return {
      score: finalScore,
      grade: 'excellent',
      label: 'Sangat Baik',
      reasons: reasons.length > 0 ? reasons : ['Koneksi ke VPS sangat stabil tanpa gangguan berarti.'],
    };
  }
  if (finalScore >= 75) {
    return {
      score: finalScore,
      grade: 'good',
      label: 'Baik',
      reasons: reasons.length > 0 ? reasons : ['Koneksi ke VPS stabil dengan variasi ringan.'],
    };
  }
  if (finalScore >= 50) {
    return {
      score: finalScore,
      grade: 'fair',
      label: 'Kurang Stabil',
      reasons: reasons.length > 0 ? reasons : ['Terdeteksi gangguan konektivitas atau latensi tinggi.'],
    };
  }
  return {
    score: finalScore,
    grade: 'poor',
    label: 'Sering Down / Buruk',
    reasons: reasons.length > 0 ? reasons : ['Sering terputus atau packet loss tinggi ke VPS.'],
  };
}

function buildAlignedTimeline(
  observedSides: RelaySideHealth[],
  sinceTs: number,
  nowTs: number,
  bucketSec: number,
): NodeTimelineSlot[] {
  const safeStep = Math.max(60, bucketSec);
  const startSlot = Math.floor(sinceTs / safeStep) * safeStep;
  const endSlot = Math.floor(nowTs / safeStep) * safeStep;

  // Map bucketTs -> array of HealthBucketPoint across observed sides
  const byTs = new Map<number, HealthBucketPoint[]>();
  for (const s of observedSides) {
    for (const pt of s.buckets) {
      const slot = Math.floor(pt.bucketTs / safeStep) * safeStep;
      const list = byTs.get(slot);
      if (list) {
        list.push(pt);
      } else {
        byTs.set(slot, [pt]);
      }
    }
  }

  const slots: NodeTimelineSlot[] = [];
  let cursor = startSlot;
  let guard = 0;
  while (cursor <= endSlot && guard < 96) {
    guard++;
    const pts = byTs.get(cursor);
    if (!pts || pts.length === 0) {
      slots.push({
        startTs: cursor,
        endTs: cursor + safeStep,
        status: 'nodata',
        uptimePct: null,
        avgRttMs: null,
        maxRttMs: null,
        avgJitterMs: null,
        lossPct: null,
        rxDataPkts: 0,
        lostPkts: 0,
        roamCount: 0,
      });
    } else {
      // Best availability ratio across sides (Hub is UP if ANY active side reached VPS)
      let bestUptime: number | null = null;
      let rttSum = 0;
      let rttWeight = 0;
      let maxRtt: number | null = null;
      let jitterSum = 0;
      let jitterWeight = 0;
      let rxData = 0;
      let lost = 0;
      let maxRoams = 0;

      for (const pt of pts) {
        if (pt.samplesTotal > 0) {
          const ratio = (pt.samplesOnline / pt.samplesTotal) * 100;
          if (bestUptime === null || ratio > bestUptime) {
            bestUptime = ratio;
          }
        }
        if (pt.avgRttMs >= 0) {
          const w = Math.max(1, pt.samplesOnline);
          rttSum += pt.avgRttMs * w;
          rttWeight += w;
        }
        if (pt.maxRttMs >= 0 && (maxRtt === null || pt.maxRttMs > maxRtt)) {
          maxRtt = pt.maxRttMs;
        }
        if (pt.avgJitterMs >= 0) {
          const w = Math.max(1, pt.samplesOnline);
          jitterSum += pt.avgJitterMs * w;
          jitterWeight += w;
        }
        rxData += pt.rxDataPkts;
        lost += pt.lostPkts;
        if (pt.roamCount > maxRoams) maxRoams = pt.roamCount;
      }

      const uptimePct = bestUptime !== null ? round2(bestUptime) : null;
      const status: NodeTimelineSlot['status'] =
        uptimePct === null
          ? 'nodata'
          : uptimePct >= 99.5
          ? 'up'
          : uptimePct > 0
          ? 'degraded'
          : 'down';

      slots.push({
        startTs: cursor,
        endTs: cursor + safeStep,
        status,
        uptimePct,
        avgRttMs: rttWeight > 0 ? round1(rttSum / rttWeight) : null,
        maxRttMs: maxRtt !== null ? round1(maxRtt) : null,
        avgJitterMs: jitterWeight > 0 ? round1(jitterSum / jitterWeight) : null,
        lossPct: rxData + lost > 0 ? round2((lost * 100) / (rxData + lost)) : null,
        rxDataPkts: rxData,
        lostPkts: lost,
        roamCount: maxRoams,
      });
    }
    cursor += safeStep;
  }

  return slots;
}

/**
 * Maps Zero-Knowledge (relayId, side) VPS health reports onto decrypted Vault nodes,
 * computing unified per-node uptime, RTT, jitter, packet loss, roams, aligned timeline
 * bars, merged outages, quality scores, and instability rankings.
 */
export function aggregateMonitoringReport(
  vault: VaultData,
  report: MonitoringHealthResponse,
): MonitoringDashboardAggregate {
  const nodeMap = new Map(vault.nodes.map((n) => [n.id, n]));
  const sideMap = new Map<string, RelaySideHealth>();
  for (const s of report.sides) {
    sideMap.set(`${s.relayId}:${s.side}`, s);
  }
  const outagesBySide = new Map<string, RelayOutageEvent[]>();
  for (const ev of report.outages) {
    const key = `${ev.relayId}:${ev.side}`;
    const list = outagesBySide.get(key);
    if (list) list.push(ev);
    else outagesBySide.set(key, [ev]);
  }

  const nodeSummaries: NodeHealthSummary[] = [];
  const allOutages: NodeOutageRecord[] = [];

  for (const node of vault.nodes) {
    const attached = vault.tunnels.filter(
      (t) => t.nodeAId === node.id || t.nodeBId === node.id,
    );

    if (attached.length === 0) {
      nodeSummaries.push({
        node,
        state: 'unlinked',
        everSeen: false,
        uptimePct: null,
        avgRttMs: null,
        minRttMs: null,
        maxRttMs: null,
        currentRttMs: null,
        avgJitterMs: null,
        lossPct: null,
        currentLossPct: null,
        rxDataPkts: 0,
        lostPkts: 0,
        roamCount: 0,
        outageCount: 0,
        totalDowntimeSec: 0,
        longestOutageSec: 0,
        lastDownAt: null,
        ongoingOutageSec: 0,
        quality: computeNodeQualityScore({
          uptimePct: null,
          outageCount: 0,
          lossPct: null,
          avgRttMs: null,
          avgJitterMs: null,
        }),
        timeline: buildAlignedTimeline([], report.sinceTs, report.nowTs, report.bucketSec),
        outages: [],
        links: [],
      });
      continue;
    }

    const links: NodeLinkHealth[] = [];
    const matchedSides: Array<{
      sideHealth: RelaySideHealth;
      tunnel: TunnelItem;
      peerName: string;
    }> = [];

    for (const tun of attached) {
      const isA = tun.nodeAId === node.id;
      const side: 'A' | 'B' = isA ? 'A' : 'B';
      const port = isA ? tun.portA : tun.portB;
      const peer = nodeMap.get(isA ? tun.nodeBId : tun.nodeAId);
      const peerName = peer?.name ?? (isA ? 'Sisi B' : 'Sisi A');
      const sh = sideMap.get(`${tun.relayId}:${side}`);

      links.push({
        tunnel: tun,
        relayId: tun.relayId,
        side,
        port,
        peerName,
        enabled: sh ? sh.enabled && tun.enabled : tun.enabled,
        online: Boolean(sh?.online && tun.enabled),
        everSeen: Boolean(sh?.everSeen),
        lastSeen: sh?.lastSeen,
        currentRttMs: sh && sh.currentRttMs >= 0 ? sh.currentRttMs : null,
        currentJitterMs: sh && sh.currentJitterMs >= 0 ? sh.currentJitterMs : null,
        currentLossPct: sh && sh.currentLossPct >= 0 ? sh.currentLossPct : null,
        uptimePct: sh && sh.uptimePct >= 0 ? sh.uptimePct : null,
        outageCount: sh?.outageCount ?? 0,
        roamCount: sh?.roamCount ?? 0,
      });

      if (sh) {
        matchedSides.push({ sideHealth: sh, tunnel: tun, peerName });
      }
    }

    const observedEntries = matchedSides.filter(
      (m) => m.sideHealth.everSeen || m.sideHealth.online || m.sideHealth.samplesOnline > 0,
    );
    const activeSet = observedEntries.length > 0 ? observedEntries : matchedSides;
    const observedSides = observedEntries.map((m) => m.sideHealth);
    const everSeen = observedEntries.length > 0;
    const isOnline = matchedSides.some((m) => m.sideHealth.online && m.tunnel.enabled);

    let lastSeenIso: string | undefined;
    let lastSeenMs = 0;
    for (const m of activeSet) {
      if (m.sideHealth.lastSeen) {
        const ts = new Date(m.sideHealth.lastSeen).getTime();
        if (ts > lastSeenMs) {
          lastSeenMs = ts;
          lastSeenIso = m.sideHealth.lastSeen;
        }
      }
    }

    const timeline = buildAlignedTimeline(
      observedSides,
      report.sinceTs,
      report.nowTs,
      report.bucketSec,
    );

    // Compute unified uptime from timeline slots when multi-side, or directly from single side
    let uptimePct: number | null = null;
    if (observedSides.length === 1) {
      uptimePct = observedSides[0].uptimePct >= 0 ? observedSides[0].uptimePct : null;
    } else if (observedSides.length > 1) {
      const validSlots = timeline.filter((s) => s.uptimePct !== null);
      if (validSlots.length > 0) {
        const sum = validSlots.reduce((acc, s) => acc + (s.uptimePct ?? 0), 0);
        uptimePct = round2(sum / validSlots.length);
      } else if (isOnline) {
        uptimePct = 100;
      }
    }

    // Aggregate RTT, jitter, loss, roams
    let rttSum = 0;
    let rttCount = 0;
    let minRtt: number | null = null;
    let maxRtt: number | null = null;
    let curRtt: number | null = null;
    let jitterSum = 0;
    let jitterCount = 0;
    let rxDataPkts = 0;
    let lostPkts = 0;
    let curLoss: number | null = null;
    let maxRoams = 0;

    for (const sh of observedSides) {
      if (sh.avgRttMs >= 0) {
        rttSum += sh.avgRttMs;
        rttCount++;
      }
      if (sh.minRttMs >= 0 && (minRtt === null || sh.minRttMs < minRtt)) {
        minRtt = sh.minRttMs;
      }
      if (sh.maxRttMs >= 0 && (maxRtt === null || sh.maxRttMs > maxRtt)) {
        maxRtt = sh.maxRttMs;
      }
      if (sh.currentRttMs >= 0 && (curRtt === null || sh.currentRttMs < curRtt)) {
        curRtt = sh.currentRttMs;
      }
      if (sh.avgJitterMs >= 0) {
        jitterSum += sh.avgJitterMs;
        jitterCount++;
      }
      rxDataPkts += sh.rxDataPkts;
      lostPkts += sh.lostPkts;
      if (sh.currentLossPct >= 0 && (curLoss === null || sh.currentLossPct > curLoss)) {
        curLoss = sh.currentLossPct;
      }
      if (sh.roamCount > maxRoams) {
        maxRoams = sh.roamCount;
      }
    }

    const avgRttMs = rttCount > 0 ? round1(rttSum / rttCount) : curRtt;
    const avgJitterMs = jitterCount > 0 ? round1(jitterSum / jitterCount) : null;
    const lossPct =
      rxDataPkts + lostPkts > 0
        ? round2((lostPkts * 100) / (rxDataPkts + lostPkts))
        : curLoss;

    // Outages (single-side exact; multi-side exact intersection!)
    const perSideOutageLists = observedEntries.map(
      (m) => outagesBySide.get(`${m.sideHealth.relayId}:${m.sideHealth.side}`) ?? [],
    );
    const mergedIntervals = intersectOutageIntervals(perSideOutageLists, report.nowTs);
    const linkLabel =
      observedEntries.length === 1
        ? `via ${observedEntries[0].peerName} (UDP ${
            observedEntries[0].sideHealth.side === 'A'
              ? observedEntries[0].tunnel.portA
              : observedEntries[0].tunnel.portB
          })`
        : `${observedEntries.length} link gateway`;

    let totalDowntimeSec = 0;
    let longestOutageSec = 0;
    let lastDownAt: number | null = null;
    let ongoingOutageSec = 0;

    const nodeOutages: NodeOutageRecord[] = mergedIntervals.map((iv, idx) => {
      if (lastDownAt === null || iv.startedAt > lastDownAt) {
        lastDownAt = iv.startedAt;
      }
      if (iv.ongoing && iv.durationSec > ongoingOutageSec) {
        ongoingOutageSec = iv.durationSec;
      }
      const clampedStart = Math.max(iv.startedAt, report.sinceTs);
      const clampedEnd = Math.min(iv.ongoing ? report.nowTs : iv.endedAt, report.nowTs);
      const inWindowDur = Math.max(0, clampedEnd - clampedStart);
      totalDowntimeSec += inWindowDur;
      if (inWindowDur > longestOutageSec) {
        longestOutageSec = inWindowDur;
      }

      return {
        key: `${node.id}-${iv.startedAt}-${idx}`,
        nodeId: node.id,
        nodeName: node.name,
        nodeRole: node.role,
        startedAt: iv.startedAt,
        endedAt: iv.endedAt,
        durationSec: iv.durationSec,
        ongoing: iv.ongoing,
        linkLabel,
      };
    });

    allOutages.push(...nodeOutages);

    const state: NodeHealthSummary['state'] = isOnline
      ? 'online'
      : everSeen
      ? 'offline'
      : 'unobserved';

    const quality = computeNodeQualityScore({
      uptimePct,
      outageCount: nodeOutages.length,
      lossPct,
      avgRttMs,
      avgJitterMs,
    });

    nodeSummaries.push({
      node,
      state,
      everSeen,
      lastSeen: lastSeenIso,
      uptimePct,
      avgRttMs,
      minRttMs: minRtt,
      maxRttMs: maxRtt,
      currentRttMs: curRtt,
      avgJitterMs,
      lossPct,
      currentLossPct: curLoss,
      rxDataPkts,
      lostPkts,
      roamCount: maxRoams,
      outageCount: nodeOutages.length,
      totalDowntimeSec,
      longestOutageSec,
      lastDownAt,
      ongoingOutageSec,
      quality,
      timeline,
      outages: nodeOutages,
      links,
    });
  }

  allOutages.sort((a, b) => b.startedAt - a.startedAt);

  // Compute global KPI summary
  let onlineCount = 0;
  let offlineCount = 0;
  let observedCount = 0;
  let uptimeSum = 0;
  let uptimeN = 0;
  let totalOutages = 0;
  let rttSum = 0;
  let rttN = 0;
  let totalRxData = 0;
  let totalLost = 0;
  let worstNode: NodeHealthSummary | null = null;

  for (const ns of nodeSummaries) {
    if (ns.state === 'online') onlineCount++;
    if (ns.state === 'offline') offlineCount++;
    if (ns.everSeen) observedCount++;
    if (ns.uptimePct !== null) {
      uptimeSum += ns.uptimePct;
      uptimeN++;
    }
    totalOutages += ns.outageCount;
    if (ns.avgRttMs !== null) {
      rttSum += ns.avgRttMs;
      rttN++;
    }
    totalRxData += ns.rxDataPkts;
    totalLost += ns.lostPkts;

    if (ns.everSeen && (ns.outageCount > 0 || ns.state === 'offline' || (ns.quality.score !== null && ns.quality.score < 90))) {
      if (
        !worstNode ||
        ns.outageCount > worstNode.outageCount ||
        (ns.outageCount === worstNode.outageCount &&
          (ns.quality.score ?? 100) < (worstNode.quality.score ?? 100))
      ) {
        worstNode = ns;
      }
    }
  }

  return {
    nodes: nodeSummaries,
    allOutages,
    summary: {
      onlineCount,
      offlineCount,
      observedCount,
      totalNodes: vault.nodes.length,
      avgUptimePct: uptimeN > 0 ? round2(uptimeSum / uptimeN) : null,
      totalOutages,
      worstNode,
      avgRttMs: rttN > 0 ? round1(rttSum / rttN) : null,
      avgLossPct:
        totalRxData + totalLost > 0
          ? round2((totalLost * 100) / (totalRxData + totalLost))
          : null,
    },
  };
}
