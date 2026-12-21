import type { NodeItem, RelayInfo, RelayLiveRate, TunnelItem } from '../types/vault';
import { formatRttMs } from '../generators/connectionStatus';
import { formatBitrateOrBps, formatBytes } from '../generators/networkUtils';

interface TopologyMapProps {
  nodes: NodeItem[];
  tunnels: TunnelItem[];
  relays: RelayInfo[];
  liveRates: Record<string, RelayLiveRate>;
  vpsPublicHost: string;
  onSelectNode: (node: NodeItem) => void;
}

interface PositionedNode {
  node: NodeItem;
  x: number;
  y: number;
}

function pulseDurationForBps(bps: number): string {
  if (bps >= 100 * 1024) return '0.6s';
  if (bps >= 10 * 1024) return '0.95s';
  if (bps >= 1024) return '1.35s';
  return '1.8s';
}

export function TopologyMap({
  nodes,
  tunnels,
  relays,
  liveRates,
  vpsPublicHost,
  onSelectNode,
}: TopologyMapProps) {
  const relayMap = new Map(relays.map((r) => [r.id, r]));

  const hubs = nodes.filter((n) => n.role === 'hub');
  const branches = nodes.filter((n) => n.role === 'branch');
  const clients = nodes.filter((n) => n.role === 'client');

  const maxSide = Math.max(branches.length, clients.length, hubs.length, 1);
  const height = Math.max(340, maxSide * 98 + 84);
  const width = 900;

  const positioned: PositionedNode[] = [];

  const placeColumn = (items: NodeItem[], x: number) => {
    const gap = height / (items.length + 1);
    items.forEach((node, idx) => {
      positioned.push({ node, x, y: gap * (idx + 1) });
    });
  };

  placeColumn(branches, 130);
  placeColumn(hubs, width / 2);
  placeColumn(clients, width - 130);

  const posMap = new Map(positioned.map((p) => [p.node.id, p]));

  if (nodes.length === 0) {
    return (
      <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-10 text-center">
        <p className="text-slate-300 font-medium">Topologi Jaringan Masih Kosong</p>
        <p className="text-sm text-slate-500 mt-1">
          Tambahkan minimal 1 Node Pusat (MikroTik / Linux Server) dan 1 Cabang atau Client untuk melihat animasi trafik E2EE.
        </p>
      </div>
    );
  }

  return (
    <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4 overflow-x-auto">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3 px-1">
        <div>
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <span>Peta Topologi & Animasi Trafik Live (E2EE Blind Relay)</span>
            <span className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-mono">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              LIVE 2s
            </span>
          </h3>
          <p className="text-xs text-slate-400">
            VPS Publik: <span className="font-mono text-cyan-300">{vpsPublicHost || '(belum diatur)'}</span> — Klik node untuk export config MikroTik / Client
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3.5 text-[11px] text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
            A → B / Terhubung
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-sky-400" />
            B → A (Paket Balik)
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-400" />
            1 Sisi Aktif
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-400" />
            Handshake Gagal
          </span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full min-w-[700px] h-auto select-none"
        role="img"
        aria-label="Animated live network topology diagram"
      >
        <defs>
          <filter id="wgp-glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Column Headers */}
        <text x="130" y="24" textAnchor="middle" className="fill-slate-500 text-[11px] font-semibold uppercase">
          Cabang (MikroTik)
        </text>
        <text x={width / 2} y="24" textAnchor="middle" className="fill-emerald-400/80 text-[11px] font-semibold uppercase">
          Hub / Server Pusat
        </text>
        <text x={width - 130} y="24" textAnchor="middle" className="fill-slate-500 text-[11px] font-semibold uppercase">
          Client (PC / Mobile)
        </text>

        {/* Tunnel Edges & Live Animated Packets */}
        {tunnels.map((tun) => {
          const a = posMap.get(tun.nodeAId);
          const b = posMap.get(tun.nodeBId);
          if (!a || !b) return null;

          const rel = relayMap.get(tun.relayId);
          const rate = liveRates[tun.relayId];
          const diag = rel?.stats.diagnosis;
          const isConnected = Boolean(tun.enabled && rel?.enabled && diag === 'CONNECTED_E2EE');
          const isKeyError = Boolean(tun.enabled && rel?.enabled && diag === 'HANDSHAKE_FAILED_KEY_MISMATCH');
          const oneOn = Boolean(
            tun.enabled &&
              rel?.enabled &&
              (rel?.stats.sideAConnected || rel?.stats.sideBConnected),
          );

          const flowingAtoB = Boolean(tun.enabled && rel?.enabled && rate?.flowingAtoB);
          const flowingBtoA = Boolean(tun.enabled && rel?.enabled && rate?.flowingBtoA);
          const activelyFlowing = flowingAtoB || flowingBtoA;

          const stroke = !tun.enabled
            ? '#334155'
            : isConnected
            ? '#10b981'
            : isKeyError
            ? '#f43f5e'
            : oneOn
            ? '#f59e0b'
            : '#475569';

          const midX = (a.x + b.x) / 2;
          const midY = (a.y + b.y) / 2;
          const totalBytes =
            (rel?.stats.sideARxBytes ?? 0) + (rel?.stats.sideBRxBytes ?? 0);
          const rttLabel = formatRttMs(rel?.stats.handshakeRttMs);
          const topLine = rttLabel
            ? `${tun.portA}↔${tun.portB} · ${rttLabel}`
            : `UDP ${tun.portA}↔${tun.portB}`;
          const bottomLine =
            rate && rate.totalBps > 0
              ? `${formatBitrateOrBps(rate.totalBps)} · ${formatBytes(totalBytes)}`
              : totalBytes > 0
              ? `Tercatat ${formatBytes(totalBytes)}`
              : isConnected
              ? 'Standby · 0 B/s'
              : 'Idle · 0 B';

          const pathABId = `wgp-ab-${tun.id}`;
          const pathBAId = `wgp-ba-${tun.id}`;
          const durAB = pulseDurationForBps(rate?.aToBBps ?? 0);
          const durBA = pulseDurationForBps(rate?.bToABps ?? 0);

          return (
            <g key={tun.id}>
              {/* Invisible motion paths */}
              <path id={pathABId} d={`M ${a.x} ${a.y} L ${b.x} ${b.y}`} fill="none" stroke="none" />
              <path id={pathBAId} d={`M ${b.x} ${b.y} L ${a.x} ${a.y}`} fill="none" stroke="none" />

              {/* Soft outer glow when connected or flowing */}
              {(isConnected || activelyFlowing) && (
                <line
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                  stroke={activelyFlowing ? '#34d399' : stroke}
                  strokeOpacity={activelyFlowing ? 0.3 : 0.14}
                  strokeWidth={activelyFlowing ? 8 : 6}
                  strokeLinecap="round"
                />
              )}

              {/* Base line */}
              <line
                x1={a.x}
                y1={a.y}
                x2={b.x}
                y2={b.y}
                stroke={stroke}
                strokeOpacity={isConnected ? 0.4 : 0.75}
                strokeWidth={isConnected ? 2.5 : 1.8}
                strokeDasharray={!isConnected ? (oneOn ? '6 4' : '3 5') : undefined}
              />

              {/* Animated dashed flow overlay on active links */}
              {(isConnected || activelyFlowing) && (
                <line
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                  stroke={activelyFlowing ? '#6ee7b7' : '#34d399'}
                  strokeWidth={activelyFlowing ? 2.6 : 1.8}
                  strokeDasharray="6 6"
                  className={activelyFlowing ? 'wgp-flow-line-fast' : 'wgp-flow-line'}
                />
              )}

              {/* Directional live packets: Side A -> Side B (Emerald) */}
              {flowingAtoB && (
                <>
                  <circle r="4.5" fill="#34d399" filter="url(#wgp-glow)">
                    <animateMotion dur={durAB} repeatCount="indefinite">
                      <mpath href={`#${pathABId}`} />
                    </animateMotion>
                  </circle>
                  <circle r="3" fill="#a7f3d0" opacity="0.85">
                    <animateMotion dur={durAB} begin="0.45s" repeatCount="indefinite">
                      <mpath href={`#${pathABId}`} />
                    </animateMotion>
                  </circle>
                </>
              )}

              {/* Directional live packets: Side B -> Side A (Sky Cyan) */}
              {flowingBtoA && (
                <>
                  <circle r="4.5" fill="#38bdf8" filter="url(#wgp-glow)">
                    <animateMotion dur={durBA} repeatCount="indefinite">
                      <mpath href={`#${pathBAId}`} />
                    </animateMotion>
                  </circle>
                  <circle r="3" fill="#bae6fd" opacity="0.85">
                    <animateMotion dur={durBA} begin="0.45s" repeatCount="indefinite">
                      <mpath href={`#${pathBAId}`} />
                    </animateMotion>
                  </circle>
                </>
              )}

              {/* Subtle heartbeat packet when connected E2EE but currently idle (keepalive standby) */}
              {isConnected && !activelyFlowing && (
                <circle r="3" fill="#10b981" opacity="0.65">
                  <animateMotion dur="3.4s" repeatCount="indefinite">
                    <mpath href={`#${pathABId}`} />
                  </animateMotion>
                </circle>
              )}

              {/* 2-Line Live Traffic & Recorded Byte Pill */}
              <rect
                x={midX - 78}
                y={midY - 17}
                width="156"
                height="34"
                rx="8"
                fill="#0f172a"
                fillOpacity="0.95"
                stroke={activelyFlowing ? '#34d399' : stroke}
                strokeWidth={activelyFlowing ? 1.4 : 1}
              />
              <text
                x={midX}
                y={midY - 3}
                textAnchor="middle"
                className="fill-slate-300 text-[9.5px] font-mono"
              >
                {topLine}
              </text>
              <text
                x={midX}
                y={midY + 10}
                textAnchor="middle"
                className={`text-[9.5px] font-mono font-semibold ${
                  activelyFlowing
                    ? 'fill-emerald-300'
                    : totalBytes > 0
                    ? 'fill-cyan-300'
                    : 'fill-slate-500'
                }`}
              >
                {bottomLine}
              </text>
            </g>
          );
        })}

        {/* Nodes */}
        {positioned.map(({ node, x, y }) => {
          const roleColor =
            node.role === 'hub'
              ? { fill: '#064e3b', stroke: '#10b981', badge: '#34d399' }
              : node.role === 'branch'
              ? { fill: '#0c4a6e', stroke: '#38bdf8', badge: '#7dd3fc' }
              : { fill: '#1e1b4b', stroke: '#818cf8', badge: '#a5b4fc' };

          const attached = tunnels.filter((t) => t.nodeAId === node.id || t.nodeBId === node.id);
          const hasConnected = attached.some((t) => {
            const r = relayMap.get(t.relayId);
            return Boolean(t.enabled && r?.enabled && r.stats.diagnosis === 'CONNECTED_E2EE');
          });
          const hasError = attached.some((t) => {
            const r = relayMap.get(t.relayId);
            return Boolean(t.enabled && r?.enabled && r.stats.diagnosis === 'HANDSHAKE_FAILED_KEY_MISMATCH');
          });
          const hasSeenSelf = attached.some((t) => {
            const r = relayMap.get(t.relayId);
            if (!t.enabled || !r?.enabled) return false;
            return t.nodeAId === node.id ? r.stats.sideAConnected : r.stats.sideBConnected;
          });
          let nodeBytes = 0;
          for (const t of attached) {
            const r = relayMap.get(t.relayId);
            if (!r) continue;
            nodeBytes += t.nodeAId === node.id
              ? r.stats.sideARxBytes + r.stats.sideATxBytes
              : r.stats.sideBRxBytes + r.stats.sideBTxBytes;
          }

          const dotFill = hasConnected
            ? '#34d399'
            : hasError
            ? '#fb7185'
            : hasSeenSelf
            ? '#fbbf24'
            : '#64748b';

          return (
            <g
              key={node.id}
              transform={`translate(${x - 88}, ${y - 31})`}
              onClick={() => onSelectNode(node)}
              className="cursor-pointer group"
            >
              <rect
                width="176"
                height="62"
                rx="12"
                fill={roleColor.fill}
                fillOpacity="0.48"
                stroke={roleColor.stroke}
                strokeWidth="1.5"
                className="transition-all group-hover:fill-opacity-80"
              />
              {hasConnected && (
                <circle
                  cx="160"
                  cy="17"
                  r="4.5"
                  fill="none"
                  stroke="#34d399"
                  strokeWidth="1.5"
                  className="wgp-node-ripple"
                />
              )}
              <circle cx="160" cy="17" r="4.5" fill={dotFill} />
              <text
                x="14"
                y="22"
                className="fill-slate-100 text-[12px] font-semibold"
              >
                {node.name.length > 18 ? `${node.name.slice(0, 17)}…` : node.name}
              </text>
              <text
                x="14"
                y="39"
                className="fill-slate-300 text-[10.5px] font-mono"
              >
                {node.tunnelIp}
              </text>
              <text
                x="162"
                y="39"
                textAnchor="end"
                fill={roleColor.badge}
                className="text-[9.5px] font-semibold uppercase"
              >
                {node.platform === 'mikrotik_v7'
                  ? 'MikroTik'
                  : node.platform === 'linux_server'
                  ? 'Linux'
                  : 'Client'}
              </text>
              <text
                x="14"
                y="54"
                className="fill-slate-400 text-[9.5px] font-mono"
              >
                {node.lanSubnets.length > 0
                  ? `LAN: ${node.lanSubnets[0]}`
                  : nodeBytes > 0
                  ? `Trafik: ${formatBytes(nodeBytes)}`
                  : 'Klik untuk Config'}
              </text>
              {node.lanSubnets.length > 0 && nodeBytes > 0 && (
                <text
                  x="162"
                  y="54"
                  textAnchor="end"
                  className="fill-emerald-300/90 text-[9px] font-mono"
                >
                  {formatBytes(nodeBytes)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
