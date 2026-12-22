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
  const height = Math.max(320, maxSide * 96 + 84);
  const width = 1120;

  const positioned: PositionedNode[] = [];

  const placeColumn = (items: NodeItem[], x: number) => {
    const gap = height / (items.length + 1);
    items.forEach((node, idx) => {
      positioned.push({ node, x, y: gap * (idx + 1) });
    });
  };

  placeColumn(branches, 150);
  placeColumn(hubs, width / 2);
  placeColumn(clients, width - 150);

  const posMap = new Map(positioned.map((p) => [p.node.id, p]));

  if (nodes.length === 0) {
    return (
      <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-10 text-center">
        <p className="text-zinc-300 font-medium text-sm">Topologi Jaringan Masih Kosong</p>
        <p className="text-xs text-zinc-500 mt-1">
          Tambahkan minimal 1 Node Pusat (MikroTik / Linux Server) dan 1 Cabang atau Client untuk melihat peta koneksi live.
        </p>
      </div>
    );
  }

  return (
    <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-xl p-5 overflow-x-auto">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <div>
          <h3 className="text-sm font-medium text-zinc-100 flex items-center gap-2">
            <span>Topologi & Aliran Trafik</span>
            <span className="inline-flex items-center gap-1.5 text-[10px] px-2 py-0.5 rounded-full bg-zinc-800/90 text-zinc-300 border border-zinc-700/70 font-mono">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              LIVE
            </span>
          </h3>
          <p className="text-xs text-zinc-500 mt-0.5">
            Relay VPS: <span className="font-mono text-zinc-300">{vpsPublicHost || '(belum diatur)'}</span> · Klik node untuk export konfigurasi
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-[11px] text-zinc-500">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400" />
            A → B / Terhubung
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-sky-400" />
            B → A
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-amber-400" />
            1 Sisi
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-rose-400" />
            Handshake Gagal
          </span>
        </div>
      </div>

      <div className="rounded-lg bg-zinc-950/90 border border-zinc-800/70 p-2 overflow-x-auto">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full min-w-[780px] h-auto select-none"
          role="img"
          aria-label="Animated live network topology diagram"
        >
          <defs>
            <filter id="wgp-glow" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="2.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          {/* Column Headers */}
          <text x="150" y="24" textAnchor="middle" className="fill-zinc-500 text-[10.5px] font-medium uppercase tracking-wider">
            Cabang (MikroTik)
          </text>
          <text x={width / 2} y="24" textAnchor="middle" className="fill-zinc-400 text-[10.5px] font-medium uppercase tracking-wider">
            Hub / Pusat
          </text>
          <text x={width - 150} y="24" textAnchor="middle" className="fill-zinc-500 text-[10.5px] font-medium uppercase tracking-wider">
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
              ? '#27272a'
              : isConnected
              ? '#10b981'
              : isKeyError
              ? '#f43f5e'
              : oneOn
              ? '#f59e0b'
              : '#3f3f46';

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
                ? `Total ${formatBytes(totalBytes)}`
                : isConnected
                ? 'Standby · 0 B/s'
                : 'Idle · 0 B';

            const pathABId = `wgp-ab-${tun.id}`;
            const pathBAId = `wgp-ba-${tun.id}`;
            const durAB = pulseDurationForBps(rate?.aToBBps ?? 0);
            const durBA = pulseDurationForBps(rate?.bToABps ?? 0);

            return (
              <g key={tun.id}>
                <path id={pathABId} d={`M ${a.x} ${a.y} L ${b.x} ${b.y}`} fill="none" stroke="none" />
                <path id={pathBAId} d={`M ${b.x} ${b.y} L ${a.x} ${a.y}`} fill="none" stroke="none" />

                {(isConnected || activelyFlowing) && (
                  <line
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke={activelyFlowing ? '#34d399' : stroke}
                    strokeOpacity={activelyFlowing ? 0.22 : 0.1}
                    strokeWidth={activelyFlowing ? 7 : 5}
                    strokeLinecap="round"
                  />
                )}

                <line
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                  stroke={stroke}
                  strokeOpacity={isConnected ? 0.35 : 0.7}
                  strokeWidth={isConnected ? 2 : 1.5}
                  strokeDasharray={!isConnected ? (oneOn ? '5 4' : '3 5') : undefined}
                />

                {(isConnected || activelyFlowing) && (
                  <line
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke={activelyFlowing ? '#6ee7b7' : '#34d399'}
                    strokeWidth={activelyFlowing ? 2.2 : 1.6}
                    strokeDasharray="6 6"
                    className={activelyFlowing ? 'wgp-flow-line-fast' : 'wgp-flow-line'}
                  />
                )}

                {flowingAtoB && (
                  <>
                    <circle r="4" fill="#34d399" filter="url(#wgp-glow)">
                      <animateMotion dur={durAB} repeatCount="indefinite">
                        <mpath href={`#${pathABId}`} />
                      </animateMotion>
                    </circle>
                    <circle r="2.5" fill="#a7f3d0" opacity="0.85">
                      <animateMotion dur={durAB} begin="0.45s" repeatCount="indefinite">
                        <mpath href={`#${pathABId}`} />
                      </animateMotion>
                    </circle>
                  </>
                )}

                {flowingBtoA && (
                  <>
                    <circle r="4" fill="#38bdf8" filter="url(#wgp-glow)">
                      <animateMotion dur={durBA} repeatCount="indefinite">
                        <mpath href={`#${pathBAId}`} />
                      </animateMotion>
                    </circle>
                    <circle r="2.5" fill="#bae6fd" opacity="0.85">
                      <animateMotion dur={durBA} begin="0.45s" repeatCount="indefinite">
                        <mpath href={`#${pathBAId}`} />
                      </animateMotion>
                    </circle>
                  </>
                )}

                {isConnected && !activelyFlowing && (
                  <circle r="2.8" fill="#10b981" opacity="0.6">
                    <animateMotion dur="3.4s" repeatCount="indefinite">
                      <mpath href={`#${pathABId}`} />
                    </animateMotion>
                  </circle>
                )}

                <rect
                  x={midX - 78}
                  y={midY - 17}
                  width="156"
                  height="34"
                  rx="7"
                  fill="#09090b"
                  fillOpacity="0.96"
                  stroke={activelyFlowing ? '#10b981' : '#27272a'}
                  strokeWidth={activelyFlowing ? 1.2 : 1}
                />
                <text
                  x={midX}
                  y={midY - 3}
                  textAnchor="middle"
                  className="fill-zinc-400 text-[9.5px] font-mono"
                >
                  {topLine}
                </text>
                <text
                  x={midX}
                  y={midY + 10}
                  textAnchor="middle"
                  className={`text-[9.5px] font-mono font-medium ${
                    activelyFlowing
                      ? 'fill-emerald-300'
                      : totalBytes > 0
                      ? 'fill-zinc-200'
                      : 'fill-zinc-500'
                  }`}
                >
                  {bottomLine}
                </text>
              </g>
            );
          })}

          {/* Calm Neutral Node Cards with Subtle Role Bar */}
          {positioned.map(({ node, x, y }) => {
            const roleAccent =
              node.role === 'hub'
                ? '#10b981'
                : node.role === 'branch'
                ? '#38bdf8'
                : '#a1a1aa';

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
              : '#52525b';

            return (
              <g
                key={node.id}
                transform={`translate(${x - 98}, ${y - 31})`}
                onClick={() => onSelectNode(node)}
                className="cursor-pointer group"
              >
                <rect
                  width="196"
                  height="62"
                  rx="10"
                  fill="#121215"
                  stroke="#27272a"
                  strokeWidth="1.2"
                  className="transition-colors group-hover:stroke-zinc-600"
                />
                {/* Subtle left role accent */}
                <rect x="0" y="10" width="3" height="42" rx="1.5" fill={roleAccent} />

                {hasConnected && (
                  <circle
                    cx="178"
                    cy="17"
                    r="4"
                    fill="none"
                    stroke="#34d399"
                    strokeWidth="1.4"
                    className="wgp-node-ripple"
                  />
                )}
                <circle cx="178" cy="17" r="4" fill={dotFill} />

                <text x="15" y="22" className="fill-zinc-100 text-[12px] font-medium">
                  {node.name.length > 20 ? `${node.name.slice(0, 19)}…` : node.name}
                </text>
                <text x="15" y="39" className="fill-zinc-400 text-[10.5px] font-mono">
                  {node.tunnelIp}
                </text>
                <text
                  x="182"
                  y="39"
                  textAnchor="end"
                  className="fill-zinc-500 text-[9.5px] font-medium uppercase"
                >
                  {node.platform === 'mikrotik_v7'
                    ? 'MikroTik'
                    : node.platform === 'linux_server'
                    ? 'Linux'
                    : 'Client'}
                </text>
                <text x="15" y="54" className="fill-zinc-500 text-[9.5px] font-mono">
                  {node.lanSubnets.length > 0
                    ? `LAN ${node.lanSubnets[0]}`
                    : nodeBytes > 0
                    ? `Trafik ${formatBytes(nodeBytes)}`
                    : 'Klik untuk Config'}
                </text>
                {node.lanSubnets.length > 0 && nodeBytes > 0 && (
                  <text
                    x="182"
                    y="54"
                    textAnchor="end"
                    className="fill-emerald-400/85 text-[9.5px] font-mono"
                  >
                    {formatBytes(nodeBytes)}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
