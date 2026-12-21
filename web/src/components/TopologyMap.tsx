import type { NodeItem, RelayInfo, TunnelItem } from '../types/vault';
import { formatRttMs } from '../generators/connectionStatus';
import { formatBytes } from '../generators/networkUtils';

interface TopologyMapProps {
  nodes: NodeItem[];
  tunnels: TunnelItem[];
  relays: RelayInfo[];
  vpsPublicHost: string;
  onSelectNode: (node: NodeItem) => void;
}

interface PositionedNode {
  node: NodeItem;
  x: number;
  y: number;
}

export function TopologyMap({
  nodes,
  tunnels,
  relays,
  vpsPublicHost,
  onSelectNode,
}: TopologyMapProps) {
  const relayMap = new Map(relays.map((r) => [r.id, r]));

  const hubs = nodes.filter((n) => n.role === 'hub');
  const branches = nodes.filter((n) => n.role === 'branch');
  const clients = nodes.filter((n) => n.role === 'client');

  const maxSide = Math.max(branches.length, clients.length, hubs.length, 1);
  const height = Math.max(320, maxSide * 92 + 80);
  const width = 880;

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
          Tambahkan minimal 1 Node Pusat (MikroTik / Linux Server) dan 1 Cabang atau Client untuk melihat peta koneksi E2EE.
        </p>
      </div>
    );
  }

  return (
    <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4 overflow-x-auto">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3 px-1">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            Peta Topologi VPN (End-to-End Encrypted via VPS Blind Relay)
          </h3>
          <p className="text-xs text-slate-400">
            VPS Publik: <span className="font-mono text-cyan-300">{vpsPublicHost || '(belum diatur)'}</span> — Klik node untuk export config MikroTik / Client
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
            Aktif (2 Sisi)
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-400" />
            1 Sisi Aktif
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-slate-600" />
            Idle / Nonaktif
          </span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full min-w-[680px] h-auto select-none"
        role="img"
        aria-label="Network topology diagram"
      >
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

        {/* Tunnel Edges */}
        {tunnels.map((tun) => {
          const a = posMap.get(tun.nodeAId);
          const b = posMap.get(tun.nodeBId);
          if (!a || !b) return null;

          const rel = relayMap.get(tun.relayId);
          const diag = rel?.stats.diagnosis;
          const isConnected = Boolean(tun.enabled && rel?.enabled && diag === 'CONNECTED_E2EE');
          const isKeyError = Boolean(tun.enabled && rel?.enabled && diag === 'HANDSHAKE_FAILED_KEY_MISMATCH');
          const oneOn = Boolean(
            tun.enabled &&
              rel?.enabled &&
              (rel?.stats.sideAConnected || rel?.stats.sideBConnected),
          );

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
          const edgeLabel = rttLabel
            ? `${tun.portA}↔${tun.portB} · ${rttLabel}`
            : `${tun.portA}↔${tun.portB}${totalBytes > 0 ? ` (${formatBytes(totalBytes)})` : ''}`;

          return (
            <g key={tun.id}>
              <line
                x1={a.x}
                y1={a.y}
                x2={b.x}
                y2={b.y}
                stroke={stroke}
                strokeWidth={isConnected ? 2.8 : 2}
                strokeDasharray={tun.enabled ? (isConnected ? undefined : '6 4') : '3 5'}
              />
              <rect
                x={midX - 66}
                y={midY - 12}
                width="132"
                height="24"
                rx="6"
                fill="#0f172a"
                stroke={stroke}
                strokeWidth="1"
              />
              <text
                x={midX}
                y={midY + 4}
                textAnchor="middle"
                className="fill-slate-300 text-[10px] font-mono"
              >
                {edgeLabel}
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
              transform={`translate(${x - 88}, ${y - 30})`}
              onClick={() => onSelectNode(node)}
              className="cursor-pointer group"
            >
              <rect
                width="176"
                height="60"
                rx="12"
                fill={roleColor.fill}
                fillOpacity="0.45"
                stroke={roleColor.stroke}
                strokeWidth="1.5"
                className="transition-all group-hover:fill-opacity-80"
              />
              <circle cx="160" cy="18" r="4.5" fill={dotFill} />
              <text
                x="14"
                y="23"
                className="fill-slate-100 text-[12px] font-semibold"
              >
                {node.name.length > 18 ? `${node.name.slice(0, 17)}…` : node.name}
              </text>
              <text
                x="14"
                y="40"
                className="fill-slate-300 text-[10.5px] font-mono"
              >
                {node.tunnelIp}
              </text>
              <text
                x="162"
                y="40"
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
              {node.lanSubnets.length > 0 && (
                <text
                  x="14"
                  y="53"
                  className="fill-slate-400 text-[9.5px] font-mono"
                >
                  LAN: {node.lanSubnets[0]}{node.lanSubnets.length > 1 ? ` +${node.lanSubnets.length - 1}` : ''}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
