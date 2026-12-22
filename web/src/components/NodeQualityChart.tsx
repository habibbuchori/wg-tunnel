import { useState } from 'react';
import { Activity, Clock } from 'lucide-react';
import { formatLossPct, type NodeTimelineSlot } from '../generators/nodeMonitoring';
import type { MonitoringRange } from '../types/vault';

interface NodeQualityChartProps {
  timeline: NodeTimelineSlot[];
  range: MonitoringRange;
  nodeName: string;
}

function formatSlotTime(tsSec: number, range: MonitoringRange): string {
  const d = new Date(tsSec * 1000);
  if (range === '7d') {
    return d.toLocaleString('id-ID', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    });
  }
  return d.toLocaleTimeString('id-ID', {
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function NodeQualityChart({ timeline, range, nodeName }: NodeQualityChartProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const slots = timeline;
  const count = slots.length;

  const width = 760;
  const rttH = 128;
  const barH = 74;
  const padX = 10;
  const padY = 14;
  const innerW = width - padX * 2;
  const innerRttH = rttH - padY * 2;

  const rttSamples = slots
    .map((s, idx) => ({ idx, avg: s.avgRttMs, max: s.maxRttMs }))
    .filter((p): p is { idx: number; avg: number; max: number | null } => p.avg !== null);

  const maxRttVal = rttSamples.reduce(
    (acc, p) => Math.max(acc, p.avg, p.max ?? p.avg),
    0,
  );
  const rttScaleMax = Math.max(maxRttVal * 1.2, 20);

  const xForIndex = (idx: number) => {
    if (count <= 1) return padX + innerW / 2;
    return padX + (idx / (count - 1)) * innerW;
  };

  const yForRtt = (ms: number) => {
    const ratio = Math.min(1, Math.max(0, ms / rttScaleMax));
    return padY + innerRttH * (1 - ratio);
  };

  // Build disconnected SVG path segments across gaps where avgRttMs is null
  const rttSegments: string[] = [];
  let curSeg = '';
  for (let i = 0; i < count; i++) {
    const val = slots[i].avgRttMs;
    if (val === null) {
      if (curSeg) {
        rttSegments.push(curSeg);
        curSeg = '';
      }
      continue;
    }
    const x = xForIndex(i).toFixed(1);
    const y = yForRtt(val).toFixed(1);
    curSeg += curSeg ? ` L ${x} ${y}` : `M ${x} ${y}`;
  }
  if (curSeg) rttSegments.push(curSeg);

  const activeSlot = hoveredIdx !== null && slots[hoveredIdx] ? slots[hoveredIdx] : null;
  const firstLabel = count > 0 ? formatSlotTime(slots[0].startTs, range) : '';
  const midLabel = count > 2 ? formatSlotTime(slots[Math.floor(count / 2)].startTs, range) : '';
  const lastLabel = count > 0 ? formatSlotTime(slots[count - 1].startTs, range) : '';

  const barStep = count > 0 ? innerW / count : innerW;
  const barW = Math.max(3, barStep - 2);

  return (
    <div className="space-y-4">
      {/* Live Hover Readout Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs px-3 py-2 rounded-lg bg-zinc-950/90 border border-zinc-800/80">
        {activeSlot ? (
          <>
            <div className="flex items-center gap-2 text-zinc-200 font-mono">
              <Clock className="w-3.5 h-3.5 text-zinc-500" />
              <span>
                {formatSlotTime(activeSlot.startTs, range)} – {formatSlotTime(activeSlot.endTs, range)}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-3 font-mono tabular-nums">
              <span
                className={
                  activeSlot.status === 'up'
                    ? 'text-emerald-400'
                    : activeSlot.status === 'degraded'
                    ? 'text-amber-400'
                    : activeSlot.status === 'down'
                    ? 'text-rose-400'
                    : 'text-zinc-500'
                }
              >
                Uptime: {activeSlot.uptimePct !== null ? `${activeSlot.uptimePct.toFixed(1)}%` : '—'}
              </span>
              <span className="text-sky-300">
                RTT: {activeSlot.avgRttMs !== null ? `${activeSlot.avgRttMs.toFixed(1)} ms` : '—'}
                {activeSlot.maxRttMs !== null && activeSlot.maxRttMs !== activeSlot.avgRttMs
                  ? ` (maks ${activeSlot.maxRttMs.toFixed(1)} ms)`
                  : ''}
              </span>
              <span className="text-zinc-300">
                Jitter: {activeSlot.avgJitterMs !== null ? `±${activeSlot.avgJitterMs.toFixed(1)} ms` : '—'}
              </span>
              <span
                className={
                  activeSlot.lossPct !== null && activeSlot.lossPct > 1
                    ? 'text-rose-400'
                    : activeSlot.lossPct !== null && activeSlot.lossPct > 0
                    ? 'text-amber-300'
                    : 'text-zinc-300'
                }
              >
                Loss: {formatLossPct(activeSlot.lossPct)}
              </span>
            </div>
          </>
        ) : (
          <div className="flex items-center gap-2 text-zinc-500">
            <Activity className="w-3.5 h-3.5" />
            <span>Arahkan kursor pada grafik untuk melihat rincian kualitas jaringan {nodeName} per rentang waktu.</span>
          </div>
        )}
      </div>

      {/* Chart 1: Latency (RTT ms) to VPS */}
      <div className="rounded-lg bg-zinc-950/90 border border-zinc-800/70 p-3 space-y-2">
        <div className="flex items-center justify-between text-[11px]">
          <span className="font-medium text-zinc-300">Latensi ke VPS (RTT ms)</span>
          <span className="font-mono text-zinc-500 tabular-nums">
            Skala maks {Math.round(rttScaleMax)} ms
          </span>
        </div>

        {rttSamples.length === 0 ? (
          <div className="h-24 flex items-center justify-center text-xs text-zinc-500">
            Belum ada sampel latensi handshake ke VPS pada rentang ini.
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${width} ${rttH}`}
            className="w-full h-28 block"
            role="img"
            aria-label={`Grafik latensi ${nodeName} ke VPS`}
            onMouseLeave={() => setHoveredIdx(null)}
          >
            {[0.25, 0.5, 0.75, 1].map((frac) => {
              const y = padY + innerRttH * (1 - frac);
              return (
                <line
                  key={frac}
                  x1={padX}
                  y1={y}
                  x2={width - padX}
                  y2={y}
                  stroke="#18181b"
                  strokeDasharray="4 4"
                  strokeWidth="1"
                />
              );
            })}

            {rttSegments.map((d, idx) => (
              <path
                key={idx}
                d={d}
                fill="none"
                stroke="#38bdf8"
                strokeWidth="2"
                strokeLinejoin="round"
                strokeLinecap="round"
              />
            ))}

            {rttSamples.map((pt) => {
              const cx = xForIndex(pt.idx);
              const cy = yForRtt(pt.avg);
              const active = hoveredIdx === pt.idx;
              return (
                <circle
                  key={pt.idx}
                  cx={cx}
                  cy={cy}
                  r={active ? 4.5 : 2.5}
                  fill={active ? '#7dd3fc' : '#38bdf8'}
                />
              );
            })}

            {/* Invisible hover columns */}
            {slots.map((_, idx) => (
              <rect
                key={idx}
                x={padX + idx * barStep}
                y={0}
                width={barStep}
                height={rttH}
                fill={hoveredIdx === idx ? 'rgba(255,255,255,0.03)' : 'transparent'}
                onMouseEnter={() => setHoveredIdx(idx)}
              />
            ))}
          </svg>
        )}
      </div>

      {/* Chart 2: Uptime Status Bars & Packet Loss Overlay */}
      <div className="rounded-lg bg-zinc-950/90 border border-zinc-800/70 p-3 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <span className="font-medium text-zinc-300">Ketersediaan (Uptime) &amp; Packet Loss</span>
          <div className="flex items-center gap-3 text-[10px] text-zinc-500">
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-xs bg-emerald-500" />
              Online 100%
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-xs bg-amber-400" />
              Sebagian Down
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-xs bg-rose-500" />
              Down
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-rose-300" />
              Loss &gt; 0%
            </span>
          </div>
        </div>

        <svg
          viewBox={`0 0 ${width} ${barH}`}
          className="w-full h-18 block"
          role="img"
          aria-label={`Grafik uptime dan packet loss ${nodeName}`}
          onMouseLeave={() => setHoveredIdx(null)}
        >
          {slots.map((slot, idx) => {
            const x = padX + idx * barStep + 1;
            const fill =
              slot.status === 'up'
                ? '#10b981'
                : slot.status === 'degraded'
                ? '#f59e0b'
                : slot.status === 'down'
                ? '#f43f5e'
                : '#27272a';
            const uptimeFrac =
              slot.status === 'nodata'
                ? 0.25
                : slot.status === 'down'
                ? 0.95
                : Math.max(0.2, (slot.uptimePct ?? 0) / 100);
            const h = Math.max(6, (barH - 18) * uptimeFrac);
            const y = barH - 6 - h;
            const hasLoss = slot.lossPct !== null && slot.lossPct > 0;
            const isHovered = hoveredIdx === idx;

            return (
              <g key={idx} onMouseEnter={() => setHoveredIdx(idx)}>
                <rect
                  x={x}
                  y={y}
                  width={barW}
                  height={h}
                  rx="2"
                  fill={fill}
                  fillOpacity={slot.status === 'nodata' ? 0.45 : isHovered ? 1 : 0.8}
                />
                {hasLoss && (
                  <circle
                    cx={x + barW / 2}
                    cy={6}
                    r={isHovered ? 3.8 : 2.6}
                    fill={slot.lossPct! >= 2 ? '#fb7185' : '#fbbf24'}
                  />
                )}
              </g>
            );
          })}
        </svg>

        {count > 0 && (
          <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500">
            <span>{firstLabel}</span>
            {midLabel && <span>{midLabel}</span>}
            <span>{lastLabel}</span>
          </div>
        )}
      </div>
    </div>
  );
}
