import { Activity } from 'lucide-react';
import { formatBitrateOrBps, formatBytes } from '../generators/networkUtils';
import type { TrafficHistoryPoint } from '../types/vault';

interface LiveTrafficChartProps {
  history: TrafficHistoryPoint[];
  currentBps: number;
  totalBytes: number;
}

export function LiveTrafficChart({ history, currentBps, totalBytes }: LiveTrafficChartProps) {
  const width = 560;
  const height = 132;
  const padX = 8;
  const padY = 12;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;

  const samples = history.length >= 2 ? history : [
    { ts: Date.now() - 2000, totalBps: 0, aToBBps: 0, bToABps: 0, activeTunnels: 0 },
    { ts: Date.now(), totalBps: currentBps, aToBBps: currentBps, bToABps: 0, activeTunnels: 0 },
  ];

  const peakBps = Math.max(...samples.map((p) => p.totalBps), currentBps, 0);
  const scaleMax = Math.max(peakBps * 1.15, 1024); // minimum 1 KB/s y-axis scale

  const points = samples.map((pt, idx) => {
    const x = padX + (idx / Math.max(samples.length - 1, 1)) * innerW;
    const ratio = Math.min(1, pt.totalBps / scaleMax);
    const y = padY + innerH * (1 - ratio);
    return { x, y };
  });

  const linePath = points
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');
  const areaPath = `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(padY + innerH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(padY + innerH).toFixed(1)} Z`;

  const lastPt = points[points.length - 1];

  return (
    <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity className="w-4 h-4 text-emerald-400" />
          <h3 className="text-sm font-semibold text-slate-100">Grafik Trafik Live (60 Detik Terakhir)</h3>
        </div>
        <div className="flex items-center gap-3 text-xs font-mono">
          <span className={currentBps > 0 ? 'text-emerald-300 font-semibold' : 'text-slate-400'}>
            Saat ini: {formatBitrateOrBps(currentBps)}
          </span>
          <span className="text-slate-500">Peak: {formatBitrateOrBps(peakBps)}</span>
          <span className="text-cyan-300">Total: {formatBytes(totalBytes)}</span>
        </div>
      </div>

      <div className="rounded-xl bg-slate-950/90 border border-slate-800/80 p-2">
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-32 block" role="img" aria-label="Live throughput graph">
          <defs>
            <linearGradient id="wgp-area-grad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10b981" stopOpacity="0.45" />
              <stop offset="100%" stopColor="#10b981" stopOpacity="0.02" />
            </linearGradient>
          </defs>

          {/* Horizontal reference gridlines */}
          {[0.25, 0.5, 0.75, 1].map((frac) => {
            const y = padY + innerH * (1 - frac);
            return (
              <line
                key={frac}
                x1={padX}
                y1={y}
                x2={width - padX}
                y2={y}
                stroke="#1e293b"
                strokeDasharray="4 4"
                strokeWidth="1"
              />
            );
          })}

          <path d={areaPath} fill="url(#wgp-area-grad)" />
          <path
            d={linePath}
            fill="none"
            stroke="#34d399"
            strokeWidth="2.2"
            strokeLinejoin="round"
            strokeLinecap="round"
          />

          {/* Live head indicator dot */}
          <circle
            cx={lastPt.x}
            cy={lastPt.y}
            r="4"
            fill={currentBps > 0 ? '#34d399' : '#64748b'}
          />
          {currentBps > 0 && (
            <circle
              cx={lastPt.x}
              cy={lastPt.y}
              r="7"
              fill="none"
              stroke="#34d399"
              strokeOpacity="0.45"
              strokeWidth="1.5"
            />
          )}
        </svg>
      </div>
    </div>
  );
}
