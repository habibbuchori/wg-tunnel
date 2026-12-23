import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Check, Copy, Download, QrCode, ShieldCheck, Terminal, X } from 'lucide-react';
import QRCode from 'qrcode';
import { useApp } from '../context/AppContext';
import {
  generateMikroTikFullScript,
  generateMikroTikIncrementalPeerScript,
} from '../generators/mikrotik';
import {
  generateLinuxServerConf,
  generateWireGuardClientConf,
} from '../generators/wireguardConf';
import { computeNodePeerLinks, detectAllowedIpConflicts } from '../generators/networkUtils';
import type { NodeItem, TunnelItem, VaultData } from '../types/vault';

interface TunnelConfigModalProps {
  tunnel: TunnelItem | null;
  vault: VaultData;
  onClose: () => void;
}

interface SidePanelProps {
  sideLabel: string;
  node: NodeItem;
  tunnel: TunnelItem;
  vault: VaultData;
  defaultIncremental: boolean;
}

function SideConfigCard({
  sideLabel,
  node,
  tunnel,
  vault,
  defaultIncremental,
}: SidePanelProps) {
  const { architectureMode } = useApp();
  const [mkMode, setMkMode] = useState<'inc' | 'full'>(
    architectureMode === 'vps_hub' ? 'full' : defaultIncremental ? 'inc' : 'full',
  );
  const [ifaceName, setIfaceName] = useState(
    node.mikrotikApi?.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'),
  );
  const [includeFirewall, setIncludeFirewall] = useState(true);
  const [copied, setCopied] = useState(false);
  const [qrUrl, setQrUrl] = useState<string | null>(null);

  useEffect(() => {
    setMkMode(architectureMode === 'vps_hub' ? 'full' : defaultIncremental ? 'inc' : 'full');
    setIfaceName(node.mikrotikApi?.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'));
    setCopied(false);
  }, [node.id, node.role, node.mikrotikApi?.interfaceName, tunnel.id, defaultIncremental, architectureMode]);

  const links = useMemo(
    () => computeNodePeerLinks(node, vault, architectureMode),
    [node, vault, architectureMode],
  );
  const conflicts = useMemo(() => detectAllowedIpConflicts(links), [links]);

  const content = useMemo(() => {
    if (node.platform === 'wg_client') {
      return generateWireGuardClientConf(node, vault, architectureMode);
    }
    if (node.platform === 'linux_server') {
      return generateLinuxServerConf(node, vault, {
        enableForwarding: node.role === 'hub',
        mode: architectureMode,
      });
    }
    if (mkMode === 'inc' && architectureMode === 'zero_knowledge') {
      return generateMikroTikIncrementalPeerScript(node, tunnel, vault, {
        interfaceName: ifaceName,
        includeFirewall,
        idempotent: true,
        mode: architectureMode,
      });
    }
    return generateMikroTikFullScript(node, vault, {
      interfaceName: ifaceName,
      includeFirewall,
      idempotent: true,
      mode: architectureMode,
    });
  }, [node, tunnel, vault, mkMode, ifaceName, includeFirewall, architectureMode]);

  useEffect(() => {
    if (node.platform !== 'wg_client' || !content) {
      setQrUrl(null);
      return;
    }
    let cancelled = false;
    QRCode.toDataURL(content, { width: 200, margin: 2, color: { dark: '#0f172a', light: '#ffffff' } })
      .then((u) => {
        if (!cancelled) setQrUrl(u);
      })
      .catch(() => {
        if (!cancelled) setQrUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [node.platform, content]);

  const ext = node.platform === 'mikrotik_v7' ? 'rsc' : 'conf';
  const safeName = node.name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
  const fileName = `${safeName}-${node.platform === 'mikrotik_v7' && mkMode === 'inc' ? 'peer' : 'wg'}.${ext}`;

  const handleCopy = async () => {
    await navigator.clipboard.writeText(content);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(url);
  };

  const vpsPort = tunnel.nodeAId === node.id ? tunnel.portA : tunnel.portB;

  return (
    <div className="bg-zinc-950/80 border border-zinc-800 rounded-xl p-4 flex flex-col gap-3 min-w-0">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-semibold uppercase">
              {sideLabel}
            </span>
            <h3 className="text-sm font-semibold text-zinc-100 truncate">{node.name}</h3>
          </div>
          <p className="text-[11px] font-mono text-zinc-400 mt-1">
            {node.tunnelIp} → VPS UDP:{vpsPort} ·{' '}
            {node.platform === 'mikrotik_v7'
              ? 'MikroTik ROS v7'
              : node.platform === 'linux_server'
              ? 'Linux wg0.conf'
              : 'WireGuard Client'}
          </p>
        </div>
      </div>

      {node.platform === 'mikrotik_v7' && (
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <button
            type="button"
            onClick={() => setMkMode('inc')}
            className={`px-2.5 py-1 rounded-md font-medium border cursor-pointer ${
              mkMode === 'inc'
                ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                : 'bg-zinc-900 text-zinc-400 border-zinc-800 hover:text-zinc-200'
            }`}
          >
            Tambah/Update 1 Peer
          </button>
          <button
            type="button"
            onClick={() => setMkMode('full')}
            className={`px-2.5 py-1 rounded-md font-medium border cursor-pointer ${
              mkMode === 'full'
                ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                : 'bg-zinc-900 text-zinc-400 border-zinc-800 hover:text-zinc-200'
            }`}
          >
            Full Setup Awal (.rsc)
          </button>
          <input
            type="text"
            value={ifaceName}
            onChange={(e) => setIfaceName(e.target.value)}
            title="Nama interface WireGuard di MikroTik"
            className="w-24 px-2 py-1 rounded bg-zinc-900 border border-zinc-700 font-mono text-zinc-200"
          />
          {(mkMode === 'full' || node.role === 'hub') && (
            <label className="flex items-center gap-1 text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={includeFirewall}
                onChange={(e) => setIncludeFirewall(e.target.checked)}
                className="accent-emerald-500"
              />
              Firewall
            </label>
          )}
        </div>
      )}

      {conflicts.length > 0 && (
        <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-200 flex items-start gap-2">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
          <span>
            <strong>Bentrok AllowedIPs:</strong>{' '}
            {conflicts.map((c) => `${c.cidr} (${c.peerNames.join(' & ')})`).join('; ')}. Gunakan subnet LAN berbeda atau buat 2 node client terpisah agar profil WireGuard tidak konflik.
          </span>
        </div>
      )}

      {node.platform === 'wg_client' && qrUrl && (
        <div className="flex flex-col items-center py-3 px-4 rounded-lg bg-zinc-900/90 border border-zinc-800">
          <div className="flex items-center gap-1.5 text-xs font-medium text-emerald-300 mb-2">
            <QrCode className="w-4 h-4" />
            Scan Langsung di WireGuard HP
          </div>
          <img
            src={qrUrl}
            alt={`QR ${node.name}`}
            className="rounded-lg border-4 border-white w-44 h-44"
          />
        </div>
      )}

      <pre className="w-full max-w-full min-w-0 p-3 rounded-lg bg-zinc-900 border border-zinc-800 text-[11px] font-mono text-emerald-200 overflow-x-auto max-h-60 leading-relaxed whitespace-pre flex-1">
        {content}
      </pre>

      <div className="flex items-center justify-between gap-2 pt-1">
        <span className="text-[10px] font-mono text-zinc-500 truncate">{fileName}</span>
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Tersalin!' : 'Copy'}
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            .{ext}
          </button>
        </div>
      </div>
    </div>
  );
}

export function TunnelConfigModal({ tunnel, vault, onClose }: TunnelConfigModalProps) {
  if (!tunnel) return null;

  const nodeA = vault.nodes.find((n) => n.id === tunnel.nodeAId);
  const nodeB = vault.nodes.find((n) => n.id === tunnel.nodeBId);
  if (!nodeA || !nodeB) return null;

  // If Node A (Hub) already has multiple tunnels, default to Incremental Add/Update 1 Peer;
  // if this is its very first tunnel, default to Full Setup so admin doesn't miss interface creation!
  const nodeATunnelCount = vault.tunnels.filter(
    (t) => t.nodeAId === nodeA.id || t.nodeBId === nodeA.id,
  ).length;

  return (
    <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-start justify-center p-4 overflow-y-auto overflow-x-hidden">
      <div className="bg-zinc-900 border border-zinc-800 rounded-2xl max-w-5xl w-full min-w-0 p-5 sm:p-6 shadow-2xl my-auto space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center shrink-0">
              <Terminal className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-zinc-100">
                Pasang Konfigurasi Kedua Sisi (1 Layar)
              </h2>
              <p className="text-xs text-zinc-400">
                Tunnel <span className="text-zinc-200 font-medium">{nodeA.name}</span> ↔{' '}
                <span className="text-zinc-200 font-medium">{nodeB.name}</span> · VPS Blind Relay UDP{' '}
                <span className="font-mono text-cyan-300">
                  {tunnel.portA}↔{tunnel.portB}
                </span>
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-200 flex items-start gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>
            <strong>Anti-Duplikat & 1 Layar:</strong> Script MikroTik sudah <strong>idempotent</strong> — aman di-paste ulang berkali-kali (otomatis <em>add</em> jika baru atau <em>set/update</em> jika peer sudah ada, tanpa error <code>already exists</code>).
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <SideConfigCard
            sideLabel="Sisi A"
            node={nodeA}
            tunnel={tunnel}
            vault={vault}
            defaultIncremental={nodeATunnelCount > 1}
          />
          <SideConfigCard
            sideLabel="Sisi B"
            node={nodeB}
            tunnel={tunnel}
            vault={vault}
            defaultIncremental={false}
          />
        </div>

        <div className="flex justify-end pt-1">
          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2 rounded-lg text-xs font-semibold bg-zinc-800 hover:bg-zinc-700 text-zinc-100 cursor-pointer"
          >
            Selesai
          </button>
        </div>
      </div>
    </div>
  );
}
