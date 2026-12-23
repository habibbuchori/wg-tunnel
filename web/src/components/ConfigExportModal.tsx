import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Check, Copy, Download, QrCode, Send, Terminal, X } from 'lucide-react';
import QRCode from 'qrcode';
import { useApp } from '../context/AppContext';
import { MikroTikPushPanel } from './MikroTikPushPanel';
import {
  generateMikroTikFullScript,
  generateMikroTikIncrementalPeerScript,
  generateMikroTikPeersSyncScript,
} from '../generators/mikrotik';
import {
  generateLinuxServerConf,
  generateWireGuardClientConf,
} from '../generators/wireguardConf';
import { computeNodePeerLinks, detectAllowedIpConflicts } from '../generators/networkUtils';
import type { NodeItem, VaultData } from '../types/vault';

export type ExportTab = 'mikrotik_full' | 'mikrotik_sync' | 'mikrotik_inc' | 'mikrotik_push' | 'client_conf' | 'linux_server';

interface ConfigExportModalProps {
  node: NodeItem | null;
  initialTab?: ExportTab;
  vault: VaultData;
  onClose: () => void;
}

export function ConfigExportModal({ node, initialTab, vault, onClose }: ConfigExportModalProps) {
  const { architectureMode } = useApp();
  const defaultTab: ExportTab =
    node?.platform === 'wg_client'
      ? 'client_conf'
      : node?.platform === 'linux_server'
      ? 'linux_server'
      : 'mikrotik_full';

  const [tab, setTab] = useState<ExportTab>(defaultTab);
  const [ifaceName, setIfaceName] = useState('');
  const [idempotent, setIdempotent] = useState(true);
  const [includeFirewall, setIncludeFirewall] = useState(true);
  const [includeMasquerade, setIncludeMasquerade] = useState(false);
  const [enableLinuxForward, setEnableLinuxForward] = useState(true);
  const [linuxOutIface, setLinuxOutIface] = useState('eth0');
  const [selectedTunnelId, setSelectedTunnelId] = useState('');
  const [copied, setCopied] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);

  const links = useMemo(
    () => (node ? computeNodePeerLinks(node, vault, architectureMode) : []),
    [node, vault, architectureMode],
  );
  const conflicts = useMemo(() => detectAllowedIpConflicts(links), [links]);

  useEffect(() => {
    if (!node) return;
    if (initialTab) {
      setTab(initialTab);
    } else {
      setTab(
        node.platform === 'wg_client'
          ? 'client_conf'
          : node.platform === 'linux_server'
          ? 'linux_server'
          : 'mikrotik_full',
      );
    }
    setIfaceName(node.mikrotikApi?.interfaceName || (node.role === 'hub' ? 'wg-pusat' : 'wg-cabang'));
    setSelectedTunnelId(links[0]?.tunnel.id ?? '');
    setCopied(false);
  }, [node, initialTab, links]);

  const content = useMemo(() => {
    if (!node || tab === 'mikrotik_push') return '';
    switch (tab) {
      case 'mikrotik_full':
        return generateMikroTikFullScript(node, vault, {
          interfaceName: ifaceName,
          includeFirewall,
          includeMasquerade,
          idempotent,
          mode: architectureMode,
        });
      case 'mikrotik_sync':
        return generateMikroTikPeersSyncScript(node, vault, {
          interfaceName: ifaceName,
          includeFirewall,
          includeMasquerade,
          idempotent,
          mode: architectureMode,
        });
      case 'mikrotik_inc': {
        const tun = links.find((l) => l.tunnel.id === selectedTunnelId)?.tunnel ?? links[0]?.tunnel;
        if (!tun) return '# Belum ada tunnel terhubung ke node ini.';
        return generateMikroTikIncrementalPeerScript(node, tun, vault, {
          interfaceName: ifaceName,
          includeFirewall,
          idempotent,
          mode: architectureMode,
        });
      }
      case 'client_conf':
        return generateWireGuardClientConf(node, vault, architectureMode);
      case 'linux_server':
        return generateLinuxServerConf(node, vault, {
          enableForwarding: enableLinuxForward,
          outInterface: linuxOutIface,
          mode: architectureMode,
        });
    }
  }, [
    node,
    vault,
    tab,
    ifaceName,
    idempotent,
    includeFirewall,
    includeMasquerade,
    selectedTunnelId,
    links,
    enableLinuxForward,
    linuxOutIface,
    architectureMode,
  ]);

  useEffect(() => {
    if (!node || tab !== 'client_conf' || !content) {
      setQrDataUrl(null);
      return;
    }
    let cancelled = false;
    QRCode.toDataURL(content, { width: 220, margin: 2, color: { dark: '#0f172a', light: '#ffffff' } })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [node, tab, content]);

  if (!node) return null;

  const fileExt = tab.startsWith('mikrotik') ? 'rsc' : 'conf';
  const safeName = node.name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
  const suffix =
    tab === 'mikrotik_inc' ? 'add-peer' : tab === 'mikrotik_sync' ? 'sync-peers' : 'wg';
  const fileName = `${safeName}-${suffix}.${fileExt}`;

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

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-start justify-center p-4 overflow-y-auto overflow-x-hidden">
      <div className="bg-zinc-900 border border-zinc-800 rounded-2xl max-w-3xl w-full min-w-0 p-6 shadow-2xl my-auto">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center">
              <Terminal className="w-4 h-4 text-cyan-400" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-zinc-100">
                Export Konfigurasi — {node.name}
              </h2>
              <p className="text-xs text-zinc-400">
                Di-generate 100% di browser lokal ({links.length} peer terhubung). Private key tidak pernah dikirim ke VPS.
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

        {links.length === 0 && (
          <div className="mb-4 p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>
              <strong>Node ini belum memiliki tunnel/peer!</strong> Hubungkan node ini lewat menu <strong>Tunnels & Blind Relay</strong> terlebih dahulu (atau aktifkan opsi auto-hubungkan saat menambah Cabang/Client) agar Anda tidak perlu copy ulang script 2 kali.
            </span>
          </div>
        )}

        {conflicts.length > 0 && (
          <div className="mb-4 p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="font-semibold text-amber-200">
                Peringatan Bentrok AllowedIPs pada Multi-Peer:
              </div>
              {conflicts.map((c) => (
                <div key={c.cidr} className="font-mono text-[11px] text-amber-100/90">
                  • {c.cidr} muncul di: {c.peerNames.join(' & ')}
                </div>
              ))}
              <div className="text-amber-200/80">
                WireGuard tidak mengizinkan subnet <code>AllowedIPs</code> yang sama pada 2 peer dalam 1 profil. Gunakan subnet LAN berbeda atau buat 2 node client terpisah (mis. <code>HP-Kantor</code> &amp; <code>HP-Rumah</code>).
              </div>
            </div>
          </div>
        )}

        {/* Tabs */}
        <div className="flex flex-wrap gap-1.5 border-b border-zinc-800 pb-3 mb-4">
          {(
            [
              ['mikrotik_full', 'MikroTik Full (.rsc)'],
              ['mikrotik_sync', 'MikroTik Sync Peers & ACL'],
              ...(architectureMode === 'zero_knowledge'
                ? ([['mikrotik_inc', 'MikroTik Tambah 1 Peer']] as Array<[ExportTab, string]>)
                : []),
              ['mikrotik_push', 'Push Langsung (API)'],
              ['client_conf', 'WireGuard Client (.conf + QR)'],
              ['linux_server', 'Linux Server (wg0.conf)'],
            ] as Array<[ExportTab, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                tab === id
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-zinc-800/70 text-zinc-400 hover:text-zinc-200 border border-transparent'
              }`}
            >
              {id === 'mikrotik_push' && <Send className="w-3 h-3" />}
              {label}
            </button>
          ))}
        </div>

        {/* Tab-specific options */}
        {tab.startsWith('mikrotik') && (
          <div className="flex flex-wrap items-center gap-4 mb-3 text-xs">
            <label className="flex items-center gap-2 text-zinc-300">
              Interface:
              <input
                type="text"
                value={ifaceName}
                onChange={(e) => setIfaceName(e.target.value)}
                className="w-32 px-2 py-1 rounded bg-zinc-950 border border-zinc-700 font-mono text-zinc-100"
              />
            </label>
            {tab !== 'mikrotik_push' && (
              <label className="flex items-center gap-1.5 text-emerald-300 cursor-pointer" title="Cek apakah interface/peer sudah ada sebelum add, otomatis set/update tanpa duplikat">
                <input
                  type="checkbox"
                  checked={idempotent}
                  onChange={(e) => setIdempotent(e.target.checked)}
                  className="accent-emerald-500"
                />
                Mode Idempotent (Aman Paste Ulang)
              </label>
            )}
            {(tab === 'mikrotik_full' || tab === 'mikrotik_sync' || tab === 'mikrotik_push') && (
              <>
                <label className="flex items-center gap-1.5 text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeFirewall}
                    onChange={(e) => setIncludeFirewall(e.target.checked)}
                    className="accent-emerald-500"
                  />
                  Firewall ACL & Auto-NAT
                </label>
                <label className="flex items-center gap-1.5 text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeMasquerade}
                    onChange={(e) => setIncludeMasquerade(e.target.checked)}
                    className="accent-emerald-500"
                  />
                  NAT Outbound WG
                </label>
              </>
            )}
            {tab === 'mikrotik_inc' && (
              <label className="flex items-center gap-2 text-zinc-300">
                Pilih Peer:
                <select
                  value={selectedTunnelId}
                  onChange={(e) => setSelectedTunnelId(e.target.value)}
                  className="px-2 py-1 rounded bg-zinc-950 border border-zinc-700 text-zinc-100"
                >
                  {links.map((l) => (
                    <option key={l.tunnel.id} value={l.tunnel.id}>
                      {l.remoteNode.name} (UDP:{l.localVpsPort})
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        )}

        {tab === 'linux_server' && (
          <div className="flex flex-wrap items-center gap-4 mb-3 text-xs">
            <label className="flex items-center gap-1.5 text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableLinuxForward}
                onChange={(e) => setEnableLinuxForward(e.target.checked)}
                className="accent-emerald-500"
              />
              Aktifkan IP Forwarding & iptables MASQUERADE
            </label>
            {enableLinuxForward && (
              <label className="flex items-center gap-2 text-zinc-300">
                Out Interface:
                <input
                  type="text"
                  value={linuxOutIface}
                  onChange={(e) => setLinuxOutIface(e.target.value)}
                  className="w-24 px-2 py-1 rounded bg-zinc-950 border border-zinc-700 font-mono text-zinc-100"
                />
              </label>
            )}
          </div>
        )}

        {tab === 'mikrotik_push' ? (
          <MikroTikPushPanel
            node={node}
            vault={vault}
            interfaceName={ifaceName}
            includeFirewall={includeFirewall}
            includeMasquerade={includeMasquerade}
          />
        ) : (
          <>
            {/* Code + Optional Local QR */}
            <div className={`grid grid-cols-1 gap-4 min-w-0 ${tab === 'client_conf' && qrDataUrl ? 'md:grid-cols-3' : ''}`}>
              <div className={`min-w-0 w-full ${tab === 'client_conf' && qrDataUrl ? 'md:col-span-2' : ''}`}>
                <pre className="w-full max-w-full p-4 rounded-xl bg-zinc-950 border border-zinc-800 text-xs font-mono text-emerald-200 overflow-x-auto max-h-80 leading-relaxed whitespace-pre">
                  {content}
                </pre>
              </div>

              {tab === 'client_conf' && qrDataUrl && (
                <div className="flex flex-col items-center justify-center p-4 rounded-xl bg-zinc-950 border border-zinc-800">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-300 mb-3">
                    <QrCode className="w-4 h-4 text-emerald-400" />
                    Scan di WireGuard Mobile
                  </div>
                  <img
                    src={qrDataUrl}
                    alt="WireGuard Config QR Code"
                    className="rounded-lg border-4 border-white w-48 h-48"
                  />
                  <p className="text-[11px] text-zinc-500 mt-2 text-center">
                    QR di-render lokal di browser (offline)
                  </p>
                </div>
              )}
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs text-zinc-500 font-mono">{fileName}</span>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => void handleCopy()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 cursor-pointer"
                >
                  {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                  {copied ? 'Tersalin!' : 'Copy Script'}
                </button>
                <button
                  type="button"
                  onClick={handleDownload}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  Download .{fileExt}
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
