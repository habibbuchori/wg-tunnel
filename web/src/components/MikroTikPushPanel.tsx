import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  RefreshCw,
  Send,
  ShieldCheck,
  Terminal,
  Wifi,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useApp } from '../context/AppContext';
import { buildMikroTikSyncPayload } from '../generators/mikrotik';
import type {
  MikroTikSyncResult,
  MikroTikTestResult,
  NodeItem,
  VaultData,
} from '../types/vault';

interface MikroTikPushPanelProps {
  node: NodeItem;
  vault: VaultData;
  interfaceName: string;
  includeFirewall: boolean;
  includeMasquerade: boolean;
}

export function MikroTikPushPanel({
  node,
  vault,
  interfaceName,
  includeFirewall,
  includeMasquerade,
}: MikroTikPushPanelProps) {
  const { runtime, status, architectureMode, saveVault } = useApp();

  const [url, setUrl] = useState(node.mikrotikApi?.url ?? '');
  const [username, setUsername] = useState(node.mikrotikApi?.username ?? 'admin');
  const [password, setPassword] = useState(node.mikrotikApi?.password ?? '');
  const [insecureTls, setInsecureTls] = useState(node.mikrotikApi?.insecureTls ?? true);
  const [syncMode, setSyncMode] = useState<'sync' | 'full'>('sync');
  const [pruneRemoved, setPruneRemoved] = useState(false);
  const [saveCredsInVault, setSaveCredsInVault] = useState(Boolean(node.mikrotikApi?.url));

  const [testing, setTesting] = useState(false);
  const [pushing, setPushing] = useState(false);
  const [testResult, setTestResult] = useState<MikroTikTestResult | null>(null);
  const [syncResult, setSyncResult] = useState<MikroTikSyncResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  useEffect(() => {
    setUrl(node.mikrotikApi?.url ?? '');
    setUsername(node.mikrotikApi?.username ?? 'admin');
    setPassword(node.mikrotikApi?.password ?? '');
    setInsecureTls(node.mikrotikApi?.insecureTls ?? true);
    setSaveCredsInVault(Boolean(node.mikrotikApi?.url));
    setTestResult(null);
    setSyncResult(null);
    setError(null);
  }, [node.id, node.mikrotikApi]);

  const isLocalUI = runtime.mode === 'local-ui';
  const localUICmd = `wg-panel local-ui --remote https://${vault.settings.vpsPublicHost || '<VPS_PUBLIC_IP>'}:8443${runtime.basePath} --pin-sha256 ${status?.security.certFingerprintSha256 ?? '<SHA256_PIN>'}`;

  const persistCredsIfChecked = async () => {
    if (!saveCredsInVault) return;
    await saveVault((draft) => {
      const idx = draft.nodes.findIndex((n) => n.id === node.id);
      if (idx >= 0) {
        draft.nodes[idx] = {
          ...draft.nodes[idx],
          mikrotikApi: {
            url: url.trim(),
            username: username.trim(),
            password,
            interfaceName: interfaceName.trim() || undefined,
            insecureTls,
          },
        };
      }
      return draft;
    });
  };

  const handleTest = async () => {
    setError(null);
    setTestResult(null);
    if (!url.trim() || !username.trim()) {
      setError('Isi alamat IP/URL MikroTik dan username terlebih dahulu.');
      return;
    }
    setTesting(true);
    try {
      const res = await apiClient.localTestMikroTik({
        url: url.trim(),
        username: username.trim(),
        password,
        insecureTls,
      });
      setTestResult(res);
      await persistCredsIfChecked();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menghubungi REST API MikroTik.');
    } finally {
      setTesting(false);
    }
  };

  const handlePush = async () => {
    setError(null);
    setSyncResult(null);
    if (!url.trim() || !username.trim()) {
      setError('Isi alamat IP/URL MikroTik dan username terlebih dahulu.');
      return;
    }
    setPushing(true);
    try {
      await persistCredsIfChecked();
      const payload = buildMikroTikSyncPayload(
        node,
        vault,
        {
          url: url.trim(),
          username: username.trim(),
          password,
          insecureTls,
        },
        {
          interfaceName,
          includeFirewall,
          includeMasquerade,
          syncMode,
          pruneRemovedPeers: pruneRemoved,
          mode: architectureMode,
        },
      );
      const res = await apiClient.localSyncMikroTik(payload);
      setSyncResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal push konfigurasi ke MikroTik.');
    } finally {
      setPushing(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-200 flex items-start gap-2.5 leading-relaxed">
        <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
        <span>
          <strong>100% Zero-Knowledge Auto-Push:</strong> Koneksi ke MikroTik REST API (<code>/rest/...</code>) dilakukan langsung dari <strong>PC Admin via Local UI (127.0.0.1)</strong> — bukan dari VPS. Kredensial MikroTik dan kunci WireGuard tidak pernah menyentuh VPS dalam bentuk plaintext.
        </span>
      </div>

      {!isLocalUI && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2.5 text-xs text-amber-100">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-amber-200">
                Panel sedang dibuka langsung dari HTTPS VPS — jalankan Local UI di PC Anda untuk Push Langsung
              </p>
              <p className="text-amber-200/80 mt-1 leading-relaxed">
                Demi keamanan Zero-Knowledge, VPS tidak memiliki akses ke LAN MikroTik Anda dan browser memblokir CORS ke IP lokal. Jalankan perintah berikut di PC Anda (yang terhubung ke LAN kantor atau VPN WireGuard), lalu buka <code className="font-mono text-amber-100">http://127.0.0.1:8787</code>:
              </p>
            </div>
          </div>

          <div className="p-2.5 rounded-lg bg-zinc-950/90 border border-zinc-800 flex items-center justify-between gap-2">
            <code className="min-w-0 text-[11px] font-mono text-zinc-200 break-all select-all">
              {localUICmd}
            </code>
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(localUICmd);
                setCopiedCmd(true);
                window.setTimeout(() => setCopiedCmd(false), 2000);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-zinc-800 hover:bg-zinc-700 text-zinc-200 shrink-0 cursor-pointer"
            >
              {copiedCmd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedCmd ? 'Tersalin' : 'Copy'}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5 text-[11px] text-amber-200/80">
            <span>Belum punya file binary lokal di PC ini? Unduh resmi (bukan dari VPS) beserta SHA256SUMS:</span>
            <a
              href="https://github.com/habibbuchori/wg-tunnel/releases/latest"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-amber-500/20 hover:bg-amber-500/30 text-amber-100 border border-amber-400/30 font-medium"
            >
              <ExternalLink className="w-3 h-3" />
              Download .exe (GitHub Releases)
            </a>
          </div>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* MikroTik REST Target Form */}
      <div className="p-4 rounded-xl bg-zinc-950/80 border border-zinc-800 space-y-3.5">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="sm:col-span-1">
            <label className="block text-zinc-400 mb-1">Alamat MikroTik (LAN / Tunnel IP)</label>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="http://192.168.0.1 atau https://10.100.0.1"
              className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 font-mono text-zinc-100 focus:outline-none focus:border-zinc-500"
            />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Username RouterOS</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
              className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 text-zinc-100 focus:outline-none focus:border-zinc-500"
            />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Password RouterOS</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-700 text-zinc-100 focus:outline-none focus:border-zinc-500"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-zinc-300 pt-1">
          <div className="inline-flex p-0.5 rounded-lg bg-zinc-900 border border-zinc-800">
            <button
              type="button"
              onClick={() => setSyncMode('sync')}
              className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                syncMode === 'sync' ? 'bg-zinc-800 text-emerald-300' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Sync Peers, Route &amp; ACL
            </button>
            <button
              type="button"
              onClick={() => setSyncMode('full')}
              className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                syncMode === 'full' ? 'bg-zinc-800 text-emerald-300' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Full Setup (Interface + IP + Peers)
            </button>
          </div>

          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={pruneRemoved}
              onChange={(e) => setPruneRemoved(e.target.checked)}
              className="accent-emerald-500"
            />
            Hapus peer WG-Panel yang sudah dicabut
          </label>

          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={insecureTls}
              onChange={(e) => setInsecureTls(e.target.checked)}
              className="accent-emerald-500"
            />
            Izinkan SSL self-signed (www-ssl)
          </label>

          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={saveCredsInVault}
              onChange={(e) => setSaveCredsInVault(e.target.checked)}
              className="accent-emerald-500"
            />
            Simpan kredensial terenkripsi di Vault
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 pt-2 border-t border-zinc-800/80">
          <button
            type="button"
            disabled={!isLocalUI || testing || pushing}
            onClick={() => void handleTest()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700 cursor-pointer disabled:opacity-40"
          >
            {testing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Wifi className="w-3.5 h-3.5 text-sky-400" />}
            {testing ? 'Menghubungi...' : 'Tes Koneksi'}
          </button>

          <button
            type="button"
            disabled={!isLocalUI || pushing || testing}
            onClick={() => void handlePush()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer disabled:opacity-40"
          >
            {pushing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
            {pushing ? 'Mendorong ke MikroTik...' : `Push ke ${node.name} Sekarang`}
          </button>

          {!isLocalUI && saveCredsInVault && url.trim() && (
            <button
              type="button"
              onClick={() => void persistCredsIfChecked()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 cursor-pointer"
            >
              <Terminal className="w-3.5 h-3.5" />
              Simpan Alamat API ke Vault
            </button>
          )}
        </div>
      </div>

      {/* Test Connection Result */}
      {testResult && (
        <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200 space-y-1">
          <div className="flex items-center gap-2 font-semibold">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>
              Terhubung ke {testResult.identity} (RouterOS {testResult.version} · {testResult.boardName})
            </span>
          </div>
          <p className="text-emerald-200/80 font-mono text-[11px]">
            Interface WG aktif: {testResult.wireGuardInterfaces.length > 0 ? testResult.wireGuardInterfaces.join(', ') : '(belum ada)'} · Total peers: {testResult.peerCount}
          </p>
        </div>
      )}

      {/* Sync Result Log */}
      {syncResult && (
        <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-100 space-y-2">
          <div className="flex items-center gap-2 font-semibold text-emerald-300">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>
              Push berhasil ke {syncResult.routerIdentity} (RouterOS {syncResult.routerVersion})!
            </span>
          </div>
          <ul className="space-y-1 font-mono text-[11px] text-emerald-200/90">
            {syncResult.steps.map((st, idx) => (
              <li key={idx}>• {st.detail}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
