import React from 'react';
import {
  Activity,
  Cable,
  Layers,
  Lock,
  LogOut,
  Network,
  Server,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { formatRemainingDuration } from '../crypto/quickUnlock';

export type NavTab = 'dashboard' | 'monitoring' | 'groups' | 'nodes' | 'tunnels' | 'settings';

interface LayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  children: React.ReactNode;
}

const navItems: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard', icon: Network },
  { id: 'monitoring', label: 'Monitoring', icon: Activity },
  { id: 'groups', label: 'Grup Tunnel', icon: Layers },
  { id: 'nodes', label: 'Nodes', icon: Server },
  { id: 'tunnels', label: 'Tunnels', icon: Cable },
  { id: 'settings', label: 'Pengaturan', icon: Settings },
];

export function Layout({ activeTab, onSelectTab, children }: LayoutProps) {
  const {
    status,
    runtime,
    architectureMode,
    vaultMeta,
    savingVault,
    sessionRemainingSec,
    vaultAutoLockMinutes,
    lockVault,
    logout,
  } = useApp();

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex flex-col">
      {/* Sticky Minimal Topbar */}
      <header className="sticky top-0 z-30 bg-zinc-950/85 backdrop-blur-md border-b border-zinc-800/80">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 h-15 flex items-center justify-between gap-4">
          {/* Left: Brand + Horizontal Navigation */}
          <div className="flex items-center gap-6 min-w-0">
            <button
              type="button"
              onClick={() => onSelectTab('dashboard')}
              className="flex items-center gap-2.5 shrink-0 cursor-pointer group"
            >
              <div className="w-8 h-8 rounded-lg bg-zinc-900 border border-zinc-800 flex items-center justify-center group-hover:border-zinc-700 transition-colors">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
              </div>
              <span className="font-semibold text-sm tracking-tight text-zinc-100">WG-Panel</span>
            </button>

            <div className="hidden md:block h-5 w-px bg-zinc-800/90" />

            <nav className="hidden md:flex items-center gap-1" aria-label="Main navigation">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onSelectTab(item.id)}
                    className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-[13px] font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-zinc-800/90 text-zinc-50'
                        : 'text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900'
                    }`}
                  >
                    <Icon className={`w-3.5 h-3.5 ${active ? 'text-emerald-400' : 'text-zinc-500'}`} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Right: Quiet Status & Session Actions */}
          <div className="flex items-center gap-2 shrink-0">
            {savingVault ? (
              <span className="text-xs text-emerald-400/90 animate-pulse mr-1">Menyimpan...</span>
            ) : (
              <span
                title={`Vault E2EE AES-256-GCM v${vaultMeta?.version ?? 1} · 0 WG Keys di VPS${sessionRemainingSec !== null ? ` · Sisa sesi ${formatRemainingDuration(sessionRemainingSec)}` : ''}`}
                className="hidden sm:inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-zinc-900 text-zinc-400 border border-zinc-800/90"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                <span>E2EE v{vaultMeta?.version ?? 1}</span>
                {sessionRemainingSec !== null && (
                  <span className="hidden lg:inline text-zinc-500 font-mono">
                    · {formatRemainingDuration(sessionRemainingSec)}
                  </span>
                )}
                {runtime.mode === 'local-ui' && (
                  <span className="text-emerald-400 font-medium">· Local UI</span>
                )}
              </span>
            )}

            <span className="hidden xl:inline text-xs text-zinc-500 px-1.5">
              {status?.username}
            </span>

            <button
              type="button"
              onClick={lockVault}
              title={`Kunci Vault (hapus kunci dari RAM browser · auto-lock ${vaultAutoLockMinutes} mnt)`}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-zinc-300 hover:text-zinc-100 bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 transition-colors cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5 text-zinc-400" />
              <span className="hidden sm:inline">Kunci</span>
            </button>
            <button
              type="button"
              onClick={() => void logout()}
              title="Keluar sesi admin"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-zinc-400 hover:text-rose-300 hover:bg-rose-500/10 border border-transparent hover:border-rose-500/20 transition-colors cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Keluar</span>
            </button>
          </div>
        </div>

        {/* Mobile Horizontal Navigation Strip */}
        <nav className="md:hidden border-t border-zinc-800/70 px-3 py-1.5 flex items-center gap-1 overflow-x-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors cursor-pointer ${
                  active
                    ? 'bg-zinc-800 text-zinc-50'
                    : 'text-zinc-400 hover:text-zinc-100'
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${active ? 'text-emerald-400' : 'text-zinc-500'}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </header>

      {/* Spacious Full-Width Content Container */}
      <main className="flex-1 w-full max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-6 lg:py-8">
        {children}
      </main>

      {/* Subtle Quiet Footer */}
      <footer className="border-t border-zinc-900 mt-auto">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500">
          <span>
            {architectureMode === 'vps_hub'
              ? 'VPS Hub WireGuard (Userspace) · 1 Peer di Pusat · Vault E2EE'
              : 'Zero-Knowledge Blind UDP Relay · 0 WireGuard Keys di VPS'}
          </span>
          <div className="flex items-center gap-3 font-mono">
            <span>{runtime.mode === 'local-ui' ? 'Local Offline UI' : 'VPS HTTPS TLS 1.3'}</span>
            <span>·</span>
            <span>{status?.security.blockLocalhost ? 'Anti-Localhost Aktif' : 'Localhost Dev Mode'}</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
