import React from 'react';
import {
  Activity,
  Cable,
  Lock,
  LogOut,
  Network,
  Server,
  Settings,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import { useApp } from '../context/AppContext';

export type NavTab = 'dashboard' | 'nodes' | 'tunnels' | 'settings';

interface LayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  children: React.ReactNode;
}

const navItems: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard & Topologi', icon: Network },
  { id: 'nodes', label: 'Nodes (MikroTik & Client)', icon: Server },
  { id: 'tunnels', label: 'Tunnels & Blind Relay', icon: Cable },
  { id: 'settings', label: 'Pengaturan & Keamanan', icon: Settings },
];

export function Layout({ activeTab, onSelectTab, children }: LayoutProps) {
  const { status, runtime, vaultMeta, savingVault, lockVault, logout } = useApp();

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col lg:flex-row">
      {/* Sidebar */}
      <aside className="w-full lg:w-68 bg-slate-900/90 border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col shrink-0">
        <div className="p-5 border-b border-slate-800 flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
          </div>
          <div className="min-w-0">
            <h1 className="font-bold text-base tracking-tight text-slate-50 truncate">WG-Panel</h1>
            <p className="text-xs text-slate-400 truncate">Zero-Knowledge Relay</p>
          </div>
        </div>

        <nav className="p-3 flex lg:flex-col gap-1 overflow-x-auto lg:overflow-visible flex-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onSelectTab(item.id)}
                className={`flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Zero-Knowledge Posture Footer */}
        <div className="hidden lg:block p-4 border-t border-slate-800 space-y-2 text-xs">
          <div className="flex items-center justify-between text-slate-400">
            <span>Mode Akses</span>
            {runtime.mode === 'local-ui' ? (
              <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
                Local Offline UI
              </span>
            ) : (
              <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-medium">
                VPS HTTPS
              </span>
            )}
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Vault E2EE</span>
            <span className="text-emerald-400 font-mono">AES-256-GCM v{vaultMeta?.version ?? 1}</span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>WG Keys di VPS</span>
            <span className="text-emerald-400 font-semibold">0 (Blind Relay)</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 border-b border-slate-800 bg-slate-900/50 backdrop-blur px-4 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <span className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/25">
              <Activity className="w-3.5 h-3.5" />
              Vault Unlocked (RAM Lokal)
            </span>
            {status?.security.blockLocalhost ? (
              <span className="hidden sm:inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                Anti-Localhost Aktif
              </span>
            ) : (
              <span className="hidden sm:inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-amber-500/10 text-amber-300 border border-amber-500/30">
                <ShieldAlert className="w-3.5 h-3.5" />
                Localhost Dev Mode
              </span>
            )}
            {savingVault && (
              <span className="text-xs text-cyan-400 animate-pulse">Mengenkripsi & menyinkronkan...</span>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <span className="hidden md:inline text-xs text-slate-400 mr-1">
              Admin: <strong className="text-slate-200">{status?.username}</strong>
            </span>
            <button
              onClick={lockVault}
              title="Kunci Vault (hapus kunci dari RAM browser)"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5 text-amber-400" />
              Kunci Vault
            </button>
            <button
              onClick={() => void logout()}
              title="Keluar sesi admin"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 transition-colors cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              Logout
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-7xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
