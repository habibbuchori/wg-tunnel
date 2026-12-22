import { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { AppProvider, useApp } from './context/AppContext';
import { ConfigExportModal } from './components/ConfigExportModal';
import { Layout, type NavTab } from './components/Layout';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { NodesPage } from './pages/NodesPage';
import { SettingsPage } from './pages/SettingsPage';
import { SetupWizard } from './pages/SetupWizard';
import { TunnelsPage } from './pages/TunnelsPage';
import { VaultUnlockPage } from './pages/VaultUnlockPage';
import type { NodeItem } from './types/vault';

function readHashTab(): NavTab {
  const h = window.location.hash.replace(/^#\/?/, '');
  if (h === 'nodes' || h === 'tunnels' || h === 'settings') return h;
  return 'dashboard';
}

function MainApp() {
  const { loading, error, status, vault, refreshStatus } = useApp();
  const [activeTab, setActiveTab] = useState<NavTab>(readHashTab);
  const [exportNode, setExportNode] = useState<NodeItem | null>(null);

  useEffect(() => {
    const onHash = () => setActiveTab(readHashTab());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigate = (tab: NavTab) => {
    window.location.hash = `#/${tab}`;
    setActiveTab(tab);
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-zinc-950 flex items-center justify-center text-zinc-400 text-sm">
        Menghubungi WG-Panel...
      </div>
    );
  }

  if (!status) {
    return (
      <div className="min-h-screen bg-zinc-950 flex items-center justify-center p-4">
        <div className="max-w-md w-full bg-zinc-900/80 border border-zinc-800 rounded-2xl p-6 text-center space-y-4">
          <ShieldAlert className="w-9 h-9 text-rose-400 mx-auto" />
          <h1 className="text-base font-semibold text-zinc-100">Akses Ditolak atau VPS Tidak Terjangkau</h1>
          <p className="text-sm text-zinc-400">
            {error || 'Pastikan koneksi HTTPS aktif dan IP Anda diizinkan (bukan localhost VPS).'}
          </p>
          <button
            onClick={() => void refreshStatus()}
            className="px-4 py-2 rounded-lg text-sm font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 cursor-pointer"
          >
            Coba Lagi
          </button>
        </div>
      </div>
    );
  }

  if (!status.initialized) {
    return <SetupWizard />;
  }

  if (!status.authenticated) {
    return <LoginPage />;
  }

  if (!vault) {
    return <VaultUnlockPage />;
  }

  return (
    <>
      <Layout activeTab={activeTab} onSelectTab={navigate}>
        {activeTab === 'dashboard' && (
          <DashboardPage onNavigate={navigate} onExportNode={setExportNode} />
        )}
        {activeTab === 'nodes' && <NodesPage onExportNode={setExportNode} />}
        {activeTab === 'tunnels' && <TunnelsPage />}
        {activeTab === 'settings' && <SettingsPage />}
      </Layout>

      <ConfigExportModal
        node={exportNode}
        vault={vault}
        onClose={() => setExportNode(null)}
      />
    </>
  );
}

export default function App() {
  return (
    <AppProvider>
      <MainApp />
    </AppProvider>
  );
}
