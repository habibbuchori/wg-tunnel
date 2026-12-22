import { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { AppProvider, useApp } from './context/AppContext';
import { ConfigExportModal, type ExportTab } from './components/ConfigExportModal';
import { Layout, type NavTab } from './components/Layout';
import { DashboardPage } from './pages/DashboardPage';
import { GroupsPage } from './pages/GroupsPage';
import { LoginPage } from './pages/LoginPage';
import { MonitoringPage } from './pages/MonitoringPage';
import { NodesPage } from './pages/NodesPage';
import { SettingsPage } from './pages/SettingsPage';
import { SetupWizard } from './pages/SetupWizard';
import { TunnelsPage } from './pages/TunnelsPage';
import { VaultUnlockPage } from './pages/VaultUnlockPage';
import type { NodeItem } from './types/vault';

function readHashTab(): NavTab {
  const h = window.location.hash.replace(/^#\/?/, '');
  if (h === 'monitoring' || h === 'groups' || h === 'nodes' || h === 'tunnels' || h === 'settings') return h;
  return 'dashboard';
}

function MainApp() {
  const { loading, error, status, vault, refreshStatus } = useApp();
  const [activeTab, setActiveTab] = useState<NavTab>(readHashTab);
  const [exportNode, setExportNode] = useState<NodeItem | null>(null);
  const [exportInitialTab, setExportInitialTab] = useState<ExportTab | undefined>(undefined);
  const [monitoringNodeId, setMonitoringNodeId] = useState<string | null>(null);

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

  const openExport = (node: NodeItem, initialTab?: ExportTab) => {
    setExportInitialTab(initialTab);
    setExportNode(node);
  };

  const openMonitoring = (nodeId?: string) => {
    setMonitoringNodeId(nodeId ?? null);
    navigate('monitoring');
  };

  return (
    <>
      <Layout activeTab={activeTab} onSelectTab={navigate}>
        {activeTab === 'dashboard' && (
          <DashboardPage
            onNavigate={navigate}
            onExportNode={(n) => openExport(n)}
            onOpenMonitoring={openMonitoring}
          />
        )}
        {activeTab === 'monitoring' && (
          <MonitoringPage
            initialNodeId={monitoringNodeId}
            onClearInitialNode={() => setMonitoringNodeId(null)}
          />
        )}
        {activeTab === 'groups' && (
          <GroupsPage
            onSyncHub={(hub) => openExport(hub, 'mikrotik_sync')}
            onPushHub={(hub) => openExport(hub, 'mikrotik_push')}
          />
        )}
        {activeTab === 'nodes' && (
          <NodesPage
            onExportNode={(n) => openExport(n)}
            onPushMikroTik={(n) => openExport(n, 'mikrotik_push')}
            onOpenMonitoring={openMonitoring}
          />
        )}
        {activeTab === 'tunnels' && <TunnelsPage />}
        {activeTab === 'settings' && <SettingsPage />}
      </Layout>

      <ConfigExportModal
        node={exportNode}
        initialTab={exportInitialTab}
        vault={vault}
        onClose={() => {
          setExportNode(null);
          setExportInitialTab(undefined);
        }}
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
