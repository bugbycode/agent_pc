import { useCallback, useEffect, useState } from 'react';
import { GitBranch, Server, Shield, Terminal } from 'lucide-react';
import { ProxyServerProfile } from './model/proxyModels';
import { useProxyViewModel } from './hooks/useProxyViewModel';
import { DashboardScreen } from './screens/DashboardScreen';
import { ServersScreen } from './screens/ServersScreen';
import { RoutingScreen } from './screens/RoutingScreen';
import { LogsAndSettingsScreen } from './screens/LogsAndSettingsScreen';
import { ServerEditorDialog } from './screens/ServerEditorDialog';

type RouteKey = 'dashboard' | 'servers' | 'routing' | 'logs_settings';

const NAV_DESTINATIONS: Array<{
  route: RouteKey;
  label: string;
  icon: typeof Shield;
  testId: string;
}> = [
  { route: 'dashboard', label: '代理', icon: Shield, testId: 'nav_dashboard' },
  { route: 'servers', label: '节点', icon: Server, testId: 'nav_servers' },
  { route: 'routing', label: '分流', icon: GitBranch, testId: 'nav_routing' },
  { route: 'logs_settings', label: '日志', icon: Terminal, testId: 'nav_logs' },
];

export function App() {
  const [currentRoute, setCurrentRoute] = useState<RouteKey>('dashboard');
  const [showServerEditor, setShowServerEditor] = useState(false);
  const [editingProfile, setEditingProfile] = useState<ProxyServerProfile | null>(null);
  const [snackbarMessage, setSnackbarMessage] = useState<string | null>(null);

  const showMessage = useCallback((message: string) => {
    setSnackbarMessage(message);
  }, []);

  const openServerEditorForSetup = useCallback(() => {
    setEditingProfile(null);
    setShowServerEditor(true);
  }, []);

  useEffect(() => {
    if (!snackbarMessage) return;
    const timer = window.setTimeout(() => {
      setSnackbarMessage(null);
    }, 3600);
    return () => window.clearTimeout(timer);
  }, [snackbarMessage]);

  const vm = useProxyViewModel({
    onShowMessage: showMessage,
    onOpenServerEditorForSetup: openServerEditorForSetup,
  });

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-[#070C18] text-[#F1F5F9]">
      {/* Top Bar matching MainActivity.kt */}
      <header className="sticky top-0 z-30 flex h-[38px] w-full shrink-0 items-center justify-center border-b border-[#334155]/30 bg-[#070C18]">
        <span className="font-display text-sm font-semibold text-[#94A3B8]">NetRelay</span>
      </header>

      <div className="flex min-h-0 flex-1 pb-16 md:pb-0">
        {/* Desktop/Tablet NavigationRail */}
        <aside
          aria-label="主导航"
          className="hidden w-20 shrink-0 flex-col items-center gap-2 border-r border-[#334155]/30 bg-[#0F172A] py-4 md:flex"
        >
          {NAV_DESTINATIONS.map((dest) => {
            const selected = currentRoute === dest.route;
            const Icon = dest.icon;
            return (
              <button
                key={dest.route}
                type="button"
                onClick={() => setCurrentRoute(dest.route)}
                data-testid={dest.testId}
                className="flex w-16 cursor-pointer flex-col items-center gap-1 py-1.5 text-center transition-colors focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
              >
                <span
                  className={`flex h-8 w-14 items-center justify-center rounded-full transition-colors ${
                    selected
                      ? 'bg-[#0E7490] text-[#F1F5F9]'
                      : 'text-[#94A3B8] hover:bg-[#1E293B] hover:text-[#F1F5F9]'
                  }`}
                >
                  <Icon className="h-5 w-5" />
                </span>
                <span
                  className={`text-xs font-medium whitespace-nowrap ${
                    selected ? 'text-[#F1F5F9]' : 'text-[#94A3B8]'
                  }`}
                >
                  {dest.label}
                </span>
              </button>
            );
          })}
        </aside>

        {/* Main Content Viewport */}
        <main className="min-h-0 min-w-0 flex-1 overflow-y-auto">
          {currentRoute === 'dashboard' && (
            <DashboardScreen
              state={vm.state}
              onToggleConnection={vm.toggleConnection}
              onReconnectTunnel={() => void vm.reconnectTunnel()}
              onAutoConnectChanged={vm.setAutoConnectOnLaunch}
              onTestActiveServer={vm.testServerHandshake}
              onAddOrEditServer={() => {
                setEditingProfile(vm.state.activeServer);
                setShowServerEditor(true);
              }}
              onOpenServers={() => setCurrentRoute('servers')}
              onOpenRouting={() => setCurrentRoute('routing')}
              onOpenLogs={() => setCurrentRoute('logs_settings')}
            />
          )}

          {currentRoute === 'servers' && (
            <ServersScreen
              state={vm.state}
              onSelectServer={vm.selectServer}
              onAddServer={() => {
                setEditingProfile(null);
                setShowServerEditor(true);
              }}
              onEditServer={(profile) => {
                setEditingProfile(profile);
                setShowServerEditor(true);
              }}
              onDeleteServer={vm.deleteServer}
              onTestServer={vm.testServerHandshake}
              onReconnectServer={(serverId) => void vm.reconnectTunnel(serverId)}
            />
          )}

          {currentRoute === 'routing' && (
            <RoutingScreen
              state={vm.state}
              onDefaultModeChanged={vm.setDefaultRoutingMode}
              onSaveRule={vm.saveRoutingRule}
              onDeleteRule={vm.deleteRoutingRule}
              onToggleRuleEnabled={vm.toggleRoutingRuleEnabled}
              onQuickSetTargetRoute={vm.quickSetTargetRoute}
              onClearProbeCache={vm.clearProbeCache}
              onClearAutoRules={vm.clearAutoDetectedRules}
              onClearForcedProxyRules={vm.clearForcedProxyRules}
            />
          )}

          {currentRoute === 'logs_settings' && (
            <LogsAndSettingsScreen
              state={vm.state}
              onAutoConnectChanged={vm.setAutoConnectOnLaunch}
              onAutoStartOnBootChanged={vm.setAutoStartOnBoot}
              onBypassLanChanged={vm.setBypassLan}
              onMtuChanged={vm.setMtu}
              onClearLogs={vm.clearLogs}
            />
          )}
        </main>
      </div>

      {/* Mobile Bottom NavigationBar */}
      <nav
        aria-label="底部导航"
        className="fixed right-0 bottom-0 left-0 z-30 grid h-16 grid-cols-4 border-t border-[#334155]/40 bg-[#0F172A] md:hidden"
      >
        {NAV_DESTINATIONS.map((dest) => {
          const selected = currentRoute === dest.route;
          const Icon = dest.icon;
          return (
            <button
              key={dest.route}
              type="button"
              onClick={() => setCurrentRoute(dest.route)}
              data-testid={dest.testId}
              className="flex cursor-pointer flex-col items-center justify-center gap-1"
            >
              <span
                className={`flex h-7 w-12 items-center justify-center rounded-full transition-colors ${
                  selected ? 'bg-[#0E7490] text-[#F1F5F9]' : 'text-[#94A3B8]'
                }`}
              >
                <Icon className="h-[18px] w-[18px]" />
              </span>
              <span
                className={`text-[11px] font-medium whitespace-nowrap ${
                  selected ? 'text-[#F1F5F9]' : 'text-[#94A3B8]'
                }`}
              >
                {dest.label}
              </span>
            </button>
          );
        })}
      </nav>

      {/* Server Editor Modal */}
      {showServerEditor && (
        <ServerEditorDialog
          initialProfile={editingProfile}
          onImportCertificate={vm.importCertificate}
          onDismiss={() => setShowServerEditor(false)}
          onSave={(profile, connectNow) => {
            setShowServerEditor(false);
            void vm.saveServer(profile, connectNow);
          }}
        />
      )}

      {/* Snackbar Toast */}
      {snackbarMessage && (
        <div
          role="status"
          className="fixed bottom-20 left-1/2 z-50 -translate-x-1/2 rounded-xl border border-[#334155] bg-[#1E293B] px-4 py-2.5 text-sm text-[#F1F5F9] shadow-xl md:bottom-6"
        >
          {snackbarMessage}
        </div>
      )}
    </div>
  );
}

export default App;
