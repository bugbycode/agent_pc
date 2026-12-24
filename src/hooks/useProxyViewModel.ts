import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { proxyConfigRepository, ProxyConfigRepository } from '../data/proxyConfigRepository';
import {
  ConnectionStatus,
  DEFAULT_ROUTING_MODE_META,
  DefaultRoutingMode,
  getServerEndpoint,
  hasServerClientCertificate,
  INITIAL_TUNNEL_SNAPSHOT,
  LogLevel,
  PROXY_PROTOCOL_META,
  ProxyLogEntry,
  ProxyProtocol,
  ProxyServerProfile,
  ProxySettings,
  ROUTING_RULE_ACTION_META,
  RouteTraceRecord,
  RoutingRule,
  RoutingRuleAction,
  TrafficSnapshot,
  TunnelSnapshot,
} from '../model/proxyModels';
import { ProxyTelemetryBus } from '../proxy/proxyTelemetryBus';
import {
  clearDaemonLogs,
  clearDaemonProbes,
  ensureDaemonTunnelsAlive,
  fetchDaemonStatus,
  pushDaemonConfig,
  reconnectDaemonTunnel,
  startDaemonTunnel,
  stopDaemonTunnel,
  testServerHandshake,
} from '../proxy/proxyTunnelClient';
import { RoutingRuleMatcher } from '../proxy/routingEngine';

export interface ProxyUiState {
  servers: ProxyServerProfile[];
  activeServerId: string | null;
  activeServer: ProxyServerProfile | null;
  settings: ProxySettings;
  routingRules: RoutingRule[];
  routeRecords: RouteTraceRecord[];
  traffic: TrafficSnapshot;
  tunnels: Record<string, TunnelSnapshot>;
  activeTunnel: TunnelSnapshot;
  logs: ProxyLogEntry[];
  testingServerIds: Set<string>;
  testFeedback: string | null;
  hasAttemptedAutoConnect: boolean;
}

export function useProxyViewModel(options: {
  onShowMessage: (message: string) => void;
  onOpenServerEditorForSetup: () => void;
}) {
  const { onShowMessage, onOpenServerEditorForSetup } = options;

  const [servers, setServers] = useState<ProxyServerProfile[]>(() =>
    proxyConfigRepository.getServers()
  );
  const [activeServerId, setActiveServerId] = useState<string | null>(() =>
    proxyConfigRepository.getActiveServerId()
  );
  const [settings, setSettings] = useState<ProxySettings>(() =>
    proxyConfigRepository.getSettings()
  );
  const [routingRules, setRoutingRules] = useState<RoutingRule[]>(() =>
    proxyConfigRepository.getRoutingRules()
  );
  const [telemetry, setTelemetry] = useState(() => ProxyTelemetryBus.getSnapshot());
  const [testingServerIds, setTestingServerIds] = useState<Set<string>>(() => new Set());
  const [testFeedback, setTestFeedback] = useState<string | null>(null);
  const [hasAttemptedAutoConnect, setHasAttemptedAutoConnect] = useState(false);

  const pollTimerRef = useRef<number | null>(null);
  const autoConnectRanRef = useRef(false);
  const transitionSeqRef = useRef(0);

  const activeServer = useMemo(
    () => servers.find((s) => s.id === activeServerId) ?? servers[0] ?? null,
    [servers, activeServerId]
  );

  useEffect(() => {
    return ProxyTelemetryBus.subscribe((next) => {
      setTelemetry({ ...next });
    });
  }, []);

  const stopStatusPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const syncOnceFromDaemon = useCallback(async () => {
    const seqAtStart = transitionSeqRef.current;
    const snap = await fetchDaemonStatus();
    if (!snap || !snap.ok) return null;

    if (snap.autoRuleUpdates && snap.autoRuleUpdates.length > 0) {
      let latestRules = proxyConfigRepository.getRoutingRules();
      for (const upd of snap.autoRuleUpdates) {
        latestRules = proxyConfigRepository.saveAutoDetectedRule(
          upd.pattern,
          upd.action,
          upd.note
        );
      }
      setRoutingRules(latestRules);
      void pushDaemonConfig(proxyConfigRepository.getSettings(), latestRules);
    }

    if (seqAtStart === transitionSeqRef.current) {
      ProxyTelemetryBus.syncFromDaemon(snap.traffic, snap.logs, snap.routeRecords, snap.tunnels);
    }
    return snap;
  }, []);

  const startStatusPolling = useCallback(() => {
    stopStatusPolling();
    void syncOnceFromDaemon();
    pollTimerRef.current = window.setInterval(() => {
      void syncOnceFromDaemon();
    }, 700);
  }, [stopStatusPolling, syncOnceFromDaemon]);

  useEffect(() => {
    const handleForeground = () => {
      if (document.visibilityState === 'visible') {
        void ensureDaemonTunnelsAlive().then(() => syncOnceFromDaemon());
      }
    };
    const handleFocus = () => {
      void ensureDaemonTunnelsAlive().then(() => syncOnceFromDaemon());
    };
    window.addEventListener('focus', handleFocus);
    document.addEventListener('visibilitychange', handleForeground);
    return () => {
      window.removeEventListener('focus', handleFocus);
      document.removeEventListener('visibilitychange', handleForeground);
      stopStatusPolling();
    };
  }, [stopStatusPolling, syncOnceFromDaemon]);

  const stopTunnel = useCallback(async () => {
    transitionSeqRef.current += 1;
    await stopDaemonTunnel();
    await syncOnceFromDaemon();
    ProxyTelemetryBus.setDisconnected(null);
  }, [syncOnceFromDaemon]);

  const startTunnelWithProfile = useCallback(
    async (profile: ProxyServerProfile) => {
      transitionSeqRef.current += 1;
      const endpoint = getServerEndpoint(profile);
      const protoMeta = PROXY_PROTOCOL_META[profile.protocol];
      const currentSettings = proxyConfigRepository.getSettings();
      const currentRules = proxyConfigRepository.getRoutingRules();

      ProxyTelemetryBus.setConnecting(profile.name, endpoint, profile.protocol);
      ProxyTelemetryBus.log(
        LogLevel.INFO,
        'ENGINE',
        `正在启动桌面混合代理 (${protoMeta.displayName} @ ${endpoint}), 默认分流=${DEFAULT_ROUTING_MODE_META[currentSettings.defaultRoutingMode].label}`
      );

      const startResult = await startDaemonTunnel(profile, currentSettings, currentRules);
      await syncOnceFromDaemon();

      if (!startResult.ok) {
        const msg = startResult.error || '启动桌面代理失败';
        ProxyTelemetryBus.setDisconnected(msg);
        return;
      }

      startStatusPolling();
    },
    [startStatusPolling, syncOnceFromDaemon]
  );

  const requestStartVpn = useCallback(
    async (overrideProfile?: ProxyServerProfile) => {
      const target = overrideProfile ?? proxyConfigRepository.getActiveServer();
      if (!target) {
        onShowMessage('请先添加并配置代理服务端节点');
        onOpenServerEditorForSetup();
        return;
      }
      if (!target.host.trim() || target.port < 1 || target.port > 65535) {
        onShowMessage('服务端地址或端口无效');
        return;
      }
      if (target.protocol === ProxyProtocol.MTLS_MUX && !hasServerClientCertificate(target)) {
        onShowMessage('mTLS 加密隧道节点需要先导入客户端证书 (.p12 / .pfx)');
        onOpenServerEditorForSetup();
        return;
      }
      await startTunnelWithProfile(target);
    },
    [onOpenServerEditorForSetup, onShowMessage, startTunnelWithProfile]
  );

  useEffect(() => {
    if (autoConnectRanRef.current) return;
    autoConnectRanRef.current = true;

    const bootstrap = async () => {
      const { hydrated } = await proxyConfigRepository.hydrateFromServer();
      if (hydrated) {
        setServers(proxyConfigRepository.getServers());
        setActiveServerId(proxyConfigRepository.getActiveServerId());
        setSettings(proxyConfigRepository.getSettings());
        setRoutingRules(proxyConfigRepository.getRoutingRules());
      }

      const daemonSnap = await syncOnceFromDaemon();
      setHasAttemptedAutoConnect(true);
      startStatusPolling();

      if (
        daemonSnap &&
        (daemonSnap.traffic.status === ConnectionStatus.CONNECTED ||
          daemonSnap.traffic.status === ConnectionStatus.CONNECTING)
      ) {
        return;
      }

      const initSettings = proxyConfigRepository.getSettings();
      const initServer = proxyConfigRepository.getActiveServer();

      if (initServer && initSettings.autoConnectOnLaunch) {
        ProxyTelemetryBus.log(
          LogLevel.INFO,
          'AUTO',
          `检测到已启用启动自动代理，准备连接 ${initServer.name} (${getServerEndpoint(initServer)})`
        );
        void requestStartVpn(initServer);
      }
    };

    void bootstrap();
  }, [requestStartVpn, startStatusPolling, syncOnceFromDaemon]);

  const toggleConnection = useCallback(() => {
    const status = ProxyTelemetryBus.getSnapshot().traffic.status;
    if (status === ConnectionStatus.CONNECTED || status === ConnectionStatus.CONNECTING) {
      void stopTunnel();
    } else {
      void requestStartVpn();
    }
  }, [requestStartVpn, stopTunnel]);

  const importCertificate = useCallback(async (file: File, prefix: 'client' | 'ca') => {
    return proxyConfigRepository.importCertificateFile(file, prefix);
  }, []);

  const saveServer = useCallback(
    async (profile: ProxyServerProfile, connectNow = false) => {
      const updated = proxyConfigRepository.saveServer(profile, true);
      setServers(updated);
      setActiveServerId(profile.id || updated[0]?.id || null);
      ProxyTelemetryBus.log(
        LogLevel.INFO,
        'CONFIG',
        `已保存节点: ${profile.name} (${PROXY_PROTOCOL_META[profile.protocol].displayName} ${getServerEndpoint(profile)})`
      );
      if (connectNow || ProxyTelemetryBus.getSnapshot().traffic.status === ConnectionStatus.CONNECTED) {
        await requestStartVpn(profile);
      }
    },
    [requestStartVpn]
  );

  const selectServer = useCallback(
    async (serverId: string) => {
      proxyConfigRepository.setActiveServer(serverId);
      setActiveServerId(serverId);
      const selected = proxyConfigRepository.getActiveServer();
      if (selected) {
        ProxyTelemetryBus.log(LogLevel.INFO, 'CONFIG', `已切换当前节点为 ${selected.name}`);
        if (ProxyTelemetryBus.getSnapshot().traffic.status === ConnectionStatus.CONNECTED) {
          await requestStartVpn(selected);
        }
      }
    },
    [requestStartVpn]
  );

  const deleteServer = useCallback(
    async (serverId: string) => {
      const wasActive = activeServerId === serverId;
      const updated = proxyConfigRepository.deleteServer(serverId);
      setServers(updated);
      setActiveServerId(proxyConfigRepository.getActiveServerId());

      const nextActive = proxyConfigRepository.getActiveServer();
      const trafficStatus = ProxyTelemetryBus.getSnapshot().traffic.status;
      const vpnRunning =
        trafficStatus === ConnectionStatus.CONNECTED ||
        trafficStatus === ConnectionStatus.CONNECTING;
      if (wasActive && vpnRunning) {
        if (nextActive) {
          await requestStartVpn(nextActive);
        } else {
          await stopTunnel();
        }
      }
      void syncOnceFromDaemon();
    },
    [activeServerId, requestStartVpn, stopTunnel, syncOnceFromDaemon]
  );

  const reconnectTunnel = useCallback(
    async (serverId?: string) => {
      const targetId = serverId ?? activeServer?.id;
      if (!targetId) return;
      const result = await reconnectDaemonTunnel(targetId);
      if (!result.ok && result.error) {
        onShowMessage(result.error);
      }
      await syncOnceFromDaemon();
    },
    [activeServer, onShowMessage, syncOnceFromDaemon]
  );

  const handleTestServerHandshake = useCallback(
    async (profile: ProxyServerProfile) => {
      setTestingServerIds((prev) => new Set(prev).add(profile.id));
      let result: Awaited<ReturnType<typeof testServerHandshake>>;
      try {
        result = await testServerHandshake(profile, 5000);
      } finally {
        setTestingServerIds((prev) => {
          const next = new Set(prev);
          next.delete(profile.id);
          return next;
        });
      }

      if (result.ok) {
        const latency = result.latencyMs ?? 1;
        setServers(proxyConfigRepository.updateServerLatency(profile.id, latency));
        const msg = `${profile.name} 握手成功 (${latency} ms)`;
        setTestFeedback(msg);
        ProxyTelemetryBus.log(LogLevel.PROTOCOL, 'PROBE', msg);
        onShowMessage(msg);
      } else {
        setServers(proxyConfigRepository.updateServerLatency(profile.id, null));
        const msg = `${profile.name} 连接失败: ${result.error || '无法到达服务端'}`;
        setTestFeedback(msg);
        ProxyTelemetryBus.log(LogLevel.ERROR, 'PROBE', msg);
        onShowMessage(msg);
      }
    },
    [onShowMessage]
  );

  const setAutoConnectOnLaunch = useCallback((enabled: boolean) => {
    const next = proxyConfigRepository.updateSettings((prev) => ({
      ...prev,
      autoConnectOnLaunch: enabled,
    }));
    setSettings(next);
    void pushDaemonConfig(next, proxyConfigRepository.getRoutingRules());
  }, []);

  const setAutoStartOnBoot = useCallback((enabled: boolean) => {
    const next = proxyConfigRepository.updateSettings((prev) => ({
      ...prev,
      autoStartOnBoot: enabled,
    }));
    setSettings(next);
    void pushDaemonConfig(next, proxyConfigRepository.getRoutingRules());
  }, []);

  const setBypassLan = useCallback((enabled: boolean) => {
    const next = proxyConfigRepository.updateSettings((prev) => ({
      ...prev,
      bypassLan: enabled,
    }));
    setSettings(next);
    void pushDaemonConfig(next, proxyConfigRepository.getRoutingRules());
  }, []);

  const setMtu = useCallback((mtu: number) => {
    const next = proxyConfigRepository.updateSettings((prev) => ({
      ...prev,
      mtu: Math.min(1500, Math.max(1280, mtu)),
    }));
    setSettings(next);
    void pushDaemonConfig(next, proxyConfigRepository.getRoutingRules());
  }, []);

  const setDefaultRoutingMode = useCallback((mode: DefaultRoutingMode) => {
    const next = proxyConfigRepository.updateSettings((prev) => ({
      ...prev,
      defaultRoutingMode: mode,
    }));
    setSettings(next);
    void pushDaemonConfig(next, proxyConfigRepository.getRoutingRules());
    ProxyTelemetryBus.log(
      LogLevel.INFO,
      '分流',
      `默认分流策略切换为: ${DEFAULT_ROUTING_MODE_META[mode].label}`
    );
  }, []);

  const saveRoutingRule = useCallback((rule: RoutingRule) => {
    const cleanPattern = RoutingRuleMatcher.normalizePattern(rule.pattern);
    const isAuto = rule.action === RoutingRuleAction.AUTO && rule.autoDetected;
    const normalized: RoutingRule = ProxyConfigRepository.normalizeDecodedRule({
      ...rule,
      pattern: cleanPattern,
      autoDetected: isAuto,
      updatedAtMillis: Date.now(),
    });
    const updated = proxyConfigRepository.saveRoutingRule(normalized);
    setRoutingRules(updated);
    void pushDaemonConfig(proxyConfigRepository.getSettings(), updated);
    ProxyTelemetryBus.log(
      LogLevel.INFO,
      '分流',
      `已保存分流规则: ${cleanPattern} -> ${ROUTING_RULE_ACTION_META[normalized.action].shortLabel}`
    );
  }, []);

  const quickSetTargetRoute = useCallback(
    (target: string, action: RoutingRuleAction) => {
      const clean = RoutingRuleMatcher.normalizePattern(target);
      if (!clean) return;
      const existing = routingRules.find((r) => r.pattern.toLowerCase() === clean.toLowerCase());
      const shortLabel = ROUTING_RULE_ACTION_META[action].shortLabel;
      const rule: RoutingRule = existing
        ? {
            ...existing,
            action,
            enabled: true,
            autoDetected: action === RoutingRuleAction.AUTO,
            note:
              action === RoutingRuleAction.AUTO
                ? '待重新探测本地可达性'
                : `手动强制: ${shortLabel}`,
            updatedAtMillis: Date.now(),
          }
        : {
            id: '',
            pattern: clean,
            action,
            enabled: true,
            note: `手动强制: ${shortLabel}`,
            autoDetected: false,
            updatedAtMillis: Date.now(),
          };
      saveRoutingRule(rule);
      onShowMessage(`已将 ${clean} 设为「${shortLabel}」`);
    },
    [onShowMessage, routingRules, saveRoutingRule]
  );

  const deleteRoutingRule = useCallback((ruleId: string) => {
    const updated = proxyConfigRepository.deleteRoutingRule(ruleId);
    setRoutingRules(updated);
    void pushDaemonConfig(proxyConfigRepository.getSettings(), updated);
  }, []);

  const toggleRoutingRuleEnabled = useCallback((ruleId: string, enabled: boolean) => {
    const updated = proxyConfigRepository.toggleRoutingRuleEnabled(ruleId, enabled);
    setRoutingRules(updated);
    void pushDaemonConfig(proxyConfigRepository.getSettings(), updated);
  }, []);

  const clearProbeCache = useCallback(() => {
    ProxyTelemetryBus.clearProbeCache();
    const updated = proxyConfigRepository.resetAutoDetectedRulesToAuto();
    setRoutingRules(updated);
    void clearDaemonProbes();
    void pushDaemonConfig(proxyConfigRepository.getSettings(), updated);
    ProxyTelemetryBus.log(
      LogLevel.INFO,
      '分流',
      '已重置本地自动探测缓存（强制远程转发规则保持生效）'
    );
    onShowMessage('已重置本地探测，强制远程转发规则将继续生效');
  }, [onShowMessage]);

  const clearAutoDetectedRules = useCallback(() => {
    ProxyTelemetryBus.clearProbeCache();
    const updated = proxyConfigRepository.clearAutoDetectedRules();
    setRoutingRules(updated);
    void clearDaemonProbes();
    void pushDaemonConfig(proxyConfigRepository.getSettings(), updated);
    ProxyTelemetryBus.log(
      LogLevel.INFO,
      '分流',
      '已清空自动本地规则（保留强制远程转发与手动规则）'
    );
    onShowMessage('已清空自动本地规则（强制远程规则已保留）');
  }, [onShowMessage]);

  const clearForcedProxyRules = useCallback(() => {
    const { rules: updated, removedCount } = proxyConfigRepository.clearForcedProxyRules();
    if (removedCount > 0) {
      setRoutingRules(updated);
      ProxyTelemetryBus.clearProbeCache();
      void pushDaemonConfig(proxyConfigRepository.getSettings(), updated).then(() =>
        clearDaemonProbes()
      );
      ProxyTelemetryBus.log(
        LogLevel.INFO,
        '分流',
        `已清空 ${removedCount} 条强制转发分流规则（本地直连与智能探测规则已保留）`
      );
      onShowMessage(`已清空 ${removedCount} 条强制转发规则`);
    } else {
      onShowMessage('当前没有强制转发规则');
    }
  }, [onShowMessage]);

  const clearLogs = useCallback(() => {
    ProxyTelemetryBus.clearLogs();
    void clearDaemonLogs();
  }, []);

  const activeTunnel: TunnelSnapshot =
    (activeServer ? telemetry.tunnels[activeServer.id] : undefined) ?? {
      ...INITIAL_TUNNEL_SNAPSHOT,
    };

  const uiState: ProxyUiState = {
    servers,
    activeServerId,
    activeServer,
    settings,
    routingRules,
    routeRecords: telemetry.routeRecords,
    traffic: telemetry.traffic,
    tunnels: telemetry.tunnels,
    activeTunnel,
    logs: telemetry.logs,
    testingServerIds,
    testFeedback,
    hasAttemptedAutoConnect,
  };

  return {
    state: uiState,
    toggleConnection,
    reconnectTunnel,
    requestStartVpn,
    importCertificate,
    saveServer,
    selectServer,
    deleteServer,
    testServerHandshake: handleTestServerHandshake,
    setAutoConnectOnLaunch,
    setAutoStartOnBoot,
    setBypassLan,
    setMtu,
    setDefaultRoutingMode,
    saveRoutingRule,
    quickSetTargetRoute,
    deleteRoutingRule,
    toggleRoutingRuleEnabled,
    clearProbeCache,
    clearAutoDetectedRules,
    clearForcedProxyRules,
    clearLogs,
  };
}
