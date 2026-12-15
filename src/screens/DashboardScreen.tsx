import React, { useEffect, useState } from 'react';
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ChevronsDown,
  ChevronsUp,
  Gauge,
  GitBranch,
  Network,
  Plus,
  RefreshCw,
  Server,
  Terminal,
  Zap,
} from 'lucide-react';
import { useVerticalDragScroll } from '../hooks/useVerticalDragScroll';
import {
  ConnectionStatus,
  DEFAULT_ROUTING_MODE_META,
  getServerEndpoint,
  LogLevel,
  ProxyProtocol,
  ProxyServerProfile,
  TunnelConnectionStatus,
  TunnelSnapshot,
} from '../model/proxyModels';
import { ProxyUiState } from '../hooks/useProxyViewModel';
import {
  ConnectionOrbButton,
  formatBytes,
  formatDuration,
  formatRate,
  formatTime,
  ProtocolBadge,
  TelemetryMetricCard,
  ToggleSwitch,
} from '../components/ProxyComponents';

interface DashboardScreenProps {
  state: ProxyUiState;
  onToggleConnection: () => void;
  onReconnectTunnel: () => void;
  onAutoConnectChanged: (enabled: boolean) => void;
  onTestActiveServer: (profile: ProxyServerProfile) => void;
  onAddOrEditServer: () => void;
  onOpenServers: () => void;
  onOpenRouting: () => void;
  onOpenLogs: () => void;
}

export const DashboardScreen: React.FC<DashboardScreenProps> = ({
  state,
  onToggleConnection,
  onReconnectTunnel,
  onAutoConnectChanged,
  onTestActiveServer,
  onAddOrEditServer,
  onOpenServers,
  onOpenRouting,
  onOpenLogs,
}) => {
  const {
    traffic,
    activeTunnel,
    activeServer,
    settings,
    routingRules,
    servers,
    testingServerIds,
    logs,
  } = state;
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (traffic.status !== ConnectionStatus.CONNECTED) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [traffic.status, traffic.connectedSinceMillis]);

  const statusColor =
    traffic.status === ConnectionStatus.CONNECTED
      ? '#10B981'
      : traffic.status === ConnectionStatus.CONNECTING
        ? '#F59E0B'
        : traffic.status === ConnectionStatus.ERROR
          ? '#F43F5E'
          : '#22D3EE';

  const statusTitle =
    traffic.status === ConnectionStatus.CONNECTED
      ? '流量接管中'
      : traffic.status === ConnectionStatus.CONNECTING
        ? '正在接管流量…'
        : traffic.status === ConnectionStatus.ERROR
          ? '流量接管异常'
          : activeServer
            ? '未接管流量'
            : '尚未配置服务端';

  const isTesting = activeServer ? testingServerIds.has(activeServer.id) : false;
  const recentLogs = [...logs].slice(-80).reverse();
  const {
    scrollRef: logsScrollRef,
    scrollState: logsScrollState,
    scrollHandlers: logsScrollHandlers,
    scrollToTop: scrollLogsToTop,
    scrollToBottom: scrollLogsToBottom,
  } = useVerticalDragScroll(recentLogs.length);

  return (
    <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 gap-4 px-4 py-3 md:h-full md:min-h-0 md:grid-cols-[52fr_48fr] md:gap-5 md:overflow-hidden md:px-6 md:py-4">
      {/* Left column */}
      <div className="log-scroll-area flex flex-col gap-4 md:min-h-0 md:overflow-y-auto md:pr-1">
        {/* HeroTunnelCard */}
        <section className="relative overflow-hidden rounded-[24px] border border-[#334155]/50 bg-[#0F172A]">
          <img
            src="/assets/img_tunnel_mesh_1796968781387.jpg"
            alt="Tunnel mesh network backdrop"
            className="pointer-events-none absolute inset-0 h-full w-full object-cover opacity-30"
          />
          <div
            className="pointer-events-none absolute inset-0"
            style={{
              background:
                'linear-gradient(180deg, rgba(15,23,42,0.45) 0%, rgba(15,23,42,0.92) 100%)',
            }}
          />

          <div className="relative flex flex-col items-center p-5">
            <div className="flex w-full items-center justify-between gap-3">
              <div
                className="inline-flex items-center gap-2 rounded-full px-3 py-1.5"
                style={{
                  backgroundColor: `${statusColor}26`,
                  border: `1px solid ${statusColor}73`,
                }}
              >
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: statusColor }}
                />
                <span className="text-sm font-semibold whitespace-nowrap" style={{ color: statusColor }}>
                  {statusTitle}
                </span>
              </div>

              {traffic.status === ConnectionStatus.CONNECTED && traffic.connectedSinceMillis !== null ? (
                <span className="font-mono-tabular text-xs font-medium text-[#94A3B8]">
                  {formatDuration(nowMs - traffic.connectedSinceMillis)}
                </span>
              ) : activeServer ? (
                <ProtocolBadge protocol={activeServer.protocol} />
              ) : null}
            </div>

            <div className="mt-3.5">
              <ConnectionOrbButton
                status={traffic.status}
                enabled={activeServer !== null || traffic.status === ConnectionStatus.CONNECTED}
                onClick={() => {
                  if (!activeServer && traffic.status === ConnectionStatus.DISCONNECTED) {
                    onAddOrEditServer();
                  } else {
                    onToggleConnection();
                  }
                }}
              />
            </div>

            <div className="mt-2.5 flex w-full flex-col items-center text-center">
              {activeServer ? (
                <>
                  <div className="max-w-full truncate text-base font-semibold text-[#F1F5F9]">
                    {activeServer.name}
                  </div>
                  <div className="mt-0.5 max-w-full truncate font-mono-tabular text-xs font-medium text-[#94A3B8]">
                    {getServerEndpoint(activeServer)} &nbsp;·&nbsp; 本地 127.0.0.1:10808 · 开关仅控制流量接管
                  </div>
                  <div className="mt-3 w-full">
                    <ServerTunnelStatusStrip
                      tunnel={activeTunnel}
                      onReconnectTunnel={onReconnectTunnel}
                    />
                  </div>
                </>
              ) : (
                <>
                  <p className="text-[13px] text-[#94A3B8]">
                    添加代理节点并配置证书后将自动与服务端建立持久化连接
                  </p>
                  <button
                    type="button"
                    onClick={onAddOrEditServer}
                    data-testid="hero_add_server_button"
                    className="mt-2.5 inline-flex cursor-pointer items-center gap-1.5 rounded-full bg-[#22D3EE] px-4 py-2 text-sm font-semibold text-[#070C18] transition-opacity hover:opacity-90 whitespace-nowrap"
                  >
                    <Plus className="h-[18px] w-[18px]" />
                    <span>配置代理服务端</span>
                  </button>
                </>
              )}
            </div>

            {traffic.errorMessage && (
              <div className="mt-3 w-full rounded-xl border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-3 py-2 text-[13px] text-[#F43F5E]">
                {traffic.errorMessage}
              </div>
            )}
          </div>
        </section>

        {/* TelemetryGrid */}
        <section className="grid grid-cols-2 gap-3">
          <TelemetryMetricCard
            title="上行速率"
            primaryValue={formatRate(traffic.uploadBytesPerSec)}
            secondaryValue={`累计上传 ${formatBytes(traffic.bytesUp)}`}
            icon={ArrowUp}
            accentColor="#22D3EE"
          />
          <TelemetryMetricCard
            title="下行速率"
            primaryValue={formatRate(traffic.downloadBytesPerSec)}
            secondaryValue={`累计下载 ${formatBytes(traffic.bytesDown)}`}
            icon={ArrowDown}
            accentColor="#10B981"
          />
          <TelemetryMetricCard
            title="TCP 隧道会话"
            primaryValue={`${traffic.activeTcpSessions} 活跃`}
            secondaryValue={`总连接 ${traffic.totalConnectionsHandled}`}
            icon={Network}
            accentColor="#6366F1"
          />
          <TelemetryMetricCard
            title="DNS 查询转发"
            primaryValue={`${traffic.dnsQueriesHandled} 次`}
            secondaryValue={`DNS ${traffic.activeDnsSummary}`}
            icon={Server}
            accentColor="#F59E0B"
          />
        </section>
      </div>

      {/* Right column */}
      <div className="flex min-h-0 flex-col gap-4 md:h-full">
        {/* ActiveServerAndAutoCard */}
        <section className="flex flex-col gap-3 rounded-[20px] border border-[#334155]/45 bg-[#162038] p-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-2.5">
              <Zap className="h-5 w-5 shrink-0 text-[#22D3EE]" />
              <div className="min-w-0">
                <div className="text-base font-semibold text-[#F1F5F9]">启动 APP 自动代理</div>
                <div className="text-[13px] text-[#94A3B8]">
                  已授权 VPN 后打开应用自动接管设备流量
                </div>
              </div>
            </div>
            <ToggleSwitch
              checked={settings.autoConnectOnLaunch}
              onChange={onAutoConnectChanged}
              ariaLabel="启动 APP 自动代理"
              testId="auto_connect_switch"
            />
          </div>

          {activeServer ? (
            <div className="grid grid-cols-2 gap-2.5">
              <button
                type="button"
                disabled={isTesting}
                onClick={() => onTestActiveServer(activeServer)}
                data-testid="dashboard_test_handshake_button"
                className="inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-full bg-[#312E81]/60 px-4 py-2 text-sm font-semibold text-[#E0E7FF] transition-colors hover:bg-[#312E81]/80 disabled:cursor-not-allowed disabled:opacity-60 whitespace-nowrap"
              >
                <Gauge className="h-[18px] w-[18px] shrink-0" />
                <span className="truncate">
                  {isTesting
                    ? '测试中...'
                    : activeServer.latencyMs !== null
                      ? `延迟 ${activeServer.latencyMs} ms`
                      : '握手测速'}
                </span>
              </button>

              <button
                type="button"
                onClick={onOpenServers}
                data-testid="dashboard_switch_server_button"
                className="inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-full border border-[#334155] px-4 py-2 text-sm font-semibold text-[#22D3EE] transition-colors hover:bg-[#1E293B] whitespace-nowrap"
              >
                <Network className="h-[18px] w-[18px] shrink-0" />
                <span className="truncate">管理节点 ({servers.length})</span>
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={onAddOrEditServer}
              className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-full border border-[#334155] px-4 py-2 text-sm font-semibold text-[#22D3EE] transition-colors hover:bg-[#1E293B] whitespace-nowrap"
            >
              <Plus className="h-[18px] w-[18px]" />
              <span>立即添加代理服务端节点</span>
            </button>
          )}

          <button
            type="button"
            onClick={onOpenRouting}
            data-testid="dashboard_open_routing_button"
            className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-full border border-[#334155] px-4 py-2 text-sm font-semibold text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
          >
            <GitBranch className="h-[18px] w-[18px] shrink-0" />
            <span className="truncate">
              分流策略：{DEFAULT_ROUTING_MODE_META[settings.defaultRoutingMode].label.split('（')[0]} ·{' '}
              {routingRules.length} 条规则
            </span>
          </button>
        </section>

        {/* RecentLogsCard */}
        <section className="flex h-[280px] flex-col rounded-[20px] border border-[#334155]/45 bg-[#162038] p-3.5 md:h-auto md:min-h-[220px] md:flex-1">
          <div className="flex shrink-0 items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="h-[18px] w-[18px] text-[#6366F1]" />
              <h2 className="text-base font-semibold text-[#F1F5F9]">实时协议流</h2>
              {recentLogs.length > 0 && (
                <span className="rounded-md bg-[#0F172A]/80 px-1.5 py-0.5 font-mono-tabular text-[11px] text-[#94A3B8]">
                  {recentLogs.length}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1">
              {logsScrollState.hasOverflow && (
                <>
                  <button
                    type="button"
                    disabled={!logsScrollState.canScrollUp}
                    onClick={scrollLogsToTop}
                    title="回到最新"
                    aria-label="协议流回到顶部"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-md text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#22D3EE] disabled:cursor-default disabled:opacity-30"
                  >
                    <ChevronsUp className="h-4 w-4" />
                  </button>
                  <button
                    type="button"
                    disabled={!logsScrollState.canScrollDown}
                    onClick={scrollLogsToBottom}
                    title="滚动到底部"
                    aria-label="协议流滚动到底部"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-md text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#22D3EE] disabled:cursor-default disabled:opacity-30"
                  >
                    <ChevronsDown className="h-4 w-4" />
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={onOpenLogs}
                className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-2 py-1 text-xs font-semibold text-[#22D3EE] transition-colors hover:bg-[#1E293B] whitespace-nowrap"
              >
                <span>全部日志</span>
                <ArrowRight className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div
            ref={logsScrollRef}
            data-testid="recent_logs_scroll_container"
            {...logsScrollHandlers}
            className="log-scroll-area mt-2 min-h-0 flex-1 touch-pan-y select-text overflow-y-auto pr-1.5"
          >
            {recentLogs.length === 0 ? (
              <div className="flex h-full min-h-[140px] items-center justify-center px-3 text-center text-[13px] text-[#94A3B8]">
                启动代理或握手测速后将在此显示实时报文日志
              </div>
            ) : (
              <div className="flex flex-col gap-1.5 pb-1">
                {recentLogs.map((entry) => {
                  const tagColor =
                    entry.level === LogLevel.INFO
                      ? '#22D3EE'
                      : entry.level === LogLevel.PROTOCOL
                        ? '#10B981'
                        : entry.level === LogLevel.WARN
                          ? '#F59E0B'
                          : '#F43F5E';
                  return (
                    <div key={entry.id} className="flex items-start gap-2 text-[11px] leading-4">
                      <span className="shrink-0 font-mono-tabular text-[#94A3B8]">
                        {formatTime(entry.timestampMillis)}
                      </span>
                      <span
                        className="shrink-0 font-mono-tabular font-semibold"
                        style={{ color: tagColor }}
                      >
                        [{entry.tag}]
                      </span>
                      <span className="line-clamp-3 flex-1 font-mono-tabular text-[#F1F5F9]">
                        {entry.message}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};

interface ServerTunnelStatusStripProps {
  tunnel: TunnelSnapshot;
  onReconnectTunnel: () => void;
}

const ServerTunnelStatusStrip: React.FC<ServerTunnelStatusStripProps> = ({
  tunnel,
  onReconnectTunnel,
}) => {
  const tunnelColor =
    tunnel.status === TunnelConnectionStatus.CONNECTED
      ? '#10B981'
      : tunnel.status === TunnelConnectionStatus.CONNECTING ||
          tunnel.status === TunnelConnectionStatus.RECONNECTING
        ? '#F59E0B'
        : tunnel.status === TunnelConnectionStatus.ERROR
          ? '#F43F5E'
          : '#22D3EE';

  let subtitleText = '添加节点后自动保活，与代理开关互不影响';
  if (
    tunnel.protocol === ProxyProtocol.MTLS_MUX &&
    tunnel.status === TunnelConnectionStatus.CONNECTED
  ) {
    const prefix = tunnel.tlsProtocol ? `${tunnel.tlsProtocol} · ` : '';
    const sentMs = tunnel.lastHeartbeatSentMillis;
    const recvMs = tunnel.lastHeartbeatReceivedMillis;
    if (sentMs !== null && recvMs !== null) {
      subtitleText = `${prefix}发心跳 ${formatTime(sentMs)} · 收心跳 ${formatTime(recvMs)}`;
    } else if (recvMs !== null) {
      subtitleText = `${prefix}最近收心跳 ${formatTime(recvMs)}`;
    } else if (sentMs !== null) {
      subtitleText = `${prefix}最近发心跳 ${formatTime(sentMs)}`;
    } else {
      subtitleText = `${prefix}20s 心跳 / 60s 读超时重连`;
    }
  } else if (tunnel.errorMessage && tunnel.errorMessage.trim().length > 0) {
    subtitleText = tunnel.errorMessage;
  }

  return (
    <div
      data-testid="server_tunnel_status_card"
      className="flex w-full items-center gap-2.5 rounded-[14px] bg-[#162038]/85 px-3 py-2 text-left"
      style={{ border: `1px solid ${tunnelColor}61` }}
    >
      <span
        className="h-2 w-2 shrink-0 rounded-full"
        style={{ backgroundColor: tunnelColor }}
      />
      <div className="min-w-0 flex-1">
        <div className="truncate text-[13px] font-semibold" style={{ color: tunnelColor }}>
          {tunnel.statusMessage}
        </div>
        <div className="line-clamp-2 font-mono-tabular text-[11px] text-[#94A3B8]">
          {subtitleText}
        </div>
      </div>
      <button
        type="button"
        onClick={onReconnectTunnel}
        aria-label="重新连接服务端隧道"
        title="重新连接服务端隧道"
        data-testid="reconnect_tunnel_button"
        className="inline-flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-full transition-colors hover:bg-[#1E293B]"
        style={{ color: tunnelColor }}
      >
        <RefreshCw className="h-[18px] w-[18px]" />
      </button>
    </div>
  );
};

