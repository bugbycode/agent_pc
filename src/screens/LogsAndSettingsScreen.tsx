import React, { useMemo, useState } from 'react';
import {
  ChevronsDown,
  ChevronsUp,
  Search,
  Server,
  Settings2,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import {
  LogLevel,
  ProxyLogEntry,
  ROUTE_OUTCOME_META,
  RouteOutcome,
} from '../model/proxyModels';
import { ProxyUiState } from '../hooks/useProxyViewModel';
import { useVerticalDragScroll } from '../hooks/useVerticalDragScroll';
import { formatTimeWithMs, ToggleSwitch } from '../components/ProxyComponents';

interface LogsAndSettingsScreenProps {
  state: ProxyUiState;
  onAutoConnectChanged: (enabled: boolean) => void;
  onAutoStartOnBootChanged: (enabled: boolean) => void;
  onBypassLanChanged: (enabled: boolean) => void;
  onMtuChanged: (mtu: number) => void;
  onClearLogs: () => void;
}

enum LogFilter {
  ALL = 'ALL',
  CONNECTIONS = 'CONNECTIONS',
  PROTOCOL = 'PROTOCOL',
  ALERTS = 'ALERTS',
}

const LOG_FILTER_LABELS: Record<LogFilter, string> = {
  [LogFilter.ALL]: '全部',
  [LogFilter.CONNECTIONS]: '连接/分流/断开',
  [LogFilter.PROTOCOL]: '协议/DNS',
  [LogFilter.ALERTS]: '警告/错误',
};

const CONNECTION_LOG_TAGS = new Set<string>([
  '分流',
  '分流探测',
  '断开',
  'TCP',
  'TUN',
  'TUNNEL',
  'mTLS',
  'VPN',
  'SOCKS5',
  'HTTP',
  ...Object.values(RouteOutcome).map((outcome) => ROUTE_OUTCOME_META[outcome].label),
]);

export const LogsAndSettingsScreen: React.FC<LogsAndSettingsScreenProps> = ({
  state,
  onAutoConnectChanged,
  onAutoStartOnBootChanged,
  onBypassLanChanged,
  onMtuChanged,
  onClearLogs,
}) => {
  const [mobileTab, setMobileTab] = useState<0 | 1>(0);

  return (
    <div className="mx-auto flex h-full min-h-0 w-full max-w-[1440px] flex-col overflow-hidden md:grid md:grid-cols-[45fr_55fr] md:gap-5 md:px-6 md:py-4">
      {/* Mobile-only TabRow */}
      <div className="grid shrink-0 grid-cols-2 border-b border-[#334155]/45 bg-[#0F172A] md:hidden">
        <button
          type="button"
          onClick={() => setMobileTab(0)}
          data-testid="tab_logs"
          className={`relative cursor-pointer py-3 text-center text-sm font-medium whitespace-nowrap ${
            mobileTab === 0 ? 'text-[#22D3EE]' : 'text-[#94A3B8]'
          }`}
        >
          运行日志 ({state.logs.length})
          {mobileTab === 0 && (
            <span className="absolute right-6 bottom-0 left-6 h-0.5 rounded-full bg-[#22D3EE]" />
          )}
        </button>
        <button
          type="button"
          onClick={() => setMobileTab(1)}
          data-testid="tab_rules"
          className={`relative cursor-pointer py-3 text-center text-sm font-medium whitespace-nowrap ${
            mobileTab === 1 ? 'text-[#22D3EE]' : 'text-[#94A3B8]'
          }`}
        >
          代理与路由规则
          {mobileTab === 1 && (
            <span className="absolute right-6 bottom-0 left-6 h-0.5 rounded-full bg-[#22D3EE]" />
          )}
        </button>
      </div>

      {/* SettingsPane (first on desktop, tab 1 on mobile) */}
      <div
        className={`log-scroll-area min-h-0 overflow-y-auto p-4 md:block md:p-0 md:pr-1 ${
          mobileTab === 1 ? 'block flex-1' : 'hidden'
        }`}
      >
        <SettingsPane
          state={state}
          onAutoConnectChanged={onAutoConnectChanged}
          onAutoStartOnBootChanged={onAutoStartOnBootChanged}
          onBypassLanChanged={onBypassLanChanged}
          onMtuChanged={onMtuChanged}
        />
      </div>

      {/* LogsPane (second on desktop, tab 0 on mobile) */}
      <div
        className={`flex min-h-0 flex-1 flex-col p-4 md:flex md:p-0 ${mobileTab === 0 ? 'flex' : 'hidden'}`}
      >
        <LogsPane logs={state.logs} onClearLogs={onClearLogs} />
      </div>
    </div>
  );
};

interface LogsPaneProps {
  logs: ProxyLogEntry[];
  onClearLogs: () => void;
}

const LogsPane: React.FC<LogsPaneProps> = ({ logs, onClearLogs }) => {
  const [filter, setFilter] = useState<LogFilter>(LogFilter.ALL);
  const [searchQuery, setSearchQuery] = useState('');

  const filteredLogs = useMemo(() => {
    const trimmed = searchQuery.trim().toLowerCase();
    const byCategory =
      filter === LogFilter.ALL
        ? logs
        : filter === LogFilter.CONNECTIONS
          ? logs.filter((l) => CONNECTION_LOG_TAGS.has(l.tag))
          : filter === LogFilter.PROTOCOL
            ? logs.filter(
                (l) =>
                  l.level === LogLevel.PROTOCOL ||
                  l.tag === 'DNS' ||
                  l.tag.startsWith('mTLS') ||
                  l.tag === 'SOCKS5' ||
                  l.tag === 'HTTP-CONNECT' ||
                  l.tag === 'HTTP'
              )
            : logs.filter((l) => l.level === LogLevel.WARN || l.level === LogLevel.ERROR);

    const byQuery =
      trimmed.length === 0
        ? byCategory
        : byCategory.filter(
            (l) =>
              l.message.toLowerCase().includes(trimmed) ||
              l.tag.toLowerCase().includes(trimmed)
          );

    return [...byQuery].reverse();
  }, [logs, filter, searchQuery]);

  const {
    scrollRef: logsScrollRef,
    scrollState: logsScrollState,
    scrollHandlers: logsScrollHandlers,
    scrollToTop: scrollLogsToTop,
    scrollToBottom: scrollLogsToBottom,
  } = useVerticalDragScroll(filteredLogs.length);

  return (
    <section className="flex h-full min-h-0 flex-1 flex-col rounded-[20px] border border-[#334155]/45 bg-[#162038] p-3.5">
      <div className="flex shrink-0 items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Terminal className="h-5 w-5 text-[#22D3EE]" />
          <h2 className="text-base font-semibold text-[#F1F5F9]">报文与连接日志</h2>
          {filteredLogs.length > 0 && (
            <span className="rounded-md bg-[#0F172A]/80 px-1.5 py-0.5 font-mono-tabular text-[11px] text-[#94A3B8]">
              {filteredLogs.length}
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
                aria-label="日志回到顶部"
                className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-full text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#22D3EE] disabled:cursor-default disabled:opacity-30"
              >
                <ChevronsUp className="h-4 w-4" />
              </button>
              <button
                type="button"
                disabled={!logsScrollState.canScrollDown}
                onClick={scrollLogsToBottom}
                title="滚动到底部"
                aria-label="日志滚动到底部"
                className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-full text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#22D3EE] disabled:cursor-default disabled:opacity-30"
              >
                <ChevronsDown className="h-4 w-4" />
              </button>
            </>
          )}
          <button
            type="button"
            onClick={onClearLogs}
            aria-label="清空日志"
            data-testid="clear_logs_button"
            className="inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#F1F5F9]"
          >
            <Trash2 className="h-5 w-5" />
          </button>
        </div>
      </div>

      <div className="mt-2 flex shrink-0 flex-wrap gap-2">
        {Object.values(LogFilter).map((item) => {
          const selected = filter === item;
          return (
            <button
              key={item}
              type="button"
              onClick={() => setFilter(item)}
              className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                selected
                  ? 'border-[#22D3EE] bg-[#22D3EE]/15 text-[#22D3EE]'
                  : 'border-[#334155] bg-[#0F172A] text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              {LOG_FILTER_LABELS[item]}
            </button>
          );
        })}
      </div>

      <div className="relative mt-2 shrink-0">
        <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[#94A3B8]" />
        <input
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="筛选域名 / IP / #会话编号 / 关键词"
          data-testid="logs_search_input"
          className="w-full rounded-xl border border-[#334155] bg-[#0F172A] py-2 pr-9 pl-9 text-xs text-[#F1F5F9] placeholder-[#94A3B8]/70 outline-none transition-colors focus:border-[#22D3EE]"
        />
        {searchQuery.length > 0 && (
          <button
            type="button"
            onClick={() => setSearchQuery('')}
            aria-label="清除筛选"
            className="absolute top-1/2 right-2.5 inline-flex h-6 w-6 -translate-y-1/2 cursor-pointer items-center justify-center rounded-full text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#F1F5F9]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>

      <div className="my-2.5 h-px w-full shrink-0 bg-[#334155]/35" />

      <div
        ref={logsScrollRef}
        data-testid="logs_scroll_container"
        {...logsScrollHandlers}
        className="log-scroll-area min-h-0 flex-1 touch-pan-y select-text overflow-y-auto pr-1.5"
      >
        {filteredLogs.length === 0 ? (
          <div className="flex h-full min-h-[240px] items-center justify-center text-[13px] text-[#94A3B8]">
            暂无匹配的协议日志
          </div>
        ) : (
          <div className="flex flex-col gap-2 pb-1">
            {filteredLogs.map((entry) => {
              const levelColor =
                entry.level === LogLevel.INFO
                  ? '#22D3EE'
                  : entry.level === LogLevel.PROTOCOL
                    ? '#10B981'
                    : entry.level === LogLevel.WARN
                      ? '#F59E0B'
                      : '#F43F5E';

              return (
                <div
                  key={entry.id}
                  className="rounded-[10px] bg-[#0F172A]/75 px-2.5 py-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="font-mono-tabular text-[11px] font-bold"
                      style={{ color: levelColor }}
                    >
                      [{entry.tag}]
                    </span>
                    <span className="font-mono-tabular text-[11px] text-[#94A3B8]">
                      {formatTimeWithMs(entry.timestampMillis)}
                    </span>
                  </div>
                  <div className="mt-1 font-mono-tabular text-[11px] leading-4 text-[#F1F5F9]">
                    {entry.message}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
};

interface SettingsPaneProps {
  state: ProxyUiState;
  onAutoConnectChanged: (enabled: boolean) => void;
  onAutoStartOnBootChanged: (enabled: boolean) => void;
  onBypassLanChanged: (enabled: boolean) => void;
  onMtuChanged: (mtu: number) => void;
}

const SettingsPane: React.FC<SettingsPaneProps> = ({
  state,
  onAutoConnectChanged,
  onAutoStartOnBootChanged,
  onBypassLanChanged,
  onMtuChanged,
}) => {
  const { settings, traffic } = state;

  return (
    <div className="flex flex-col gap-3">
      <section className="flex flex-col gap-3.5 rounded-[20px] border border-[#334155]/45 bg-[#162038] p-4">
        <div className="flex items-center gap-2">
          <Settings2 className="h-5 w-5 text-[#22D3EE]" />
          <h2 className="text-base font-semibold text-[#F1F5F9]">自动连接与分流</h2>
        </div>

        <SettingSwitchRow
          title="启动 APP 自动连接"
          subtitle="应用打开后立即拉起 VpnService 接管流量"
          checked={settings.autoConnectOnLaunch}
          onChange={onAutoConnectChanged}
          testId="settings_auto_connect_switch"
        />

        <div className="h-px w-full bg-[#334155]/35" />

        <SettingSwitchRow
          title="设备开机自动代理"
          subtitle="系统重启后自动恢复后台代理（需已授予 VPN 权限）"
          checked={settings.autoStartOnBoot}
          onChange={onAutoStartOnBootChanged}
          testId="settings_boot_switch"
        />

        <div className="h-px w-full bg-[#334155]/35" />

        <SettingSwitchRow
          title="绕过局域网地址 (LAN Bypass)"
          subtitle="192.168.x.x / 10.x.x.x 内网直连，不走远端代理"
          checked={settings.bypassLan}
          onChange={onBypassLanChanged}
          testId="settings_bypass_lan_switch"
        />
      </section>

      <section className="flex flex-col gap-2.5 rounded-[20px] border border-[#334155]/45 bg-[#162038] p-4">
        <div className="flex items-center gap-2">
          <Server className="h-5 w-5 text-[#F59E0B]" />
          <h2 className="text-base font-semibold text-[#F1F5F9]">TUN 网络参数</h2>
        </div>

        <p className="text-[13px] leading-5 text-[#94A3B8]">
          DNS 解析默认直接使用当前物理网卡（Wi-Fi / 蜂窝网络）获取到的默认 DNS；仅当本地 DNS
          不可用或异常时自动回落服务端解析。
        </p>

        <div className="text-sm font-semibold text-[#22D3EE]">
          当前 DNS：{traffic.activeDnsSummary}
        </div>

        <div className="text-sm font-semibold text-[#94A3B8]">TUN MTU 帧大小</div>
        <div className="flex flex-wrap gap-2">
          {[1500, 1420, 1280].map((mtuOption) => {
            const selected = settings.mtu === mtuOption;
            return (
              <button
                key={mtuOption}
                type="button"
                onClick={() => onMtuChanged(mtuOption)}
                className={`cursor-pointer rounded-lg border px-3.5 py-1.5 font-mono-tabular text-xs font-medium transition-colors whitespace-nowrap ${
                  selected
                    ? 'border-[#22D3EE] bg-[#22D3EE]/15 text-[#22D3EE]'
                    : 'border-[#334155] bg-[#0F172A] text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                {mtuOption}
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
};

interface SettingSwitchRowProps {
  title: string;
  subtitle: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  testId: string;
}

const SettingSwitchRow: React.FC<SettingSwitchRowProps> = ({
  title,
  subtitle,
  checked,
  onChange,
  testId,
}) => (
  <div className="flex items-center justify-between gap-3">
    <div className="min-w-0 flex-1">
      <div className="text-[15px] text-[#F1F5F9]">{title}</div>
      <div className="text-[13px] text-[#94A3B8]">{subtitle}</div>
    </div>
    <ToggleSwitch checked={checked} onChange={onChange} ariaLabel={title} testId={testId} />
  </div>
);
