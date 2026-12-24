import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  GitBranch,
  Globe,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import {
  DEFAULT_ROUTING_MODE_META,
  DefaultRoutingMode,
  ROUTE_OUTCOME_META,
  RouteOutcome,
  RouteTraceRecord,
  RoutingRule,
  RoutingRuleAction,
} from '../model/proxyModels';
import { ProxyUiState } from '../hooks/useProxyViewModel';
import { RULE_TARGET_TYPE_LABELS, RoutingRuleMatcher } from '../proxy/routingEngine';
import { formatTime, ToggleSwitch } from '../components/ProxyComponents';
import { RoutingRuleEditorDialog } from './RoutingRuleEditorDialog';

interface RoutingScreenProps {
  state: ProxyUiState;
  onDefaultModeChanged: (mode: DefaultRoutingMode) => void;
  onSaveRule: (rule: RoutingRule) => void;
  onDeleteRule: (ruleId: string) => void;
  onToggleRuleEnabled: (ruleId: string, enabled: boolean) => void;
  onQuickSetTargetRoute: (target: string, action: RoutingRuleAction) => void;
  onClearProbeCache: () => void;
  onClearAutoRules: () => void;
  onClearForcedProxyRules: () => void;
}

enum RuleFilterOption {
  ALL = 'ALL',
  PROXY = 'PROXY',
  DIRECT = 'DIRECT',
  AUTO = 'AUTO',
}

const FILTER_LABELS: Record<RuleFilterOption, string> = {
  [RuleFilterOption.ALL]: '全部',
  [RuleFilterOption.PROXY]: '远程转发',
  [RuleFilterOption.DIRECT]: '本地直连',
  [RuleFilterOption.AUTO]: '智能探测',
};

export const RoutingScreen: React.FC<RoutingScreenProps> = ({
  state,
  onDefaultModeChanged,
  onSaveRule,
  onDeleteRule,
  onToggleRuleEnabled,
  onQuickSetTargetRoute,
  onClearProbeCache,
  onClearAutoRules,
  onClearForcedProxyRules,
}) => {
  const [selectedTab, setSelectedTab] = useState<0 | 1 | 2>(0);
  const [showRuleDialog, setShowRuleDialog] = useState(false);
  const [editingRule, setEditingRule] = useState<RoutingRule | null>(null);
  const [showClearForcedConfirm, setShowClearForcedConfirm] = useState(false);
  const forcedProxyCount = useMemo(
    () => state.routingRules.filter((r) => r.action === RoutingRuleAction.PROXY).length,
    [state.routingRules]
  );

  return (
    <div className="flex h-full w-full flex-col">
      {/* Tab Bar */}
      <div className="border-b border-[#334155]/45 bg-[#0F172A]">
        <div className="mx-auto grid max-w-[920px] grid-cols-3">
          <button
            type="button"
            onClick={() => setSelectedTab(0)}
            data-testid="routing_tab_rules"
            className={`relative cursor-pointer px-3 py-3 text-center text-sm font-medium transition-colors whitespace-nowrap ${
              selectedTab === 0 ? 'text-[#22D3EE]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
            }`}
          >
            分流规则 ({state.routingRules.length})
            {selectedTab === 0 && (
              <span className="absolute right-4 bottom-0 left-4 h-0.5 rounded-full bg-[#22D3EE]" />
            )}
          </button>
          <button
            type="button"
            onClick={() => setSelectedTab(1)}
            data-testid="routing_tab_probes"
            className={`relative cursor-pointer px-3 py-3 text-center text-sm font-medium transition-colors whitespace-nowrap ${
              selectedTab === 1 ? 'text-[#22D3EE]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
            }`}
          >
            实时探测 ({state.routeRecords.length})
            {selectedTab === 1 && (
              <span className="absolute right-4 bottom-0 left-4 h-0.5 rounded-full bg-[#22D3EE]" />
            )}
          </button>
          <button
            type="button"
            onClick={() => setSelectedTab(2)}
            data-testid="routing_tab_policy"
            className={`relative cursor-pointer px-3 py-3 text-center text-sm font-medium transition-colors whitespace-nowrap ${
              selectedTab === 2 ? 'text-[#22D3EE]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
            }`}
          >
            默认策略
            {selectedTab === 2 && (
              <span className="absolute right-4 bottom-0 left-4 h-0.5 rounded-full bg-[#22D3EE]" />
            )}
          </button>
        </div>
      </div>

      {/* Tab Content */}
      <div className="mx-auto w-full max-w-[920px] flex-1 px-4 py-3 md:px-6">
        {selectedTab === 0 && (
          <RulesListPane
            rules={state.routingRules}
            onAddRule={() => {
              setEditingRule(null);
              setShowRuleDialog(true);
            }}
            onEditRule={(rule) => {
              setEditingRule(rule);
              setShowRuleDialog(true);
            }}
            onDeleteRule={onDeleteRule}
            onToggleRuleEnabled={onToggleRuleEnabled}
            onQuickChangeAction={(rule, nextAction) => {
              onSaveRule({
                ...rule,
                action: nextAction,
                autoDetected: nextAction === RoutingRuleAction.AUTO && rule.autoDetected,
                note:
                  nextAction === RoutingRuleAction.AUTO
                    ? '待重新探测本地可达性'
                    : nextAction === RoutingRuleAction.PROXY
                      ? '手动强制: 远程代理'
                      : '手动强制: 本地直连',
              });
            }}
            onClearAutoRules={onClearAutoRules}
            onRequestClearForcedProxyRules={() => setShowClearForcedConfirm(true)}
          />
        )}

        {selectedTab === 1 && (
          <RecentProbesCard
            records={state.routeRecords}
            onQuickSetRoute={onQuickSetTargetRoute}
            onClearProbeCache={onClearProbeCache}
          />
        )}

        {selectedTab === 2 && (
          <DefaultPolicyCard
            selectedMode={state.settings.defaultRoutingMode}
            rules={state.routingRules}
            probeCount={state.routeRecords.length}
            onModeSelected={onDefaultModeChanged}
            onClearProbeCache={onClearProbeCache}
          />
        )}
      </div>

      {showRuleDialog && (
        <RoutingRuleEditorDialog
          initialRule={editingRule}
          onDismiss={() => setShowRuleDialog(false)}
          onSave={(rule) => {
            setShowRuleDialog(false);
            onSaveRule(rule);
          }}
        />
      )}

      {showClearForcedConfirm && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-xs"
          onClick={() => setShowClearForcedConfirm(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="clear-forced-proxy-dialog-title"
            className="w-full max-w-md rounded-2xl border border-[#334155]/60 bg-[#162038] p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex flex-col items-center text-center">
              <div className="flex h-10 w-10 items-center justify-center rounded-full bg-rose-500/15 text-rose-400">
                <Trash2 className="h-5 w-5" />
              </div>
              <h3
                id="clear-forced-proxy-dialog-title"
                className="mt-3 text-base font-semibold text-[#F1F5F9]"
              >
                清空强制转发规则
              </h3>
              <p className="mt-2 text-sm leading-6 text-[#94A3B8]">
                确定要清空全部 {forcedProxyCount}{' '}
                条强制转发（远程代理）规则吗？本地直连与智能探测规则将被保留，清空后相关站点将按默认策略重新判定。
              </p>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowClearForcedConfirm(false)}
                data-testid="cancel_clear_forced_proxy_rules_button"
                className="min-h-[40px] cursor-pointer rounded-full px-4 text-sm font-medium text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#F1F5F9]"
              >
                取消
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowClearForcedConfirm(false);
                  onClearForcedProxyRules();
                }}
                data-testid="confirm_clear_forced_proxy_rules_button"
                className="min-h-[40px] cursor-pointer rounded-full px-4 text-sm font-semibold text-rose-400 transition-colors hover:bg-rose-500/15"
              >
                确认清空
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

interface RulesListPaneProps {
  rules: RoutingRule[];
  onAddRule: () => void;
  onEditRule: (rule: RoutingRule) => void;
  onDeleteRule: (ruleId: string) => void;
  onToggleRuleEnabled: (ruleId: string, enabled: boolean) => void;
  onQuickChangeAction: (rule: RoutingRule, nextAction: RoutingRuleAction) => void;
  onClearAutoRules: () => void;
  onRequestClearForcedProxyRules: () => void;
}

const RulesListPane: React.FC<RulesListPaneProps> = ({
  rules,
  onAddRule,
  onEditRule,
  onDeleteRule,
  onToggleRuleEnabled,
  onQuickChangeAction,
  onClearAutoRules,
  onRequestClearForcedProxyRules,
}) => {
  const [filter, setFilter] = useState<RuleFilterOption>(RuleFilterOption.ALL);
  const [searchQuery, setSearchQuery] = useState('');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const hasAutoRules = useMemo(() => rules.some((r) => r.autoDetected), [rules]);
  const forcedProxyCount = useMemo(
    () => rules.filter((r) => r.action === RoutingRuleAction.PROXY).length,
    [rules]
  );

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return rules.filter((rule) => {
      const matchFilter =
        filter === RuleFilterOption.ALL ||
        (filter === RuleFilterOption.PROXY && rule.action === RoutingRuleAction.PROXY) ||
        (filter === RuleFilterOption.DIRECT && rule.action === RoutingRuleAction.DIRECT) ||
        (filter === RuleFilterOption.AUTO && rule.action === RoutingRuleAction.AUTO);

      const matchSearch =
        !q ||
        rule.pattern.toLowerCase().includes(q) ||
        rule.note.toLowerCase().includes(q);
      return matchFilter && matchSearch;
    });
  }, [rules, filter, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(Math.max(1, currentPage), totalPages);

  const pagedRules = useMemo(() => {
    if (filtered.length === 0) return [];
    const start = (safePage - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, safePage, pageSize]);

  useEffect(() => {
    setCurrentPage(1);
  }, [filter, searchQuery, pageSize]);

  return (
    <div className="flex flex-col gap-3 pb-8">
      <div className="rounded-[20px] border border-[#334155]/45 bg-[#162038] p-3.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 flex-1 items-center gap-2 py-1">
            <Globe className="h-5 w-5 shrink-0 text-[#10B981]" />
            <h2 className="truncate text-base font-semibold text-[#F1F5F9]">
              站点端口 / IP 分流规则
            </h2>
          </div>

          <button
            type="button"
            onClick={onAddRule}
            data-testid="header_add_rule_button"
            className="inline-flex min-h-[40px] shrink-0 cursor-pointer items-center gap-1 rounded-full border border-[#334155] px-3.5 text-sm font-semibold text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
          >
            <Plus className="h-4 w-4" />
            <span>新增</span>
          </button>
        </div>

        {(hasAutoRules || forcedProxyCount > 0) && (
          <div className="mt-1 flex flex-wrap items-center gap-2">
            {hasAutoRules && (
              <button
                type="button"
                onClick={onClearAutoRules}
                data-testid="clear_auto_rules_button"
                className="min-h-[36px] cursor-pointer rounded-full px-2.5 text-sm font-medium text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
              >
                清空自动
              </button>
            )}
            {forcedProxyCount > 0 && (
              <button
                type="button"
                onClick={onRequestClearForcedProxyRules}
                data-testid="clear_forced_proxy_rules_button"
                className="inline-flex min-h-[36px] cursor-pointer items-center gap-1 rounded-full px-2.5 text-sm font-medium text-rose-400 transition-colors hover:bg-rose-500/15"
              >
                <Trash2 className="h-4 w-4" />
                <span>清空强制转发 ({forcedProxyCount})</span>
              </button>
            )}
          </div>
        )}

        <input
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="搜索域名、站点:端口、IP 或备注…"
          data-testid="routing_search_input"
          className="mt-2.5 w-full rounded-xl border border-[#334155] bg-[#070C18] px-3.5 py-2.5 text-sm text-[#F1F5F9] placeholder-[#94A3B8]/60 outline-none focus:border-[#22D3EE]"
        />

        <div className="mt-2.5 flex flex-wrap gap-2">
          {Object.values(RuleFilterOption).map((option) => {
            const selected = filter === option;
            return (
              <button
                key={option}
                type="button"
                onClick={() => setFilter(option)}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  selected
                    ? 'border-[#22D3EE] bg-[#22D3EE]/15 text-[#22D3EE]'
                    : 'border-[#334155] bg-[#0F172A] text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                {FILTER_LABELS[option]}
              </button>
            );
          })}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="flex flex-col items-center rounded-[20px] border border-[#334155]/45 bg-[#162038] p-6 text-center">
          <GitBranch className="h-10 w-10 text-[#22D3EE]" />
          <div className="mt-2.5 text-base font-semibold text-[#F1F5F9]">
            {rules.length === 0 ? '访问站点后会自动添加到此处' : '没有匹配的规则'}
          </div>
          <p className="mt-1 max-w-xl text-[13px] leading-5 text-[#94A3B8]">
            首次访问站点端口时会自动测试本地网络是否可达；不可达将走服务端转发并锁定为强制远程规则（同主域名的根域或子域均免测直走远程），除非手动改为本地直连。
          </p>
          {rules.length === 0 && (
            <button
              type="button"
              onClick={onAddRule}
              className="mt-3.5 inline-flex cursor-pointer items-center gap-1.5 rounded-full bg-[#22D3EE] px-4 py-2 text-sm font-semibold text-[#070C18] transition-opacity hover:opacity-90"
            >
              <Plus className="h-4 w-4" />
              <span>手动添加规则</span>
            </button>
          )}
        </div>
      ) : (
        <>
          <div className="flex flex-col gap-2.5">
            {pagedRules.map((rule) => {
              const targetType = RoutingRuleMatcher.classifyPattern(rule.pattern);
              const actionColor =
                rule.action === RoutingRuleAction.PROXY
                  ? '#10B981'
                  : rule.action === RoutingRuleAction.DIRECT
                    ? '#6366F1'
                    : '#F59E0B';

              return (
                <article
                  key={rule.id}
                  data-testid={`routing_rule_card_${rule.id}`}
                  className={`rounded-[14px] border p-3 transition-opacity ${
                    rule.enabled ? 'bg-[#162038]' : 'bg-[#162038]/50 opacity-70'
                  }`}
                  style={{
                    borderColor: rule.enabled ? `${actionColor}66` : 'rgba(51, 65, 85, 0.3)',
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="rounded-md bg-[#22D3EE]/15 px-1.5 py-0.5 font-mono-tabular text-[11px] text-[#22D3EE]">
                          {RULE_TARGET_TYPE_LABELS[targetType]}
                        </span>
                        <span
                          className="rounded-md px-1.5 py-0.5 text-[11px]"
                          style={{
                            color: rule.autoDetected ? '#F59E0B' : '#10B981',
                            backgroundColor: rule.autoDetected
                              ? 'rgba(245, 158, 11, 0.14)'
                              : 'rgba(16, 185, 129, 0.14)',
                          }}
                        >
                          {rule.autoDetected ? '自动探测' : '强制生效'}
                        </span>
                      </div>
                      <div className="mt-1 truncate font-mono-tabular text-sm font-semibold text-[#F1F5F9]">
                        {rule.pattern}
                      </div>
                      {rule.note && (
                        <div className="mt-0.5 line-clamp-2 text-[13px] text-[#94A3B8]">
                          {rule.note}
                        </div>
                      )}
                    </div>

                    <ToggleSwitch
                      checked={rule.enabled}
                      onChange={(enabled) => onToggleRuleEnabled(rule.id, enabled)}
                      ariaLabel={`启用规则 ${rule.pattern}`}
                      testId={`toggle_rule_${rule.id}`}
                    />
                  </div>

                  <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap gap-1.5">
                      {(
                        [
                          [RoutingRuleAction.PROXY, '强制转发', '#10B981'],
                          [RoutingRuleAction.DIRECT, '强制本地', '#6366F1'],
                          [RoutingRuleAction.AUTO, '重测', '#F59E0B'],
                        ] as const
                      ).map(([itemAction, pillLabel, pillColor]) => {
                        const selected = rule.action === itemAction;
                        return (
                          <button
                            key={itemAction}
                            type="button"
                            onClick={() => onQuickChangeAction(rule, itemAction)}
                            className="cursor-pointer rounded-lg border px-2.5 py-1.5 text-[11px] transition-colors whitespace-nowrap"
                            style={{
                              color: selected ? pillColor : '#94A3B8',
                              fontWeight: selected ? 600 : 400,
                              backgroundColor: selected ? `${pillColor}38` : '#0F172A',
                              borderColor: selected ? `${pillColor}bf` : 'rgba(51, 65, 85, 0.35)',
                            }}
                          >
                            {pillLabel}
                          </button>
                        );
                      })}
                    </div>

                    <div className="flex items-center">
                      <button
                        type="button"
                        onClick={() => onEditRule(rule)}
                        aria-label="编辑规则"
                        data-testid={`edit_rule_${rule.id}`}
                        className="inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#F1F5F9]"
                      >
                        <Pencil className="h-4 w-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteRule(rule.id)}
                        aria-label="删除规则"
                        data-testid={`delete_rule_${rule.id}`}
                        className="inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full text-[#F43F5E] transition-colors hover:bg-[#F43F5E]/15"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>

          <PaginationBar
            currentPage={safePage}
            totalPages={totalPages}
            totalItems={filtered.length}
            pageSize={pageSize}
            tagPrefix="rules"
            onPageChange={setCurrentPage}
            onCyclePageSize={() => setPageSize((s) => (s === 10 ? 20 : s === 20 ? 50 : 10))}
          />
        </>
      )}
    </div>
  );
};

interface RecentProbesCardProps {
  records: RouteTraceRecord[];
  onQuickSetRoute: (target: string, action: RoutingRuleAction) => void;
  onClearProbeCache: () => void;
}

const RecentProbesCard: React.FC<RecentProbesCardProps> = ({
  records,
  onQuickSetRoute,
  onClearProbeCache,
}) => {
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const totalPages = Math.max(1, Math.ceil(records.length / pageSize));
  const safePage = Math.min(Math.max(1, currentPage), totalPages);
  const pagedRecords = useMemo(() => {
    if (records.length === 0) return [];
    const start = (safePage - 1) * pageSize;
    return records.slice(start, start + pageSize);
  }, [records, safePage, pageSize]);

  useEffect(() => {
    setCurrentPage(1);
  }, [pageSize]);

  return (
    <div className="flex flex-col gap-2.5 pb-8">
      <div className="flex items-center justify-between rounded-[20px] border border-[#334155]/45 bg-[#162038] px-3.5 py-2.5">
        <div className="flex items-center gap-2">
          <Radar className="h-5 w-5 text-[#F59E0B]" />
          <h2 className="text-base font-semibold text-[#F1F5F9]">实时探测与分流记录</h2>
        </div>
        {records.length > 0 && (
          <button
            type="button"
            onClick={onClearProbeCache}
            className="min-h-[40px] cursor-pointer rounded-full px-3 text-sm font-medium text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
          >
            清空
          </button>
        )}
      </div>

      {records.length === 0 ? (
        <div className="rounded-[20px] border border-[#334155]/45 bg-[#162038] p-6 text-[13px] text-[#94A3B8]">
          代理运行后将在此显示每个域名/IP 的首次探测结果，可一键固定为「远程」或「本地」规则
        </div>
      ) : (
        <>
          <div className="flex flex-col gap-2.5">
            {pagedRecords.map((item) => {
              const outcomeColor =
                item.outcome === RouteOutcome.RULE_PROXY ||
                item.outcome === RouteOutcome.AUTO_PROXY
                  ? '#10B981'
                  : item.outcome === RouteOutcome.RULE_DIRECT ||
                      item.outcome === RouteOutcome.AUTO_LOCAL
                    ? '#6366F1'
                    : '#F43F5E';

              return (
                <article
                  key={`${item.target}:${item.port}`}
                  className="rounded-[14px] border bg-[#162038] p-3"
                  style={{ borderColor: `${outcomeColor}4d` }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono-tabular text-sm font-semibold text-[#F1F5F9]">
                      {item.target}:{item.port}
                    </span>
                    <span className="shrink-0 font-mono-tabular text-[11px] text-[#94A3B8]">
                      {formatTime(item.updatedAtMillis)} · {item.hitCount}次
                    </span>
                  </div>

                  {item.target !== item.resolvedIp && (
                    <div className="mt-0.5 font-mono-tabular text-[11px] text-[#94A3B8]">
                      解析 IP: {item.resolvedIp}
                    </div>
                  )}

                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                    <span
                      className="rounded-lg px-2 py-1 text-[11px]"
                      style={{
                        color: outcomeColor,
                        backgroundColor: `${outcomeColor}24`,
                      }}
                    >
                      {ROUTE_OUTCOME_META[item.outcome].label}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          onQuickSetRoute(`${item.target}:${item.port}`, RoutingRuleAction.PROXY)
                        }
                        className="min-h-[36px] cursor-pointer rounded-full px-2.5 text-xs font-semibold text-[#10B981] hover:bg-[#1E293B]"
                      >
                        走远程
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          onQuickSetRoute(`${item.target}:${item.port}`, RoutingRuleAction.DIRECT)
                        }
                        className="min-h-[36px] cursor-pointer rounded-full px-2.5 text-xs font-semibold text-[#6366F1] hover:bg-[#1E293B]"
                      >
                        走本地
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>

          <PaginationBar
            currentPage={safePage}
            totalPages={totalPages}
            totalItems={records.length}
            pageSize={pageSize}
            tagPrefix="probes"
            onPageChange={setCurrentPage}
            onCyclePageSize={() => setPageSize((s) => (s === 10 ? 20 : s === 20 ? 50 : 10))}
          />
        </>
      )}
    </div>
  );
};

interface DefaultPolicyCardProps {
  selectedMode: DefaultRoutingMode;
  rules: RoutingRule[];
  probeCount: number;
  onModeSelected: (mode: DefaultRoutingMode) => void;
  onClearProbeCache: () => void;
}

const DefaultPolicyCard: React.FC<DefaultPolicyCardProps> = ({
  selectedMode,
  rules,
  probeCount,
  onModeSelected,
  onClearProbeCache,
}) => {
  const proxyCount = rules.filter((r) => r.enabled && r.action === RoutingRuleAction.PROXY).length;
  const directCount = rules.filter((r) => r.enabled && r.action === RoutingRuleAction.DIRECT).length;

  return (
    <div className="rounded-[20px] border border-[#334155]/45 bg-[#162038] p-4">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitBranch className="h-5 w-5 text-[#22D3EE]" />
          <h2 className="text-base font-semibold text-[#F1F5F9]">默认分流策略</h2>
        </div>

        <button
          type="button"
          onClick={onClearProbeCache}
          data-testid="clear_probe_cache_button"
          className="inline-flex min-h-[40px] cursor-pointer items-center gap-1 rounded-full px-3 text-sm font-medium text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
        >
          <RefreshCw className="h-4 w-4" />
          <span>重测缓存</span>
        </button>
      </div>

      <div className="mt-2.5 flex flex-wrap gap-2">
        <span className="rounded-lg bg-[#10B981]/15 px-2 py-1 font-mono-tabular text-[11px] text-[#10B981]">
          远程规则 {proxyCount}
        </span>
        <span className="rounded-lg bg-[#6366F1]/15 px-2 py-1 font-mono-tabular text-[11px] text-[#6366F1]">
          本地规则 {directCount}
        </span>
        <span className="rounded-lg bg-[#F59E0B]/15 px-2 py-1 font-mono-tabular text-[11px] text-[#F59E0B]">
          已记录目标 {probeCount}
        </span>
      </div>

      <div className="mt-3 flex flex-col gap-2.5">
        {Object.values(DefaultRoutingMode).map((mode) => {
          const isSelected = selectedMode === mode;
          const meta = DEFAULT_ROUTING_MODE_META[mode];
          return (
            <button
              key={mode}
              type="button"
              onClick={() => onModeSelected(mode)}
              data-testid={`default_routing_mode_${mode}`}
              className={`flex w-full cursor-pointer items-center gap-3 rounded-[14px] border p-3 text-left transition-colors ${
                isSelected
                  ? 'border-[#22D3EE]/70 bg-[#22D3EE]/10'
                  : 'border-[#334155]/35 bg-[#0F172A]/60 hover:border-[#334155]'
              }`}
            >
              <span
                className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                  isSelected ? 'border-[#22D3EE]' : 'border-[#94A3B8]'
                }`}
              >
                {isSelected && <span className="h-2 w-2 rounded-full bg-[#22D3EE]" />}
              </span>
              <div className="min-w-0 flex-1">
                <div
                  className={`text-[15px] text-[#F1F5F9] ${isSelected ? 'font-semibold' : 'font-normal'}`}
                >
                  {meta.label}
                </div>
                <div className="mt-0.5 text-[13px] text-[#94A3B8]">{meta.description}</div>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
};

interface PaginationBarProps {
  currentPage: number;
  totalPages: number;
  totalItems: number;
  pageSize: number;
  tagPrefix: string;
  onPageChange: (page: number) => void;
  onCyclePageSize: () => void;
}

const PaginationBar: React.FC<PaginationBarProps> = ({
  currentPage,
  totalPages,
  totalItems,
  pageSize,
  tagPrefix,
  onPageChange,
  onCyclePageSize,
}) => {
  return (
    <div className="flex items-center justify-between rounded-[14px] border border-[#334155]/35 bg-[#162038] px-1.5 py-1">
      <button
        type="button"
        disabled={currentPage <= 1}
        onClick={() => onPageChange(currentPage - 1)}
        aria-label="上一页"
        data-testid={`${tagPrefix}_prev_page`}
        className="inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full text-[#F1F5F9] hover:bg-[#1E293B] disabled:cursor-not-allowed disabled:opacity-35"
      >
        <ChevronLeft className="h-5 w-5" />
      </button>

      <div className="flex items-center gap-2">
        <span className="font-mono-tabular text-xs font-medium text-[#F1F5F9]">
          第 {currentPage} / {totalPages} 页 · 共 {totalItems} 条
        </span>
        <button
          type="button"
          onClick={onCyclePageSize}
          data-testid={`${tagPrefix}_page_size`}
          className="cursor-pointer rounded-lg bg-[#22D3EE]/15 px-2 py-1 font-mono-tabular text-[11px] font-semibold text-[#22D3EE] hover:bg-[#22D3EE]/25"
        >
          {pageSize}/页
        </button>
      </div>

      <button
        type="button"
        disabled={currentPage >= totalPages}
        onClick={() => onPageChange(currentPage + 1)}
        aria-label="下一页"
        data-testid={`${tagPrefix}_next_page`}
        className="inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full text-[#F1F5F9] hover:bg-[#1E293B] disabled:cursor-not-allowed disabled:opacity-35"
      >
        <ChevronRight className="h-5 w-5" />
      </button>
    </div>
  );
};
