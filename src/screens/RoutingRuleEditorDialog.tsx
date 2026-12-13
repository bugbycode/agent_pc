import React, { useState } from 'react';
import { Globe, Radar, Wifi } from 'lucide-react';
import {
  ROUTING_RULE_ACTION_META,
  RoutingRule,
  RoutingRuleAction,
} from '../model/proxyModels';
import { RoutingRuleMatcher } from '../proxy/routingEngine';

interface RoutingRuleEditorDialogProps {
  initialRule: RoutingRule | null;
  onDismiss: () => void;
  onSave: (rule: RoutingRule) => void;
}

const SAMPLE_PATTERNS = [
  'example.com:443',
  '192.168.1.10:8080',
  '*.google.com',
  '*.github.com',
  '192.168.0.0/16',
];

function createId(): string {
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `rule-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
}

export const RoutingRuleEditorDialog: React.FC<RoutingRuleEditorDialogProps> = ({
  initialRule,
  onDismiss,
  onSave,
}) => {
  const [pattern, setPattern] = useState(initialRule?.pattern ?? '');
  const [action, setAction] = useState<RoutingRuleAction>(
    initialRule?.action ?? RoutingRuleAction.PROXY
  );
  const [note, setNote] = useState(initialRule?.note ?? '');
  const [validationError, setValidationError] = useState<string | null>(null);

  const handleSave = () => {
    const err = RoutingRuleMatcher.validatePattern(pattern);
    if (err) {
      setValidationError(err);
      return;
    }
    onSave({
      id: initialRule?.id ?? createId(),
      pattern: RoutingRuleMatcher.normalizePattern(pattern),
      action,
      enabled: initialRule?.enabled ?? true,
      note: note.trim(),
      autoDetected: action === RoutingRuleAction.AUTO && (initialRule?.autoDetected ?? false),
      updatedAtMillis: Date.now(),
    });
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-xs"
      onClick={onDismiss}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={initialRule ? '编辑分流规则' : '添加域名 / IP 分流规则'}
        className="max-h-[90vh] w-full max-w-[520px] overflow-y-auto rounded-[24px] border border-[#334155]/75 bg-[#0F172A] p-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <h2 className="font-display text-xl font-semibold text-[#F1F5F9]">
          {initialRule ? '编辑分流规则' : '添加域名 / IP 分流规则'}
        </h2>

        <div className="mt-4 flex flex-col gap-3">
          <div>
            <label className="mb-1 block text-xs font-medium text-[#94A3B8]">
              站点:端口、域名、泛域名、IP 或网段
            </label>
            <input
              type="text"
              value={pattern}
              onChange={(e) => {
                setPattern(e.target.value);
                setValidationError(null);
              }}
              placeholder="例如 example.com:443 / *.google.com / 192.168.1.0/24"
              data-testid="routing_pattern_input"
              className="w-full rounded-xl border border-[#334155] bg-[#070C18] px-3.5 py-2.5 font-mono-tabular text-sm text-[#F1F5F9] placeholder-[#94A3B8]/50 outline-none focus:border-[#22D3EE]"
            />
          </div>

          <div>
            <div className="mb-1.5 text-sm font-semibold text-[#94A3B8]">常用示例（点击填入）</div>
            <div className="flex flex-wrap gap-2">
              {SAMPLE_PATTERNS.map((sample) => {
                const selected = pattern.trim().toLowerCase() === sample.toLowerCase();
                return (
                  <button
                    key={sample}
                    type="button"
                    onClick={() => {
                      setPattern(sample);
                      setValidationError(null);
                    }}
                    className={`cursor-pointer rounded-lg border px-2.5 py-1 font-mono-tabular text-xs transition-colors whitespace-nowrap ${
                      selected
                        ? 'border-[#22D3EE] bg-[#22D3EE]/15 text-[#22D3EE]'
                        : 'border-[#334155] bg-[#162038] text-[#94A3B8] hover:text-[#F1F5F9]'
                    }`}
                  >
                    {sample}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <div className="mb-1.5 text-sm font-semibold text-[#94A3B8]">流量出口选择</div>
            <div className="flex flex-col gap-2">
              {Object.values(RoutingRuleAction).map((item) => {
                const isSelected = action === item;
                const Icon =
                  item === RoutingRuleAction.PROXY
                    ? Globe
                    : item === RoutingRuleAction.DIRECT
                      ? Wifi
                      : Radar;
                return (
                  <button
                    key={item}
                    type="button"
                    onClick={() => setAction(item)}
                    data-testid={`rule_action_${item}`}
                    className={`flex w-full cursor-pointer items-center gap-2.5 rounded-xl border px-3 py-2.5 text-left transition-colors ${
                      isSelected
                        ? 'border-[#22D3EE]/70 bg-[#22D3EE]/12 text-[#F1F5F9]'
                        : 'border-[#334155]/40 bg-[#162038] text-[#94A3B8] hover:text-[#F1F5F9]'
                    }`}
                  >
                    <span
                      className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                        isSelected ? 'border-[#22D3EE]' : 'border-[#94A3B8]'
                      }`}
                    >
                      {isSelected && <span className="h-2 w-2 rounded-full bg-[#22D3EE]" />}
                    </span>
                    <Icon className="h-[18px] w-[18px] shrink-0" />
                    <span className="text-[15px]">{ROUTING_RULE_ACTION_META[item].label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[#94A3B8]">备注（可选）</label>
            <input
              type="text"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="例如 公司内网 / 海外服务"
              data-testid="routing_note_input"
              className="w-full rounded-xl border border-[#334155] bg-[#070C18] px-3.5 py-2.5 text-sm text-[#F1F5F9] placeholder-[#94A3B8]/50 outline-none focus:border-[#22D3EE]"
            />
          </div>

          {validationError && <p className="text-[13px] text-[#F43F5E]">{validationError}</p>}

          <div className="mt-2 flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onDismiss}
              className="cursor-pointer rounded-full px-4 py-2 text-sm font-medium text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#F1F5F9]"
            >
              取消
            </button>
            <button
              type="button"
              onClick={handleSave}
              data-testid="save_routing_rule_button"
              className="cursor-pointer rounded-full bg-[#22D3EE] px-4 py-2 text-sm font-semibold text-[#070C18] transition-opacity hover:opacity-90"
            >
              保存规则
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
