import React from 'react';
import { Power, RefreshCw, Shield, AlertTriangle, type LucideIcon } from 'lucide-react';
import { ConnectionStatus, PROXY_PROTOCOL_META, ProxyProtocol } from '../model/proxyModels';

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(2)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB`;
}

export function formatRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatDuration(elapsedMs: number): string {
  const totalSec = Math.max(0, Math.floor(elapsedMs / 1000));
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  return h > 0 ? `${pad(h)}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

export function formatTime(tsMs: number): string {
  const d = new Date(tsMs);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatTimeWithMs(tsMs: number): string {
  const d = new Date(tsMs);
  const pad = (n: number, len = 2) => String(n).padStart(len, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

interface ConnectionOrbButtonProps {
  status: ConnectionStatus;
  enabled: boolean;
  onClick: () => void;
}

export const ConnectionOrbButton: React.FC<ConnectionOrbButtonProps> = ({
  status,
  enabled,
  onClick,
}) => {
  const accentColor =
    status === ConnectionStatus.CONNECTED
      ? '#10B981'
      : status === ConnectionStatus.CONNECTING
        ? '#F59E0B'
        : status === ConnectionStatus.ERROR
          ? '#F43F5E'
          : '#22D3EE';

  const labelText =
    status === ConnectionStatus.CONNECTED
      ? '关闭代理'
      : status === ConnectionStatus.CONNECTING
        ? '接管中...'
        : status === ConnectionStatus.ERROR
          ? '重试代理'
          : '开启代理';

  const IconComp =
    status === ConnectionStatus.CONNECTED
      ? Shield
      : status === ConnectionStatus.CONNECTING
        ? RefreshCw
        : status === ConnectionStatus.ERROR
          ? AlertTriangle
          : Power;

  const isPulsing =
    status === ConnectionStatus.CONNECTED || status === ConnectionStatus.CONNECTING;

  return (
    <div className="relative flex h-[164px] w-[164px] items-center justify-center">
      {isPulsing && (
        <>
          <span
            className="orb-pulse-ring pointer-events-none absolute h-[142px] w-[142px] rounded-full border-2"
            style={{ borderColor: accentColor }}
          />
          <span
            className="pointer-events-none absolute h-[134px] w-[134px] rounded-full border opacity-25"
            style={{ borderColor: accentColor }}
          />
        </>
      )}

      <button
        type="button"
        disabled={!enabled}
        onClick={onClick}
        aria-label={labelText}
        data-testid="vpn_toggle_button"
        className="group relative flex h-[124px] w-[124px] cursor-pointer flex-col items-center justify-center rounded-full bg-[#1E293B]/90 transition-transform duration-150 hover:scale-[1.03] active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#22D3EE] disabled:cursor-not-allowed disabled:opacity-60"
        style={{
          border: `2.5px solid ${accentColor}d9`,
          boxShadow: `0 10px 28px -6px rgba(0,0,0,0.6), inset 0 0 28px ${accentColor}30`,
        }}
      >
        <IconComp
          className={`h-9 w-9 transition-colors ${status === ConnectionStatus.CONNECTING ? 'animate-spin' : ''}`}
          style={{ color: accentColor }}
        />
        <span className="mt-1.5 text-sm font-semibold text-[#F1F5F9] whitespace-nowrap">
          {labelText}
        </span>
      </button>
    </div>
  );
};

interface ProtocolBadgeProps {
  protocol: ProxyProtocol;
  className?: string;
}

export const ProtocolBadge: React.FC<ProtocolBadgeProps> = ({ protocol, className = '' }) => {
  const color =
    protocol === ProxyProtocol.MTLS_MUX
      ? '#10B981'
      : protocol === ProxyProtocol.SOCKS5
        ? '#22D3EE'
        : '#6366F1';

  return (
    <span
      className={`inline-flex shrink-0 items-center rounded-lg px-2 py-1 font-mono-tabular text-[11px] font-medium whitespace-nowrap ${className}`}
      style={{
        color,
        backgroundColor: `${color}26`,
        border: `1px solid ${color}73`,
      }}
    >
      {PROXY_PROTOCOL_META[protocol].displayName}
    </span>
  );
};

interface TelemetryMetricCardProps {
  title: string;
  primaryValue: string;
  secondaryValue: string;
  icon: LucideIcon;
  accentColor: string;
}

export const TelemetryMetricCard: React.FC<TelemetryMetricCardProps> = ({
  title,
  primaryValue,
  secondaryValue,
  icon: Icon,
  accentColor,
}) => {
  return (
    <div className="flex flex-col rounded-[18px] border border-[#334155]/45 bg-[#162038] p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[13px] text-[#94A3B8]">{title}</span>
        <div
          className="flex h-[30px] w-[30px] shrink-0 items-center justify-center rounded-[10px]"
          style={{ backgroundColor: `${accentColor}24` }}
        >
          <Icon className="h-[18px] w-[18px]" style={{ color: accentColor }} />
        </div>
      </div>
      <div className="mt-2.5 truncate font-mono-tabular text-xl font-semibold text-[#F1F5F9]">
        {primaryValue}
      </div>
      <div className="mt-1 truncate font-mono-tabular text-[11px] text-[#94A3B8]">
        {secondaryValue}
      </div>
    </div>
  );
};

interface ToggleSwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  ariaLabel: string;
  testId?: string;
}

export const ToggleSwitch: React.FC<ToggleSwitchProps> = ({
  checked,
  onChange,
  ariaLabel,
  testId,
}) => {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      data-testid={testId}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#22D3EE] ${
        checked
          ? 'border-[#22D3EE] bg-[#22D3EE]'
          : 'border-[#334155] bg-[#1E293B]'
      }`}
    >
      <span
        className={`inline-block h-5 w-5 transform rounded-full transition-transform duration-150 ${
          checked ? 'translate-x-6 bg-[#070C18]' : 'translate-x-1 bg-[#94A3B8]'
        }`}
      />
    </button>
  );
};
