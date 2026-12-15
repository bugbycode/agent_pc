import React from 'react';
import {
  CheckCircle2,
  Circle,
  Gauge,
  KeyRound,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  getServerEndpoint,
  hasServerClientCertificate,
  hasServerCredentials,
  ProxyProtocol,
  ProxyServerProfile,
  TunnelConnectionStatus,
} from '../model/proxyModels';
import { ProxyUiState } from '../hooks/useProxyViewModel';
import { ProtocolBadge } from '../components/ProxyComponents';

interface ServersScreenProps {
  state: ProxyUiState;
  onSelectServer: (serverId: string) => void;
  onAddServer: () => void;
  onEditServer: (profile: ProxyServerProfile) => void;
  onDeleteServer: (serverId: string) => void;
  onTestServer: (profile: ProxyServerProfile) => void;
  onReconnectServer: (serverId: string) => void;
}

export const ServersScreen: React.FC<ServersScreenProps> = ({
  state,
  onSelectServer,
  onAddServer,
  onEditServer,
  onDeleteServer,
  onTestServer,
  onReconnectServer,
}) => {
  const { servers, activeServer, testingServerIds, tunnels } = state;

  return (
    <div className="relative mx-auto h-full w-full max-w-[1440px] px-4 py-4 md:px-6">
      {servers.length === 0 ? (
        <div className="flex h-full min-h-[420px] items-center justify-center p-2">
          <div className="flex w-full max-w-[460px] flex-col items-center rounded-[24px] border border-[#334155]/45 bg-[#162038] p-7 text-center">
            <Network className="h-12 w-12 text-[#22D3EE]" />
            <h2 className="mt-3.5 font-display text-xl font-semibold text-[#F1F5F9]">
              还没有代理节点
            </h2>
            <p className="mt-1.5 text-[13px] leading-5 text-[#94A3B8]">
              支持对接 mTLS 双向认证加密服务端（导入 .p12 / .bks 证书即可多路复用转发全机流量），也兼容
              SOCKS5 与 HTTP 代理。
            </p>
            <button
              type="button"
              onClick={onAddServer}
              data-testid="empty_add_server_button"
              className="mt-4.5 inline-flex cursor-pointer items-center gap-1.5 rounded-full bg-[#22D3EE] px-5 py-2.5 text-sm font-semibold text-[#070C18] transition-opacity hover:opacity-90"
            >
              <Plus className="h-[18px] w-[18px]" />
              <span>添加代理节点</span>
            </button>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 pb-24 md:grid-cols-2 xl:grid-cols-3">
          {servers.map((profile) => {
            const isActive = profile.id === activeServer?.id;
            const tunnelSnapshot = tunnels[profile.id];
            const isTesting = testingServerIds.has(profile.id);
            const hasCertBadge =
              profile.protocol === ProxyProtocol.MTLS_MUX && hasServerClientCertificate(profile);
            const hasAuthBadge = !hasCertBadge && hasServerCredentials(profile);
            const hasLatencyBadge = profile.latencyMs !== null;
            const hasTunnelBadge = Boolean(tunnelSnapshot);

            let tunnelChipColor = '#22D3EE';
            let tunnelChipText = '待配置就绪';
            if (tunnelSnapshot) {
              switch (tunnelSnapshot.status) {
                case TunnelConnectionStatus.CONNECTED:
                  tunnelChipColor = '#10B981';
                  tunnelChipText =
                    profile.protocol === ProxyProtocol.MTLS_MUX
                      ? '隧道已连接 · 20s心跳'
                      : '节点已连通';
                  break;
                case TunnelConnectionStatus.CONNECTING:
                  tunnelChipColor = '#F59E0B';
                  tunnelChipText = '连接服务端中…';
                  break;
                case TunnelConnectionStatus.RECONNECTING:
                  tunnelChipColor = '#F59E0B';
                  tunnelChipText = '自动重连中…';
                  break;
                case TunnelConnectionStatus.ERROR:
                  tunnelChipColor = '#F43F5E';
                  tunnelChipText = '连接异常 · 重试中';
                  break;
                case TunnelConnectionStatus.DISCONNECTED:
                  tunnelChipColor = '#22D3EE';
                  tunnelChipText = '待配置就绪';
                  break;
              }
            }

            return (
              <article
                key={profile.id}
                data-testid={`server_card_${profile.id}`}
                onClick={() => onSelectServer(profile.id)}
                className={`flex cursor-pointer flex-col rounded-[20px] px-4 py-3.5 transition-colors ${
                  isActive
                    ? 'border-[1.5px] border-[#22D3EE]/85 bg-[#1E293B]'
                    : 'border border-[#334155]/45 bg-[#162038] hover:border-[#334155]'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  {isActive ? (
                    <CheckCircle2
                      aria-label="当前选中节点"
                      className="h-[22px] w-[22px] shrink-0 text-[#22D3EE]"
                    />
                  ) : (
                    <Circle
                      aria-label="选择节点"
                      className="h-[22px] w-[22px] shrink-0 text-[#94A3B8]"
                    />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-base font-semibold text-[#F1F5F9]">
                      {profile.name}
                    </div>
                    <div className="truncate font-mono-tabular text-xs font-medium text-[#94A3B8]">
                      {getServerEndpoint(profile)}
                    </div>
                  </div>
                  <ProtocolBadge protocol={profile.protocol} />
                </div>

                {(hasCertBadge || hasAuthBadge || hasLatencyBadge || hasTunnelBadge) && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-2">
                    {tunnelSnapshot && (
                      <span
                        className="inline-flex items-center rounded-lg px-2 py-1 font-mono-tabular text-[11px] font-medium"
                        style={{
                          color: tunnelChipColor,
                          backgroundColor: `${tunnelChipColor}29`,
                        }}
                      >
                        {tunnelChipText}
                      </span>
                    )}
                    {hasCertBadge && (
                      <span className="inline-flex max-w-[200px] items-center gap-1 rounded-lg bg-[#10B981]/15 px-2 py-1 font-mono-tabular text-[11px] text-[#10B981]">
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                        <span className="truncate">{profile.clientCertName || 'mTLS 证书'}</span>
                      </span>
                    )}
                    {hasAuthBadge && (
                      <span className="inline-flex items-center gap-1 rounded-lg bg-[#312E81]/50 px-2 py-1 text-[11px] text-[#E0E7FF]">
                        <KeyRound className="h-3.5 w-3.5 shrink-0" />
                        <span>账号认证</span>
                      </span>
                    )}
                    {hasLatencyBadge && (
                      <span className="inline-flex items-center rounded-lg bg-[#10B981]/15 px-2 py-1 font-mono-tabular text-[11px] text-[#10B981]">
                        {profile.latencyMs} ms
                      </span>
                    )}
                  </div>
                )}

                <div className="my-2.5 h-px w-full bg-[#334155]/35" />

                <div
                  className="flex items-center justify-between gap-1"
                  onClick={(e) => e.stopPropagation()}
                >
                  <button
                    type="button"
                    onClick={() => onReconnectServer(profile.id)}
                    data-testid={`reconnect_server_${profile.id}`}
                    className="inline-flex min-h-[40px] cursor-pointer items-center gap-1 rounded-full px-3 text-sm font-medium text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
                  >
                    <RefreshCw className="h-4 w-4" />
                    <span>重连</span>
                  </button>

                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      disabled={isTesting}
                      onClick={() => onTestServer(profile)}
                      data-testid={`test_server_${profile.id}`}
                      className="inline-flex min-h-[40px] cursor-pointer items-center gap-1 rounded-full px-3 text-sm font-medium text-[#22D3EE] transition-colors hover:bg-[#1E293B] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <Gauge className="h-4 w-4" />
                      <span>{isTesting ? '测试中' : '测速'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onEditServer(profile)}
                      aria-label="编辑节点"
                      data-testid={`edit_server_${profile.id}`}
                      className="inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#F1F5F9]"
                    >
                      <Pencil className="h-4 w-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteServer(profile.id)}
                      aria-label="删除节点"
                      data-testid={`delete_server_${profile.id}`}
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
      )}

      <button
        type="button"
        onClick={onAddServer}
        aria-label="添加代理节点"
        data-testid="add_server_fab"
        className="fixed right-6 bottom-20 z-30 flex h-14 w-14 cursor-pointer items-center justify-center rounded-2xl bg-[#22D3EE] text-[#070C18] shadow-xl transition-transform hover:scale-105 active:scale-95 md:bottom-6"
      >
        <Plus className="h-6 w-6" />
      </button>
    </div>
  );
};
