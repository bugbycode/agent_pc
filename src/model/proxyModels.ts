export enum ProxyProtocol {
  MTLS_MUX = 'MTLS_MUX',
  SOCKS5 = 'SOCKS5',
  HTTP_CONNECT = 'HTTP_CONNECT',
}

export const PROXY_PROTOCOL_META: Record<
  ProxyProtocol,
  { displayName: string; defaultPort: number }
> = {
  [ProxyProtocol.MTLS_MUX]: { displayName: 'mTLS 加密隧道', defaultPort: 8443 },
  [ProxyProtocol.SOCKS5]: { displayName: 'SOCKS5', defaultPort: 1080 },
  [ProxyProtocol.HTTP_CONNECT]: { displayName: 'HTTP / HTTPS', defaultPort: 8080 },
};

export enum ConnectionStatus {
  DISCONNECTED = 'DISCONNECTED',
  CONNECTING = 'CONNECTING',
  CONNECTED = 'CONNECTED',
  ERROR = 'ERROR',
}

export enum LogLevel {
  INFO = 'INFO',
  PROTOCOL = 'PROTOCOL',
  WARN = 'WARN',
  ERROR = 'ERROR',
}

export interface ProxyServerProfile {
  id: string;
  name: string;
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username: string;
  password: string;
  clientCertPath: string;
  clientCertName: string;
  clientCertPassword: string;
  clientCertBase64?: string;
  caCertPath: string;
  caCertName: string;
  caCertBase64?: string;
  trustAllServerCerts: boolean;
  latencyMs: number | null;
}

export function getServerEndpoint(profile: Pick<ProxyServerProfile, 'host' | 'port'>): string {
  return `${profile.host}:${profile.port}`;
}

export function hasServerCredentials(profile: Pick<ProxyServerProfile, 'username'>): boolean {
  return profile.username.trim().length > 0;
}

export function hasServerClientCertificate(
  profile: Pick<ProxyServerProfile, 'clientCertPath' | 'clientCertName'>
): boolean {
  return profile.clientCertPath.trim().length > 0 || profile.clientCertName.trim().length > 0;
}

export enum RoutingRuleAction {
  PROXY = 'PROXY',
  DIRECT = 'DIRECT',
  AUTO = 'AUTO',
}

export const ROUTING_RULE_ACTION_META: Record<
  RoutingRuleAction,
  { label: string; shortLabel: string }
> = {
  [RoutingRuleAction.PROXY]: { label: '通过服务端转发', shortLabel: '远程代理' },
  [RoutingRuleAction.DIRECT]: { label: '使用本地网络', shortLabel: '本地直连' },
  [RoutingRuleAction.AUTO]: { label: '智能探测（本地→远程→本地）', shortLabel: '智能探测' },
};

export enum DefaultRoutingMode {
  AUTO_PROBE_LOCAL_FIRST = 'AUTO_PROBE_LOCAL_FIRST',
  PROXY_ALL = 'PROXY_ALL',
  DIRECT_ALL = 'DIRECT_ALL',
}

export const DEFAULT_ROUTING_MODE_META: Record<
  DefaultRoutingMode,
  { label: string; description: string }
> = {
  [DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST]: {
    label: '智能探测（首次测本地 → 远程锁定 → 本地）',
    description:
      '首次连接测本地；不可达则切远程并锁定，同主域名后续请求免测直走远程，除非手动改本地直连',
  },
  [DefaultRoutingMode.PROXY_ALL]: {
    label: '默认通过服务端转发',
    description: '未命中规则的域名和 IP 一律走远程服务端转发',
  },
  [DefaultRoutingMode.DIRECT_ALL]: {
    label: '默认使用本地网络',
    description: '仅规则指定远程转发的域名或 IP 走服务端，其余直连本地网络',
  },
};

export enum RouteOutcome {
  RULE_PROXY = 'RULE_PROXY',
  RULE_DIRECT = 'RULE_DIRECT',
  AUTO_LOCAL = 'AUTO_LOCAL',
  AUTO_PROXY = 'AUTO_PROXY',
  AUTO_FALLBACK_LOCAL = 'AUTO_FALLBACK_LOCAL',
}

export const ROUTE_OUTCOME_META: Record<RouteOutcome, { label: string }> = {
  [RouteOutcome.RULE_PROXY]: { label: '规则 · 远程转发' },
  [RouteOutcome.RULE_DIRECT]: { label: '规则 · 本地直连' },
  [RouteOutcome.AUTO_LOCAL]: { label: '探测 · 本地可达' },
  [RouteOutcome.AUTO_PROXY]: { label: '探测 · 切换远程' },
  [RouteOutcome.AUTO_FALLBACK_LOCAL]: { label: '探测 · 均不可达回落本地' },
};

export interface RoutingRule {
  id: string;
  pattern: string;
  action: RoutingRuleAction;
  enabled: boolean;
  note: string;
  autoDetected: boolean;
  updatedAtMillis: number;
}

export interface RouteTraceRecord {
  target: string;
  resolvedIp: string;
  port: number;
  outcome: RouteOutcome;
  hitCount: number;
  updatedAtMillis: number;
}

export interface ProxySettings {
  autoConnectOnLaunch: boolean;
  autoStartOnBoot: boolean;
  bypassLan: boolean;
  mtu: number;
  defaultRoutingMode: DefaultRoutingMode;
}

export const DEFAULT_PROXY_SETTINGS: ProxySettings = {
  autoConnectOnLaunch: true,
  autoStartOnBoot: false,
  bypassLan: false,
  mtu: 1500,
  defaultRoutingMode: DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
};

export interface TrafficSnapshot {
  status: ConnectionStatus;
  activeServerName: string;
  activeEndpoint: string;
  activeProtocol: ProxyProtocol | null;
  activeDnsSummary: string;
  bytesUp: number;
  bytesDown: number;
  uploadBytesPerSec: number;
  downloadBytesPerSec: number;
  activeTcpSessions: number;
  totalConnectionsHandled: number;
  dnsQueriesHandled: number;
  connectedSinceMillis: number | null;
  errorMessage: string | null;
}

export const INITIAL_TRAFFIC_SNAPSHOT: TrafficSnapshot = {
  status: ConnectionStatus.DISCONNECTED,
  activeServerName: '',
  activeEndpoint: '',
  activeProtocol: null,
  activeDnsSummary: '本地网卡默认',
  bytesUp: 0,
  bytesDown: 0,
  uploadBytesPerSec: 0,
  downloadBytesPerSec: 0,
  activeTcpSessions: 0,
  totalConnectionsHandled: 0,
  dnsQueriesHandled: 0,
  connectedSinceMillis: null,
  errorMessage: null,
};

export enum TunnelConnectionStatus {
  DISCONNECTED = 'DISCONNECTED',
  CONNECTING = 'CONNECTING',
  CONNECTED = 'CONNECTED',
  RECONNECTING = 'RECONNECTING',
  ERROR = 'ERROR',
}

export interface TunnelSnapshot {
  status: TunnelConnectionStatus;
  serverId: string;
  serverName: string;
  endpoint: string;
  protocol: ProxyProtocol | null;
  tlsProtocol: string;
  connectedSinceMillis: number | null;
  lastHeartbeatSentMillis: number | null;
  lastHeartbeatReceivedMillis: number | null;
  reconnectAttempt: number;
  statusMessage: string;
  errorMessage: string | null;
}

export const INITIAL_TUNNEL_SNAPSHOT: TunnelSnapshot = {
  status: TunnelConnectionStatus.DISCONNECTED,
  serverId: '',
  serverName: '',
  endpoint: '',
  protocol: null,
  tlsProtocol: '',
  connectedSinceMillis: null,
  lastHeartbeatSentMillis: null,
  lastHeartbeatReceivedMillis: null,
  reconnectAttempt: 0,
  statusMessage: '尚未配置代理节点',
  errorMessage: null,
};

export interface ProxyLogEntry {
  id: number;
  timestampMillis: number;
  level: LogLevel;
  tag: string;
  message: string;
}
