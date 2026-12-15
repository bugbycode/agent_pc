import {
  ProxyProtocol,
  ProxyServerProfile,
} from '../model/proxyModels';

export interface HandshakeResult {
  ok: boolean;
  latencyMs?: number;
  tlsProtocol?: string;
  error?: string;
}

export async function testServerHandshake(
  profile: ProxyServerProfile,
  timeoutMs = 5000
): Promise<HandshakeResult> {
  if (!profile.host.trim() || profile.port < 1 || profile.port > 65535) {
    return { ok: false, error: '服务端地址或端口无效' };
  }

  if (profile.protocol === ProxyProtocol.MTLS_MUX && !profile.clientCertBase64 && !profile.clientCertPath) {
    return { ok: false, error: '请先导入客户端证书 (.p12 / .pfx / .bks)' };
  }

  try {
    const response = await fetch('/api/handshake', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: profile.protocol,
        host: profile.host,
        port: profile.port,
        username: profile.username,
        password: profile.password,
        clientCertBase64: profile.clientCertBase64,
        clientCertPassword: profile.clientCertPassword,
        caCertBase64: profile.caCertBase64,
        trustAllServerCerts: profile.trustAllServerCerts,
        timeoutMs,
      }),
    });

    const data = (await response.json()) as HandshakeResult;
    if (!response.ok || !data.ok) {
      return { ok: false, error: data.error || '无法到达服务端' };
    }
    return {
      ok: true,
      latencyMs: data.latencyMs ?? 1,
      tlsProtocol: data.tlsProtocol,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : '网络请求失败',
    };
  }
}

import type {
  ProxyLogEntry,
  ProxySettings,
  RouteTraceRecord,
  RoutingRule,
  RoutingRuleAction,
  TrafficSnapshot,
  TunnelSnapshot,
} from '../model/proxyModels';

export interface TargetProbeResult {
  ok: boolean;
  reachable: boolean;
  resolvedIp: string;
  detail: string;
}

export async function probeTargetReachability(
  target: string,
  port: number
): Promise<TargetProbeResult> {
  try {
    const response = await fetch('/api/probe-target', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, port }),
    });
    const data = (await response.json()) as TargetProbeResult;
    return data;
  } catch (err) {
    return {
      ok: false,
      reachable: false,
      resolvedIp: target,
      detail: err instanceof Error ? err.message : '探测请求失败',
    };
  }
}

export interface AutoRuleUpdatePayload {
  pattern: string;
  action: RoutingRuleAction;
  note: string;
  updatedAtMillis: number;
}

export interface DaemonStatusResponse {
  ok: boolean;
  traffic: TrafficSnapshot;
  tunnels?: Record<string, TunnelSnapshot>;
  logs: ProxyLogEntry[];
  routeRecords: RouteTraceRecord[];
  localProxyEndpoint: string;
  autoRuleUpdates?: AutoRuleUpdatePayload[];
}

export async function startDaemonTunnel(
  profile: ProxyServerProfile,
  settings: ProxySettings,
  rules: RoutingRule[]
): Promise<{ ok: boolean; error?: string }> {
  try {
    const response = await fetch('/api/tunnel/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile, settings, rules }),
    });
    return (await response.json()) as { ok: boolean; error?: string };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : '无法连接本地代理守护进程',
    };
  }
}

export async function stopDaemonTunnel(): Promise<void> {
  try {
    await fetch('/api/tunnel/stop', { method: 'POST' });
  } catch {
    // Ignore stop errors if server is already shutting down
  }
}

export async function fetchDaemonStatus(): Promise<DaemonStatusResponse | null> {
  try {
    const response = await fetch('/api/tunnel/status');
    if (!response.ok) return null;
    return (await response.json()) as DaemonStatusResponse;
  } catch {
    return null;
  }
}

export async function pushDaemonConfig(
  settings: ProxySettings,
  rules: RoutingRule[]
): Promise<void> {
  try {
    await fetch('/api/tunnel/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ settings, rules }),
    });
  } catch {
    // Ignore transient config sync failures
  }
}

export async function clearDaemonProbes(): Promise<void> {
  try {
    await fetch('/api/tunnel/clear-probes', { method: 'POST' });
  } catch {
    // Ignore transient failures
  }
}

export async function clearDaemonLogs(): Promise<void> {
  try {
    await fetch('/api/tunnel/clear-logs', { method: 'POST' });
  } catch {
    // Ignore transient failures
  }
}

export async function reconnectDaemonTunnel(
  serverId: string
): Promise<{ ok: boolean; error?: string }> {
  try {
    const response = await fetch('/api/tunnel/reconnect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ serverId }),
    });
    return (await response.json()) as { ok: boolean; error?: string };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : '触发重连失败',
    };
  }
}

export async function ensureDaemonTunnelsAlive(): Promise<void> {
  try {
    await fetch('/api/tunnel/ensure-alive', { method: 'POST' });
  } catch {
    // Ignore transient foreground wake-up errors
  }
}

