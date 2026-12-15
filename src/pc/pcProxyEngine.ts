import dns from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import net from 'node:net';
import tls from 'node:tls';
import { Duplex } from 'node:stream';
import {
  ConnectionStatus,
  DEFAULT_PROXY_SETTINGS,
  DEFAULT_ROUTING_MODE_META,
  DefaultRoutingMode,
  INITIAL_TRAFFIC_SNAPSHOT,
  LogLevel,
  PROXY_PROTOCOL_META,
  ProxyLogEntry,
  ProxyProtocol,
  ProxyServerProfile,
  ProxySettings,
  ROUTE_OUTCOME_META,
  RouteOutcome,
  RouteTraceRecord,
  RoutingRule,
  RoutingRuleAction,
  TrafficSnapshot,
} from '../model/proxyModels.js';
import {
  decodeFrameBytes,
  encodeFrame,
  FrameType,
  generateTokenHex,
  MAX_FRAME_LENGTH,
} from '../proxy/bugByCodeCodec.js';
import { parseIpv4OrNull } from '../proxy/ipPacketCodec.js';
import { LocalProbeEvaluator, RoutingRuleMatcher } from '../proxy/routingEngine.js';
import { disableOsSystemProxy, enableOsSystemProxy } from './systemProxy.js';

const LOCAL_PROXY_HOST = '127.0.0.1';
const LOCAL_PROXY_PORT = 10808;
const MAX_LOGS = 2000;
const MAX_ROUTE_RECORDS = 120;
const MAX_REPLAY_BUFFER_BYTES = 32 * 1024;
const LOCAL_PROBE_TIMEOUT_MS = 2200;
const LOCAL_CONNECT_TIMEOUT_MS = 5000;
const LOCAL_TLS_FIRST_RESPONSE_TIMEOUT_MS = 2500;
const LOCAL_FIRST_RESPONSE_TIMEOUT_MS = 4000;

class LocalHttpUnreachableException extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LocalHttpUnreachableException';
  }
}

class RemoteHttpUnreachableException extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RemoteHttpUnreachableException';
  }
}

function formatByteCount(bytes: number): string {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)}MB`;
}

function formatElapsedMs(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)}s`;
  return `${Math.floor(ms / 60_000)}m${Math.floor((ms % 60_000) / 1000)}s`;
}

export interface AutoRuleUpdate {
  pattern: string;
  action: RoutingRuleAction;
  note: string;
  updatedAtMillis: number;
}

interface RoutedStreamResult {
  stream: Duplex;
  outcome: RouteOutcome;
  targetLabel: string;
  cacheKey: string;
  resolvedIp: string;
  routeReason: string;
  canAutoFailoverOnReset: boolean;
  pendingLocalVerification?: boolean;
  pendingLocalDetail?: string;
  pendingRemoteVerification?: boolean;
  pendingRemoteNote?: string;
}

class MtlsMuxChannel {
  private socket: tls.TLSSocket | null = null;
  private recvBuffer = Buffer.alloc(0);
  private pendingConnects = new Map<
    string,
    { resolve: (ok: boolean) => void; timer: NodeJS.Timeout }
  >();
  private activeStreams = new Map<string, MtlsVirtualStream>();
  private streamTargets = new Map<string, string>();
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private lastWriteMs = Date.now();
  private lastReadMs = Date.now();
  private closed = false;
  private hasConnectedOnce = false;
  private connectPromise: Promise<{ tlsProtocol: string | null }> | null = null;

  constructor(
    private readonly profile: ProxyServerProfile,
    private readonly onLog: (level: LogLevel, tag: string, msg: string) => void
  ) {}

  async connect(timeoutMs = 10000): Promise<{ tlsProtocol: string | null }> {
    if (this.socket && !this.socket.destroyed) {
      return { tlsProtocol: this.socket.getProtocol() };
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    const endpoint = `${this.profile.host}:${this.profile.port}`;
    const isReconnect = this.hasConnectedOnce;
    if (isReconnect) {
      this.onLog(LogLevel.INFO, 'mTLS', `检测到复用通道已断开，正在重连 -> ${endpoint}`);
    }

    this.connectPromise = (async () => {
      if (!this.profile.clientCertBase64) {
        throw new Error('请先导入客户端证书 (.p12 / .pfx / .bks)');
      }

      const pfx = Buffer.from(this.profile.clientCertBase64, 'base64');
      if (pfx.length >= 4) {
        const bksVersion = pfx.readUInt32BE(0);
        if ((bksVersion === 1 || bksVersion === 2) && pfx[0] !== 0x30) {
          throw new Error(
            'PC 桌面端基于 OpenSSL，不支持直接加载 Android .bks 证书，请在节点配置中改用 PKCS12 (.p12 / .pfx) 客户端证书'
          );
        }
      }
      const options: tls.ConnectionOptions = {
        host: this.profile.host,
        port: this.profile.port,
        pfx,
        passphrase: this.profile.clientCertPassword,
        rejectUnauthorized: !this.profile.trustAllServerCerts,
        servername: net.isIP(this.profile.host) ? undefined : this.profile.host,
      };
      if (this.profile.caCertBase64 && !this.profile.trustAllServerCerts) {
        options.ca = Buffer.from(this.profile.caCertBase64, 'base64');
      }

      this.recvBuffer = Buffer.alloc(0);

      return new Promise<{ tlsProtocol: string | null }>((resolve, reject) => {
        let settled = false;
        const sock = tls.connect(options, () => {
          if (settled) return;
          settled = true;
          sock.setTimeout(0);
          sock.setKeepAlive(true);
          this.socket = sock;
          this.closed = false;
          this.hasConnectedOnce = true;
          this.lastWriteMs = Date.now();
          this.lastReadMs = Date.now();
          const tlsProtocol = sock.getProtocol();
          this.onLog(
            LogLevel.INFO,
            'mTLS',
            `${isReconnect ? 'mTLS 隧道重连成功' : 'mTLS 双向 SSL 握手成功'} -> ${endpoint} (${tlsProtocol ?? 'TLSv1.3'})`
          );
          this.sendFrame(Buffer.from(encodeFrame({ type: FrameType.HEARTBEAT })));
          this.onLog(
            LogLevel.PROTOCOL,
            'mTLS',
            `mTLS 复用隧道已就绪，已向 ${endpoint} 发送初始心跳`
          );
          this.startHeartbeat();
          resolve({ tlsProtocol });
        });

        sock.setTimeout(timeoutMs, () => {
          if (!settled) {
            settled = true;
            sock.destroy();
            reject(new Error('mTLS 双向握手超时'));
          }
        });

        sock.on('data', (chunk) => this.handleInboundData(chunk));
        sock.on('error', (err) => {
          if (!settled) {
            settled = true;
            reject(new Error(err.message || 'mTLS 握手失败'));
          } else {
            this.onLog(LogLevel.WARN, 'mTLS-RX', `连接断开: ${err.message}`);
            this.closeAll(`mTLS 读取异常: ${err.message}`);
          }
        });
        sock.on('close', () => {
          if (settled && this.socket === sock) {
            this.closeAll('mTLS 通道已关闭');
          }
        });
      });
    })();

    try {
      return await this.connectPromise;
    } catch (err) {
      this.onLog(
        LogLevel.ERROR,
        'mTLS',
        `mTLS 握手/建连失败 -> ${endpoint}: ${err instanceof Error ? err.message : String(err)}`
      );
      throw err;
    } finally {
      this.connectPromise = null;
    }
  }

  private startHeartbeat() {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = setInterval(() => {
      if (this.closed || !this.socket || this.socket.destroyed) return;
      const now = Date.now();
      if (now - this.lastWriteMs >= 20000) {
        this.sendFrame(Buffer.from(encodeFrame({ type: FrameType.HEARTBEAT })));
      }
      if (
        (this.pendingConnects.size > 0 || this.activeStreams.size > 0) &&
        now - this.lastReadMs >= 60000
      ) {
        this.onLog(LogLevel.WARN, 'mTLS', '活跃会话超过 60s 未收到服务端响应，重连隧道');
        this.closeAll('60s 读超时');
      }
    }, 5000);
  }

  private sendFrame(bytes: Buffer): boolean {
    if (!this.socket || this.socket.destroyed || this.closed) return false;
    this.lastWriteMs = Date.now();
    return this.socket.write(bytes);
  }

  private handleInboundData(chunk: Buffer) {
    this.lastReadMs = Date.now();
    this.recvBuffer = Buffer.concat([this.recvBuffer, chunk]);

    while (this.recvBuffer.length >= 5) {
      const totalLen = this.recvBuffer.readInt32BE(1);
      if (totalLen < 16 || totalLen > MAX_FRAME_LENGTH) {
        this.closeAll(`非法帧长度: ${totalLen}`);
        return;
      }
      const frameLen = 5 + totalLen;
      if (this.recvBuffer.length < frameLen) break;

      const rawFrame = this.recvBuffer.subarray(0, frameLen);
      this.recvBuffer = this.recvBuffer.subarray(frameLen);

      try {
        const frame = decodeFrameBytes(rawFrame);
        if (frame.type === FrameType.CONNECTION_SUCCESS) {
          const target = this.streamTargets.get(frame.token) ?? '未知目标';
          this.onLog(
            LogLevel.PROTOCOL,
            'mTLS-RX',
            `收到 CONNECTION_SUCCESS -> ${target} (${frame.token.slice(0, 8)})`
          );
          const pending = this.pendingConnects.get(frame.token);
          if (pending) {
            clearTimeout(pending.timer);
            this.pendingConnects.delete(frame.token);
            pending.resolve(true);
          }
        } else if (frame.type === FrameType.CONNECTION_ERROR) {
          const target = this.streamTargets.get(frame.token) ?? '未知目标';
          this.streamTargets.delete(frame.token);
          this.onLog(
            LogLevel.WARN,
            'mTLS-RX',
            `服务端拒绝目标建连 -> ${target} (${frame.token.slice(0, 8)})`
          );
          const pending = this.pendingConnects.get(frame.token);
          if (pending) {
            clearTimeout(pending.timer);
            this.pendingConnects.delete(frame.token);
            pending.resolve(false);
          }
          const stream = this.activeStreams.get(frame.token);
          if (stream) {
            this.activeStreams.delete(frame.token);
            stream.closeFromRemote();
          }
        } else if (frame.type === FrameType.TRANSFER_DATA) {
          const stream = this.activeStreams.get(frame.token);
          if (stream && frame.data && frame.data.length > 0) {
            stream.push(Buffer.from(frame.data));
          } else if (!stream) {
            this.sendFrame(
              Buffer.from(encodeFrame({ type: FrameType.CLOSE_CONNECTION, token: frame.token }))
            );
          }
        } else if (frame.type === FrameType.CLOSE_CONNECTION) {
          const target = this.streamTargets.get(frame.token) ?? '未知目标';
          this.streamTargets.delete(frame.token);
          this.onLog(
            LogLevel.PROTOCOL,
            'mTLS-RX',
            `收到服务端 CLOSE_CONNECTION -> ${target} (${frame.token.slice(0, 8)})`
          );
          const pending = this.pendingConnects.get(frame.token);
          if (pending) {
            clearTimeout(pending.timer);
            this.pendingConnects.delete(frame.token);
            pending.resolve(false);
          }
          const stream = this.activeStreams.get(frame.token);
          if (stream) {
            this.activeStreams.delete(frame.token);
            stream.closeFromRemote();
          }
        }
      } catch (err) {
        this.onLog(
          LogLevel.ERROR,
          'mTLS-RX',
          `解帧异常: ${err instanceof Error ? err.message : String(err)}`
        );
        this.closeAll('帧解析失败');
        return;
      }
    }
  }

  private removeStream(token: string, sendClose: boolean) {
    const target = this.streamTargets.get(token);
    this.streamTargets.delete(token);
    const pending = this.pendingConnects.get(token);
    if (pending) {
      clearTimeout(pending.timer);
      this.pendingConnects.delete(token);
      pending.resolve(false);
    }
    const existed = this.activeStreams.delete(token);
    if (sendClose && existed && !this.closed && this.socket && !this.socket.destroyed) {
      this.onLog(
        LogLevel.PROTOCOL,
        'mTLS-TX',
        `发送 CLOSE_CONNECTION -> ${target ?? '未知目标'} (${token.slice(0, 8)})`
      );
      this.sendFrame(Buffer.from(encodeFrame({ type: FrameType.CLOSE_CONNECTION, token })));
    }
  }

  async openStream(targetHost: string, targetPort: number): Promise<Duplex> {
    if (!this.socket || this.socket.destroyed) {
      await this.connect();
    }

    const token = generateTokenHex();
    const targetLabel = `${targetHost}:${targetPort}`;
    const stream = new MtlsVirtualStream(
      (chunk) => {
        this.sendFrame(
          Buffer.from(
            encodeFrame({
              type: FrameType.TRANSFER_DATA,
              token,
              data: new Uint8Array(chunk),
            })
          )
        );
      },
      () => {
        this.removeStream(token, true);
      }
    );

    this.streamTargets.set(token, targetLabel);
    this.activeStreams.set(token, stream);

    try {
      const ok = await new Promise<boolean>((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pendingConnects.delete(token);
          reject(new Error(`目标连接 ${targetHost}:${targetPort} 建连超时`));
        }, 10000);

        this.pendingConnects.set(token, { resolve, timer });
        const sent = this.sendFrame(
          Buffer.from(
            encodeFrame({
              type: FrameType.CONNECTION,
              token,
              targetHost,
              targetPort,
            })
          )
        );
        if (!sent) {
          clearTimeout(timer);
          this.pendingConnects.delete(token);
          reject(new Error('发送 mTLS CONNECTION 报文失败'));
        } else {
          this.onLog(
            LogLevel.PROTOCOL,
            'mTLS-TX',
            `发送 CONNECTION -> ${targetHost}:${targetPort} (${token.slice(0, 8)})`
          );
        }
      });

      if (!ok) {
        throw new Error(`服务端返回 CONNECTION_ERROR (${targetHost}:${targetPort})`);
      }
      return stream;
    } catch (err) {
      this.removeStream(token, true);
      this.onLog(
        LogLevel.WARN,
        'mTLS',
        `目标流建连超时或异常 -> ${targetHost}:${targetPort} (${token.slice(0, 8)}): ${
          err instanceof Error ? err.message : String(err)
        }`
      );
      throw err;
    }
  }

  closeAll(reason: string) {
    if (this.closed) return;
    this.closed = true;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    for (const [, pending] of this.pendingConnects) {
      clearTimeout(pending.timer);
      pending.resolve(false);
    }
    this.pendingConnects.clear();
    for (const [, stream] of this.activeStreams) {
      stream.closeFromRemote();
    }
    this.activeStreams.clear();
    this.streamTargets.clear();
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
    this.recvBuffer = Buffer.alloc(0);
    this.onLog(LogLevel.INFO, 'mTLS', `关闭复用通道: ${reason}`);
  }
}

class MtlsVirtualStream extends Duplex {
  private remoteClosed = false;
  private localClosed = false;

  constructor(
    private readonly onOutbound: (chunk: Buffer) => void,
    private readonly onLocalClose: () => void
  ) {
    super();
  }

  _read() {}

  _write(chunk: Buffer, _encoding: BufferEncoding, callback: (error?: Error | null) => void) {
    if (this.remoteClosed || this.localClosed) {
      callback(new Error('Stream closed'));
      return;
    }
    this.onOutbound(chunk);
    callback();
  }

  _final(callback: (error?: Error | null) => void) {
    if (!this.remoteClosed && !this.localClosed) {
      this.localClosed = true;
      this.onLocalClose();
    }
    callback();
  }

  _destroy(error: Error | null, callback: (error?: Error | null) => void) {
    if (!this.remoteClosed && !this.localClosed) {
      this.localClosed = true;
      this.onLocalClose();
    }
    callback(error);
  }

  closeFromRemote() {
    if (this.remoteClosed) return;
    this.remoteClosed = true;
    this.push(null);
    this.destroy();
  }
}

async function openUpstreamSocks5(
  profile: ProxyServerProfile,
  targetHost: string,
  targetPort: number,
  onLog: (level: LogLevel, tag: string, msg: string) => void
): Promise<net.Socket> {
  const endpoint = `${profile.host}:${profile.port}`;
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: profile.host, port: profile.port });
    const hasCreds = profile.username.trim().length > 0;
    let stage: 'greeting' | 'auth' | 'connect' = 'greeting';
    let buf = Buffer.alloc(0);
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      onLog(
        LogLevel.WARN,
        'SOCKS5',
        `隧道建连失败 -> ${targetHost}:${targetPort} (节点 ${endpoint}): ${err.message}`
      );
      socket.destroy();
      reject(err);
    };

    socket.setTimeout(8000, () => fail(new Error('SOCKS5 建连超时')));
    socket.on('error', (err) => fail(err));

    socket.on('connect', () => {
      socket.setNoDelay(true);
      socket.write(
        hasCreds ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00])
      );
    });

    const sendConnect = () => {
      stage = 'connect';
      const hostBuf = Buffer.from(targetHost, 'utf8').subarray(0, 255);
      const portBuf = Buffer.from([(targetPort >>> 8) & 0xff, targetPort & 0xff]);
      socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));
    };

    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'greeting' && buf.length >= 2) {
        const ver = buf[0];
        const method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05) return fail(new Error(`Invalid SOCKS version: ${ver}`));
        if (method === 0x00) {
          sendConnect();
        } else if (method === 0x02) {
          if (!hasCreds) return fail(new Error('SOCKS5 server requires authentication'));
          stage = 'auth';
          const u = Buffer.from(profile.username, 'utf8').subarray(0, 255);
          const p = Buffer.from(profile.password, 'utf8').subarray(0, 255);
          socket.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
        } else {
          return fail(new Error(`Unsupported SOCKS5 auth method: ${method}`));
        }
      }
      if (stage === 'auth' && buf.length >= 2) {
        const authVer = buf[0];
        const authStatus = buf[1];
        buf = buf.subarray(2);
        if (authVer !== 0x01 || authStatus !== 0x00) {
          return fail(new Error('SOCKS5 authentication failed'));
        }
        sendConnect();
      }
      if (stage === 'connect' && buf.length >= 4) {
        const repVer = buf[0];
        const repCode = buf[1];
        const atyp = buf[3];
        let needed = 4;
        if (atyp === 0x01) needed += 4 + 2;
        else if (atyp === 0x03) {
          if (buf.length < 5) return;
          needed += 1 + buf[4] + 2;
        } else if (atyp === 0x04) needed += 16 + 2;
        else return fail(new Error(`Unknown SOCKS5 atyp: ${atyp}`));

        if (buf.length < needed) return;
        const leftover = buf.subarray(needed);
        socket.removeListener('data', onData);
        if (repVer !== 0x05 || repCode !== 0x00) {
          return fail(new Error(`SOCKS5 CONNECT failed: 0x${repCode.toString(16)}`));
        }
        settled = true;
        socket.setTimeout(0);
        if (leftover.length > 0) socket.unshift(leftover);
        onLog(
          LogLevel.PROTOCOL,
          'SOCKS5',
          `隧道建连成功 -> ${targetHost}:${targetPort} (节点 ${endpoint})`
        );
        resolve(socket);
      }
    };

    socket.on('data', onData);
  });
}

async function openUpstreamHttpConnect(
  profile: ProxyServerProfile,
  targetHost: string,
  targetPort: number,
  onLog: (level: LogLevel, tag: string, msg: string) => void
): Promise<net.Socket> {
  const endpoint = `${profile.host}:${profile.port}`;
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: profile.host, port: profile.port });
    let headerBuf = Buffer.alloc(0);
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      onLog(
        LogLevel.WARN,
        'HTTP-CONNECT',
        `隧道建连失败 -> ${targetHost}:${targetPort} (节点 ${endpoint}): ${err.message}`
      );
      socket.destroy();
      reject(err);
    };

    socket.setTimeout(8000, () => fail(new Error('HTTP CONNECT 超时')));
    socket.on('error', (err) => fail(err));

    socket.on('connect', () => {
      socket.setNoDelay(true);
      const lines = [
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1`,
        `Host: ${targetHost}:${targetPort}`,
        'Proxy-Connection: keep-alive',
      ];
      if (profile.username.trim().length > 0) {
        const token = Buffer.from(`${profile.username}:${profile.password}`, 'utf8').toString('base64');
        lines.push(`Proxy-Authorization: Basic ${token}`);
      }
      lines.push('', '');
      socket.write(lines.join('\r\n'), 'latin1');
    });

    const onData = (chunk: Buffer) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const idx = headerBuf.indexOf('\r\n\r\n');
      if (idx < 0) return;

      const headerStr = headerBuf.subarray(0, idx).toString('latin1');
      const leftover = headerBuf.subarray(idx + 4);
      socket.removeListener('data', onData);

      const statusLine = headerStr.split(/\r?\n/)[0] ?? '';
      const statusCode = Number(statusLine.trim().split(' ')[1] ?? -1);
      if (statusCode < 200 || statusCode > 299) {
        return fail(new Error(`HTTP CONNECT rejected: ${statusLine}`));
      }

      settled = true;
      socket.setTimeout(0);
      if (leftover.length > 0) socket.unshift(leftover);
      onLog(
        LogLevel.PROTOCOL,
        'HTTP-CONNECT',
        `隧道建连成功 -> ${targetHost}:${targetPort} (节点 ${endpoint})`
      );
      resolve(socket);
    };

    socket.on('data', onData);
  });
}

export class PcProxyEngine extends EventEmitter {
  private server: net.Server | null = null;
  private mtlsChannel: MtlsMuxChannel | null = null;
  private activeProfile: ProxyServerProfile | null = null;
  private settings: ProxySettings = { ...DEFAULT_PROXY_SETTINGS };
  private rules: RoutingRule[] = [];

  private traffic: TrafficSnapshot = { ...INITIAL_TRAFFIC_SNAPSHOT };
  private logs: ProxyLogEntry[] = [];
  private routeRecords: RouteTraceRecord[] = [];
  private autoRuleUpdates: AutoRuleUpdate[] = [];
  private probeCache = new Map<string, 'LOCAL_DIRECT' | 'REMOTE_PROXY'>();
  private inflightProbes = new Map<string, Promise<'LOCAL_DIRECT' | 'REMOTE_PROXY' | null>>();
  private probedProxyRootDomains = new Set<string>();
  private pendingInheritedProxyKeys = new Set<string>();

  private logSeq = 0;
  private sessionIdSeq = 0;
  private bytesUp = 0;
  private bytesDown = 0;
  private lastSampleUp = 0;
  private lastSampleDown = 0;
  private lastSampleTimeMs = Date.now();
  private rateTimer: NodeJS.Timeout | null = null;
  private activeSockets = new Set<net.Socket>();
  private activeSessionClosers = new Set<(reason: string, isError: boolean) => void>();

  getStatusSnapshot() {
    return {
      traffic: this.traffic,
      logs: this.logs,
      routeRecords: this.routeRecords,
      autoRuleUpdates: this.autoRuleUpdates,
      localProxyEndpoint: `${LOCAL_PROXY_HOST}:${LOCAL_PROXY_PORT}`,
    };
  }

  consumeAutoRuleUpdates(): AutoRuleUpdate[] {
    const out = [...this.autoRuleUpdates];
    this.autoRuleUpdates = [];
    return out;
  }

  private syncProbedProxyRootDomains(rules: RoutingRule[]) {
    this.probedProxyRootDomains.clear();
    for (const rule of rules) {
      if (rule.enabled && rule.action === RoutingRuleAction.PROXY) {
        const root = RoutingRuleMatcher.extractRootDomainFromPattern(rule.pattern);
        if (root) {
          this.probedProxyRootDomains.add(root);
        }
      }
    }
  }

  updateConfig(settings: ProxySettings, rules: RoutingRule[]) {
    const modeChanged = this.settings.defaultRoutingMode !== settings.defaultRoutingMode;
    const oldRules = this.rules;
    this.settings = settings;
    this.rules = rules;
    this.syncProbedProxyRootDomains(rules);

    const newRulePatterns = new Set<string>();
    for (const r of rules) {
      newRulePatterns.add(RoutingRuleMatcher.normalizePattern(r.pattern));
    }
    for (const old of oldRules) {
      const normalizedOld = RoutingRuleMatcher.normalizePattern(old.pattern);
      if (!newRulePatterns.has(normalizedOld)) {
        this.pendingInheritedProxyKeys.delete(normalizedOld);
      }
    }
    for (const key of this.pendingInheritedProxyKeys) {
      const root = RoutingRuleMatcher.extractRootDomainFromPattern(key);
      if (!root || !this.probedProxyRootDomains.has(root)) {
        this.pendingInheritedProxyKeys.delete(key);
      }
    }

    if (modeChanged) {
      this.probeCache.clear();
      this.pendingInheritedProxyKeys.clear();
      return;
    }

    const oldByPattern = new Map<string, RoutingRule>();
    for (const r of oldRules) oldByPattern.set(RoutingRuleMatcher.normalizePattern(r.pattern), r);
    const newByPattern = new Map<string, RoutingRule>();
    for (const r of rules) newByPattern.set(RoutingRuleMatcher.normalizePattern(r.pattern), r);

    const allPatterns = new Set([...oldByPattern.keys(), ...newByPattern.keys()]);
    let clearAllProbeCache = false;
    const keysToRemove: string[] = [];

    for (const pattern of allPatterns) {
      const oldRule = oldByPattern.get(pattern);
      const updatedRule = newByPattern.get(pattern);
      const behaviorChanged =
        !oldRule ||
        !updatedRule ||
        oldRule.action !== updatedRule.action ||
        oldRule.enabled !== updatedRule.enabled;
      if (behaviorChanged) {
        if (pattern.includes(':')) {
          keysToRemove.push(pattern);
        } else {
          clearAllProbeCache = true;
          break;
        }
      }
    }

    if (clearAllProbeCache) {
      this.probeCache.clear();
    } else {
      const changedProxyRoots = new Set<string>();
      for (const key of keysToRemove) {
        this.probeCache.delete(key);
        const updated = newByPattern.get(key);
        if (updated && updated.enabled && updated.action === RoutingRuleAction.PROXY) {
          const root = RoutingRuleMatcher.extractRootDomainFromPattern(key);
          if (root) changedProxyRoots.add(root);
        }
      }
      if (changedProxyRoots.size > 0) {
        for (const cachedKey of Array.from(this.probeCache.keys())) {
          const cachedRoot = RoutingRuleMatcher.extractRootDomainFromPattern(cachedKey);
          if (cachedRoot && changedProxyRoots.has(cachedRoot)) {
            this.probeCache.delete(cachedKey);
          }
        }
      }
    }
  }

  clearProbeCache() {
    this.probeCache.clear();
    this.inflightProbes.clear();
    this.pendingInheritedProxyKeys.clear();
    this.routeRecords = [];
    this.syncProbedProxyRootDomains(this.rules);
  }

  clearLogs() {
    this.logs = [];
  }

  private addLog(level: LogLevel, tag: string, message: string) {
    this.logSeq += 1;
    this.logs.push({
      id: this.logSeq,
      timestampMillis: Date.now(),
      level,
      tag,
      message,
    });
    if (this.logs.length > MAX_LOGS) {
      this.logs = this.logs.slice(-MAX_LOGS);
    }
  }

  private recordRoute(target: string, resolvedIp: string, port: number, outcome: RouteOutcome) {
    const now = Date.now();
    const keyTarget = target.trim().toLowerCase();
    const idx = this.routeRecords.findIndex((r) => r.target === keyTarget && r.port === port);
    if (idx >= 0) {
      const old = this.routeRecords[idx];
      const updated = {
        ...old,
        resolvedIp,
        outcome,
        hitCount: old.hitCount + 1,
        updatedAtMillis: now,
      };
      this.routeRecords = [updated, ...this.routeRecords.filter((_, i) => i !== idx)];
    } else {
      this.routeRecords = [
        { target: keyTarget, resolvedIp, port, outcome, hitCount: 1, updatedAtMillis: now },
        ...this.routeRecords,
      ].slice(0, MAX_ROUTE_RECORDS);
    }
  }

  async start(
    profile: ProxyServerProfile,
    settings: ProxySettings,
    rules: RoutingRule[]
  ): Promise<{ ok: boolean; error?: string }> {
    await this.stop(true);

    this.activeProfile = profile;
    this.settings = settings;
    this.rules = rules;
    this.bytesUp = 0;
    this.bytesDown = 0;
    this.lastSampleUp = 0;
    this.lastSampleDown = 0;
    this.lastSampleTimeMs = Date.now();
    this.probeCache.clear();
    this.inflightProbes.clear();
    this.pendingInheritedProxyKeys.clear();
    this.syncProbedProxyRootDomains(rules);

    const endpoint = `${profile.host}:${profile.port}`;
    const protoName = PROXY_PROTOCOL_META[profile.protocol].displayName;

    this.traffic = {
      ...INITIAL_TRAFFIC_SNAPSHOT,
      status: ConnectionStatus.CONNECTING,
      activeServerName: profile.name,
      activeEndpoint: endpoint,
      activeProtocol: profile.protocol,
      activeDnsSummary: '系统原生 DNS',
    };
    this.addLog(LogLevel.INFO, 'VPN', `正在启动桌面代理通道: ${profile.name} (${protoName} @ ${endpoint})`);

    try {
      if (profile.protocol === ProxyProtocol.MTLS_MUX) {
        const channel = new MtlsMuxChannel(profile, (lvl, tag, msg) => this.addLog(lvl, tag, msg));
        await channel.connect(6000);
        this.mtlsChannel = channel;
      }

      await this.startLocalListener();
      const sysRes = await enableOsSystemProxy(
        LOCAL_PROXY_HOST,
        LOCAL_PROXY_PORT,
        settings.bypassLan
      );
      this.addLog(LogLevel.INFO, 'PROXY', sysRes.detail);

      this.traffic = {
        ...this.traffic,
        status: ConnectionStatus.CONNECTED,
        connectedSinceMillis: Date.now(),
        errorMessage: null,
      };
      this.addLog(
        LogLevel.INFO,
        'ENGINE',
        `混合代理已监听 ${LOCAL_PROXY_HOST}:${LOCAL_PROXY_PORT} (HTTP/SOCKS5) -> 转发至 ${endpoint}`
      );

      this.rateTimer = setInterval(() => this.publishRateTick(), 1000);
      return { ok: true };
    } catch (err) {
      const msg = err instanceof Error ? err.message : '启动代理失败';
      this.addLog(LogLevel.ERROR, 'VPN', msg);
      await this.stop(true);
      this.traffic = {
        ...this.traffic,
        status: ConnectionStatus.ERROR,
        errorMessage: msg,
        connectedSinceMillis: null,
      };
      return { ok: false, error: msg };
    }
  }

  private startLocalListener(): Promise<void> {
    return new Promise((resolve, reject) => {
      const srv = net.createServer((clientSocket) => {
        this.activeSockets.add(clientSocket);
        clientSocket.on('close', () => this.activeSockets.delete(clientSocket));
        this.handleLocalClient(clientSocket);
      });
      srv.on('error', (err) => reject(err));
      srv.listen(LOCAL_PROXY_PORT, LOCAL_PROXY_HOST, () => {
        this.server = srv;
        resolve();
      });
    });
  }

  private publishRateTick() {
    const now = Date.now();
    const elapsedMs = Math.max(250, now - this.lastSampleTimeMs);
    const upRate = Math.floor((Math.max(0, this.bytesUp - this.lastSampleUp) * 1000) / elapsedMs);
    const downRate = Math.floor(
      (Math.max(0, this.bytesDown - this.lastSampleDown) * 1000) / elapsedMs
    );
    this.lastSampleUp = this.bytesUp;
    this.lastSampleDown = this.bytesDown;
    this.lastSampleTimeMs = now;

    this.traffic = {
      ...this.traffic,
      bytesUp: this.bytesUp,
      bytesDown: this.bytesDown,
      uploadBytesPerSec: upRate,
      downloadBytesPerSec: downRate,
      activeTcpSessions: this.activeSockets.size,
    };
  }

  private handleLocalClient(clientSocket: net.Socket) {
    clientSocket.once('data', (firstChunk) => {
      if (firstChunk.length === 0) {
        clientSocket.destroy();
        return;
      }
      if (firstChunk[0] === 0x05) {
        this.handleLocalSocks5(clientSocket, firstChunk);
      } else {
        this.handleLocalHttp(clientSocket, firstChunk);
      }
    });
    clientSocket.on('error', () => clientSocket.destroy());
  }

  private handleLocalSocks5(clientSocket: net.Socket, firstChunk: Buffer) {
    let buf = firstChunk;
    let stage: 'greeting' | 'request' = 'greeting';

    const onData = async (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'greeting') {
        if (buf.length < 2) return;
        const nMethods = buf[1];
        if (buf.length < 2 + nMethods) return;
        buf = buf.subarray(2 + nMethods);
        stage = 'request';
        clientSocket.write(Buffer.from([0x05, 0x00]));
      }
      if (stage === 'request' && buf.length >= 4) {
        const cmd = buf[1];
        const atyp = buf[3];
        let targetHost = '';
        let offset = 4;
        if (atyp === 0x01) {
          if (buf.length < 10) return;
          targetHost = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
          offset = 8;
        } else if (atyp === 0x03) {
          if (buf.length < 5) return;
          const len = buf[4];
          if (buf.length < 5 + len + 2) return;
          targetHost = buf.subarray(5, 5 + len).toString('utf8');
          offset = 5 + len;
        } else {
          clientSocket.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          return;
        }
        const targetPort = buf.readUInt16BE(offset);
        const leftover = buf.subarray(offset + 2);
        clientSocket.removeListener('data', onData);

        if (cmd !== 0x01) {
          clientSocket.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          return;
        }

        const sessionId = ++this.sessionIdSeq;
        const srcPort = clientSocket.remotePort ?? 0;

        try {
          const routed = await this.openRoutedUpstream(sessionId, srcPort, targetHost, targetPort);
          clientSocket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          const connLabel =
            routed.resolvedIp && routed.resolvedIp !== targetHost
              ? `${routed.targetLabel} (${routed.resolvedIp})`
              : routed.targetLabel;
          this.addLog(
            LogLevel.PROTOCOL,
            ROUTE_OUTCOME_META[routed.outcome].label,
            `#${sessionId} 建立连接 -> ${connLabel}:${targetPort} [源端口:${srcPort}] | 依据: ${routed.routeReason}`
          );
          this.pipeStreams(
            sessionId,
            srcPort,
            clientSocket,
            routed,
            targetHost,
            targetPort,
            leftover.length > 0 ? leftover : undefined
          );
        } catch (err) {
          this.addLog(
            LogLevel.WARN,
            'SOCKS5',
            `#${sessionId} 连接 ${targetHost}:${targetPort} [源端口:${srcPort}] 失败: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
          clientSocket.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        }
      }
    };

    clientSocket.on('data', onData);
    void onData(Buffer.alloc(0));
  }

  private handleLocalHttp(clientSocket: net.Socket, firstChunk: Buffer) {
    let buf = firstChunk;

    const onData = async (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const headerEnd = buf.indexOf('\r\n\r\n');
      if (headerEnd < 0) return;

      clientSocket.removeListener('data', onData);
      const headerText = buf.subarray(0, headerEnd).toString('latin1');
      const leftover = buf.subarray(headerEnd + 4);
      const firstLine = headerText.split(/\r?\n/)[0] ?? '';
      const [method, rawTarget] = firstLine.trim().split(/\s+/);

      if (!method || !rawTarget) {
        clientSocket.destroy();
        return;
      }

      const sessionId = ++this.sessionIdSeq;
      const srcPort = clientSocket.remotePort ?? 0;

      if (method.toUpperCase() === 'CONNECT') {
        const lastColon = rawTarget.lastIndexOf(':');
        const targetHost = lastColon > 0 ? rawTarget.slice(0, lastColon) : rawTarget;
        const targetPort = lastColon > 0 ? Number(rawTarget.slice(lastColon + 1)) || 443 : 443;

        try {
          const routed = await this.openRoutedUpstream(sessionId, srcPort, targetHost, targetPort);
          clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          const connLabel =
            routed.resolvedIp && routed.resolvedIp !== targetHost
              ? `${routed.targetLabel} (${routed.resolvedIp})`
              : routed.targetLabel;
          this.addLog(
            LogLevel.PROTOCOL,
            ROUTE_OUTCOME_META[routed.outcome].label,
            `#${sessionId} 建立连接 -> ${connLabel}:${targetPort} [源端口:${srcPort}] | 依据: ${routed.routeReason}`
          );
          this.pipeStreams(
            sessionId,
            srcPort,
            clientSocket,
            routed,
            targetHost,
            targetPort,
            leftover.length > 0 ? leftover : undefined
          );
        } catch (err) {
          this.addLog(
            LogLevel.WARN,
            'HTTP',
            `#${sessionId} CONNECT ${targetHost}:${targetPort} [源端口:${srcPort}] 失败: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
          clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
        }
      } else {
        try {
          const parsedUrl = new URL(rawTarget);
          const targetHost = parsedUrl.hostname;
          const targetPort = Number(parsedUrl.port) || (parsedUrl.protocol === 'https:' ? 443 : 80);
          const routed = await this.openRoutedUpstream(sessionId, srcPort, targetHost, targetPort);
          const connLabel =
            routed.resolvedIp && routed.resolvedIp !== targetHost
              ? `${routed.targetLabel} (${routed.resolvedIp})`
              : routed.targetLabel;
          this.addLog(
            LogLevel.PROTOCOL,
            ROUTE_OUTCOME_META[routed.outcome].label,
            `#${sessionId} 建立连接 -> ${connLabel}:${targetPort} [源端口:${srcPort}] | 依据: ${routed.routeReason}`
          );
          const rewrittenFirstLine = `${method} ${parsedUrl.pathname}${parsedUrl.search} HTTP/1.1`;
          const restHeaders = headerText.split(/\r?\n/).slice(1).join('\r\n');
          const outboundReq = Buffer.from(`${rewrittenFirstLine}\r\n${restHeaders}\r\n\r\n`, 'latin1');
          const initialPayload =
            leftover.length > 0 ? Buffer.concat([outboundReq, leftover]) : outboundReq;
          this.pipeStreams(
            sessionId,
            srcPort,
            clientSocket,
            routed,
            targetHost,
            targetPort,
            initialPayload
          );
        } catch (err) {
          this.addLog(
            LogLevel.WARN,
            'HTTP',
            `#${sessionId} 请求 ${rawTarget} [源端口:${srcPort}] 失败: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
          clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
        }
      }
    };

    clientSocket.on('data', onData);
    void onData(Buffer.alloc(0));
  }

  private pipeStreams(
    sessionId: number,
    srcPort: number,
    client: net.Socket,
    routed: RoutedStreamResult,
    targetHost: string,
    targetPort: number,
    initialPayload?: Buffer
  ) {
    this.traffic = {
      ...this.traffic,
      totalConnectionsHandled: this.traffic.totalConnectionsHandled + 1,
    };

    const startedAtMs = Date.now();
    const connLabel =
      routed.resolvedIp && routed.resolvedIp !== targetHost
        ? `${routed.targetLabel} (${routed.resolvedIp})`
        : routed.targetLabel;

    let activeUpstream: Duplex = routed.stream;
    let currentOutcomeLabel = ROUTE_OUTCOME_META[routed.outcome].label;
    let allowFailover = routed.canAutoFailoverOnReset;
    let pendingLocalVerification = routed.pendingLocalVerification ?? false;
    let pendingRemoteVerification = routed.pendingRemoteVerification ?? false;
    let pendingRemoteNote = routed.pendingRemoteNote ?? '';
    let upstreamBytesRead = 0;
    let clientBytesSent = 0;
    let sessionBytesUp = 0;
    let sessionBytesDown = 0;
    let clientEnded = false;
    let closed = false;
    let failoverInProgress = false;
    let firstClientWriteStarted = false;
    let firstResponseTimedOut = false;
    let timedOutAfterMs = LOCAL_FIRST_RESPONSE_TIMEOUT_MS;
    let firstResponseWatchdog: NodeJS.Timeout | null = null;
    const initialClientChunks: Buffer[] = [];
    let bufferedClientBytes = 0;
    let replayOverflowed = false;

    const clearWatchdog = () => {
      if (firstResponseWatchdog) {
        clearTimeout(firstResponseWatchdog);
        firstResponseWatchdog = null;
      }
    };

    const armWatchdogIfNeeded = (firstChunk: Buffer) => {
      if (firstClientWriteStarted || !allowFailover || upstreamBytesRead !== 0 || closed) return;
      firstClientWriteStarted = true;
      clearWatchdog();
      const isTlsClientHello =
        firstChunk.length >= 3 && firstChunk[0] === 0x16 && firstChunk[1] === 0x03;
      const waitMs =
        isTlsClientHello || LocalProbeEvaluator.isHttpsPort(targetPort)
          ? LOCAL_TLS_FIRST_RESPONSE_TIMEOUT_MS
          : LOCAL_FIRST_RESPONSE_TIMEOUT_MS;
      timedOutAfterMs = waitMs;
      firstResponseWatchdog = setTimeout(() => {
        firstResponseWatchdog = null;
        if (allowFailover && upstreamBytesRead === 0 && !closed && !clientEnded) {
          firstResponseTimedOut = true;
          if (!activeUpstream.destroyed) {
            activeUpstream.destroy();
          }
        }
      }, waitMs);
    };

    const recordReplayChunk = (chunk: Buffer) => {
      if (!allowFailover || upstreamBytesRead !== 0 || replayOverflowed) return;
      if (bufferedClientBytes + chunk.length <= MAX_REPLAY_BUFFER_BYTES) {
        initialClientChunks.push(chunk);
        bufferedClientBytes += chunk.length;
      } else {
        replayOverflowed = true;
        initialClientChunks.length = 0;
      }
    };

    const sendToUpstream = (chunk: Buffer) => {
      if (closed || chunk.length === 0) return;
      if (failoverInProgress) {
        recordReplayChunk(chunk);
        return;
      }
      recordReplayChunk(chunk);
      armWatchdogIfNeeded(chunk);
      this.bytesUp += chunk.length;
      clientBytesSent += chunk.length;
      sessionBytesUp += chunk.length;
      if (!activeUpstream.destroyed) {
        activeUpstream.write(chunk);
      }
    };

    const closeAll = (reason = '会话结束', isError = false) => {
      if (closed) return;
      closed = true;
      clearWatchdog();
      this.activeSessionClosers.delete(closeAll);
      const elapsedMs = Math.max(0, Date.now() - startedAtMs);
      this.addLog(
        isError ? LogLevel.WARN : LogLevel.PROTOCOL,
        '断开',
        `#${sessionId} 断开连接 <- ${connLabel}:${targetPort} [源端口:${srcPort}] | 方式: ${currentOutcomeLabel} | 原因: ${reason} | 耗时 ${formatElapsedMs(elapsedMs)} | ↑${formatByteCount(sessionBytesUp)} ↓${formatByteCount(sessionBytesDown)}`
      );
      if (!client.destroyed) client.destroy();
      if (!activeUpstream.destroyed) activeUpstream.destroy();
    };
    this.activeSessionClosers.add(closeAll);

    const attachUpstream = (stream: Duplex) => {
      let handled = false;

      const onUpstreamEnd = async (failure: unknown) => {
        if (handled || stream !== activeUpstream) return;
        handled = true;
        clearWatchdog();
        stream.removeListener('data', onData);
        stream.removeListener('error', onError);
        stream.removeListener('close', onClose);

        if (closed) {
          if (!stream.destroyed) stream.destroy();
          return;
        }

        let earlyLocalFailureReason: string | null = null;
        if (allowFailover && upstreamBytesRead === 0 && !closed) {
          if (firstResponseTimedOut) {
            earlyLocalFailureReason = `本地等待首包响应超时 (${formatElapsedMs(timedOutAfterMs)})`;
          } else if (failure instanceof LocalHttpUnreachableException) {
            earlyLocalFailureReason = failure.message || '本地返回异常 HTTP 状态';
          } else if (failure !== null && LocalProbeEvaluator.isConnectionResetThrowable(failure)) {
            const msg = failure instanceof Error ? failure.message : 'Connection reset';
            earlyLocalFailureReason = `本地连接被重置 (${msg})`;
          } else if (failure !== null) {
            const msg = failure instanceof Error ? failure.message : String(failure);
            earlyLocalFailureReason = `本地访问异常 (${msg})`;
          } else if (clientBytesSent > 0 && !clientEnded) {
            earlyLocalFailureReason = '本地无有效响应即断开 (EOF)';
          }
        }

        if (earlyLocalFailureReason !== null) {
          allowFailover = false;
          pendingLocalVerification = false;
          failoverInProgress = true;
          if (!client.destroyed) client.pause();
          if (!stream.destroyed) stream.destroy();
          this.probeCache.delete(routed.cacheKey);

          const endpoint = this.activeProfile
            ? `${this.activeProfile.host}:${this.activeProfile.port}`
            : '未配置节点';

          try {
            const remoteStream = await this.openUpstreamProxyStream(targetHost, targetPort);
            if (closed || client.destroyed) {
              if (!remoteStream.destroyed) remoteStream.destroy();
              return;
            }

            this.autoRuleUpdates.push({
              pattern: routed.cacheKey,
              action: RoutingRuleAction.AUTO,
              note: `正式访问本地异常(${earlyLocalFailureReason})，待远程转发验证`,
              updatedAtMillis: Date.now(),
            });

            if (!replayOverflowed) {
              activeUpstream = remoteStream;
              currentOutcomeLabel = ROUTE_OUTCOME_META[RouteOutcome.AUTO_PROXY].label;
              pendingRemoteNote = `正式访问本地不可达(${earlyLocalFailureReason})`;
              attachUpstream(remoteStream);
              try {
                for (const chunk of initialClientChunks) {
                  this.bytesUp += chunk.length;
                  sessionBytesUp += chunk.length;
                  if (!remoteStream.destroyed) {
                    remoteStream.write(chunk);
                  }
                }
              } catch (replayErr) {
                const replayMsg =
                  replayErr instanceof Error ? replayErr.message : String(replayErr);
                if (!remoteStream.destroyed) remoteStream.destroy();
                this.handlePendingRemoteVerificationFailed(
                  sessionId,
                  routed.cacheKey,
                  `重放首包到远程通道异常 (${replayMsg})`
                );
                closeAll(`重放首包到远程通道异常: ${replayMsg}`, true);
                return;
              }
              initialClientChunks.length = 0;
              pendingRemoteVerification = true;
              failoverInProgress = false;
              this.recordRoute(
                routed.targetLabel,
                routed.resolvedIp,
                targetPort,
                RouteOutcome.AUTO_PROXY
              );
              this.addLog(
                LogLevel.INFO,
                currentOutcomeLabel,
                `#${sessionId} 切换远程重连 -> ${connLabel}:${targetPort} | 原因: ${earlyLocalFailureReason}，已临时转远程转发（待验证成功后锁定规则）`
              );
              if (!client.destroyed) client.resume();
              return;
            }
            if (!remoteStream.destroyed) remoteStream.destroy();
            this.autoRuleUpdates.push({
              pattern: routed.cacheKey,
              action: RoutingRuleAction.AUTO,
              note: `正式访问异常(${earlyLocalFailureReason})且首包缓存超限，未锁定远程规则`,
              updatedAtMillis: Date.now(),
            });
            closeAll(`正式访问本地不可达(${earlyLocalFailureReason})，首包缓存超限请重试`, true);
            return;
          } catch (remoteErr) {
            const remoteMsg =
              remoteErr instanceof Error ? remoteErr.message : String(remoteErr);
            this.autoRuleUpdates.push({
              pattern: routed.cacheKey,
              action: RoutingRuleAction.AUTO,
              note: `正式访问异常(${earlyLocalFailureReason})且服务端暂不可达，下次仍先走本地探测`,
              updatedAtMillis: Date.now(),
            });
            this.addLog(
              LogLevel.WARN,
              '分流探测',
              `#${sessionId} 正式访问本地异常(${earlyLocalFailureReason})，尝试切换远程转发(${endpoint})失败: ${remoteMsg}，下次仍先走本地探测`
            );
            closeAll(`正式访问本地不可达(${earlyLocalFailureReason})且服务端不可达: ${remoteMsg}`, true);
            return;
          }
        }

        let pendingRemoteFailureReason: string | null = null;
        if (pendingRemoteVerification && upstreamBytesRead === 0 && !closed) {
          if (failure instanceof RemoteHttpUnreachableException) {
            pendingRemoteFailureReason = failure.message || '远程返回异常 HTTP 状态';
          } else if (failure !== null && LocalProbeEvaluator.isConnectionResetThrowable(failure)) {
            const msg = failure instanceof Error ? failure.message : 'Connection reset';
            pendingRemoteFailureReason = `远程连接被重置 (${msg})`;
          } else if (failure !== null) {
            const msg = failure instanceof Error ? failure.message : String(failure);
            pendingRemoteFailureReason = `远程访问异常 (${msg})`;
          } else if (!clientEnded) {
            pendingRemoteFailureReason =
              clientBytesSent > 0 ? '远程无有效响应即断开 (EOF)' : '远程建连后立即断开 (EOF)';
          }
        }

        if (pendingRemoteFailureReason !== null && pendingRemoteVerification) {
          pendingRemoteVerification = false;
          this.handlePendingRemoteVerificationFailed(
            sessionId,
            routed.cacheKey,
            pendingRemoteFailureReason
          );
          if (failure === null) {
            closeAll(`远程转发同样无法访问 (${pendingRemoteFailureReason})`, true);
            return;
          }
        }

        if (failure instanceof Error) {
          closeAll(`连接异常断开: ${failure.message}`, true);
        } else {
          closeAll('对端正常关闭 (Upstream FIN)', false);
        }
      };

      const onData = (chunk: Buffer) => {
        if (
          (allowFailover || pendingRemoteVerification) &&
          upstreamBytesRead === 0 &&
          LocalProbeEvaluator.isHttpPort(targetPort)
        ) {
          const unreachableHttp = LocalProbeEvaluator.describeUnreachableHttpResponse(chunk);
          if (unreachableHttp !== null) {
            const httpErr = allowFailover
              ? new LocalHttpUnreachableException(unreachableHttp)
              : new RemoteHttpUnreachableException(unreachableHttp);
            void onUpstreamEnd(httpErr);
            if (!stream.destroyed) stream.destroy();
            return;
          }
        }

        clearWatchdog();
        if (upstreamBytesRead === 0) {
          if (allowFailover && pendingLocalVerification) {
            pendingLocalVerification = false;
            this.confirmLocalDirectVerified(
              sessionId,
              routed.cacheKey,
              routed.pendingLocalDetail ?? ''
            );
          }
          if (pendingRemoteVerification) {
            pendingRemoteVerification = false;
            this.confirmRemoteProxyLocked(
              sessionId,
              routed.targetLabel,
              routed.cacheKey,
              pendingRemoteNote
            );
          }
        }

        upstreamBytesRead += chunk.length;
        sessionBytesDown += chunk.length;
        this.bytesDown += chunk.length;
        if (!client.destroyed) client.write(chunk);
      };

      const onError = (err: Error) => {
        void onUpstreamEnd(err);
      };
      const onClose = () => {
        void onUpstreamEnd(null);
      };

      stream.on('data', onData);
      stream.on('error', onError);
      stream.on('close', onClose);
    };

    attachUpstream(activeUpstream);

    if (initialPayload && initialPayload.length > 0) {
      sendToUpstream(initialPayload);
    }

    client.on('data', sendToUpstream);
    client.on('end', () => {
      clientEnded = true;
      closeAll('客户端主动断开 (App FIN)', false);
    });
    client.on('error', (err) => {
      const isReset = LocalProbeEvaluator.isConnectionResetThrowable(err);
      closeAll(
        isReset ? '客户端重置连接 (App RST)' : `客户端连接异常: ${err.message}`,
        !isReset
      );
    });
    client.on('close', () => {
      closeAll(clientEnded ? '客户端主动断开 (App FIN)' : '客户端关闭连接', false);
    });
  }

  private async openUpstreamProxyStream(targetHost: string, targetPort: number): Promise<Duplex> {
    const profile = this.activeProfile;
    if (!profile) throw new Error('未选择代理节点');

    if (profile.protocol === ProxyProtocol.MTLS_MUX) {
      if (!this.mtlsChannel) {
        this.mtlsChannel = new MtlsMuxChannel(profile, (lvl, tag, msg) =>
          this.addLog(lvl, tag, msg)
        );
      }
      return this.mtlsChannel.openStream(targetHost, targetPort);
    }
    if (profile.protocol === ProxyProtocol.SOCKS5) {
      return openUpstreamSocks5(profile, targetHost, targetPort, (lvl, tag, msg) =>
        this.addLog(lvl, tag, msg)
      );
    }
    return openUpstreamHttpConnect(profile, targetHost, targetPort, (lvl, tag, msg) =>
      this.addLog(lvl, tag, msg)
    );
  }

  private async openDirectStream(
    targetHost: string,
    targetPort: number,
    timeoutMs = 5000
  ): Promise<net.Socket> {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: targetHost, port: targetPort });
      sock.setTimeout(timeoutMs, () => {
        sock.destroy();
        reject(new Error('本地连接超时'));
      });
      sock.on('error', (err) => reject(err));
      sock.on('connect', () => {
        sock.setTimeout(0);
        sock.setNoDelay(true);
        resolve(sock);
      });
    });
  }

  private describeProbeException(err: unknown): string {
    if (LocalProbeEvaluator.isConnectionResetThrowable(err)) {
      return '本地连接被重置 (Connection reset)';
    }
    const errObj = err as { code?: unknown; message?: unknown } | null | undefined;
    const code = typeof errObj?.code === 'string' ? errObj.code.toUpperCase() : '';
    const msg =
      err instanceof Error ? err.message : typeof errObj?.message === 'string' ? errObj.message : '';
    const lower = msg.toLowerCase();

    if (code === 'ETIMEDOUT' || lower.includes('超时') || lower.includes('timed out')) {
      return '本地端口连接超时';
    }
    if (code === 'ECONNREFUSED' || lower.includes('econnrefused') || lower.includes('connection refused')) {
      return '本地端口拒绝连接';
    }
    if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') {
      return '本地网络/网关不可达';
    }
    return msg ? `本地端口不可达 (${msg})` : '本地端口不可达';
  }

  private markRemoteProxyLocked(targetLabel: string, cacheKey: string) {
    this.probeCache.set(cacheKey, 'REMOTE_PROXY');
    const rootDomain = RoutingRuleMatcher.extractRootDomain(targetLabel);
    if (rootDomain) {
      this.probedProxyRootDomains.add(rootDomain);
      for (const cachedKey of Array.from(this.probeCache.keys())) {
        if (
          cachedKey !== cacheKey &&
          RoutingRuleMatcher.extractRootDomainFromPattern(cachedKey) === rootDomain
        ) {
          this.probeCache.delete(cachedKey);
        }
      }
    }
    this.pendingInheritedProxyKeys.add(RoutingRuleMatcher.normalizePattern(cacheKey));
  }

  private persistInheritedProxyRuleIfNeeded(
    targetHost: string,
    targetPort: number,
    rootDomain: string
  ) {
    const ruleKey = RoutingRuleMatcher.normalizePattern(`${targetHost}:${targetPort}`);
    if (!ruleKey || this.pendingInheritedProxyKeys.has(ruleKey)) return;
    this.pendingInheritedProxyKeys.add(ruleKey);
    this.addLog(
      LogLevel.PROTOCOL,
      '分流探测',
      `同域名免测锁定: ${ruleKey} (关联主域名 ${rootDomain}) -> 自动升级强制远程转发规则`
    );
    this.autoRuleUpdates.push({
      pattern: ruleKey,
      action: RoutingRuleAction.PROXY,
      note: `同域名(${rootDomain})已走远程 · 免测锁定强制远程转发`,
      updatedAtMillis: Date.now(),
    });
  }

  private resolveInheritedRootDomain(
    domain: string | null,
    hasLockedOrManualRule: boolean
  ): string | null {
    if (
      this.settings.defaultRoutingMode !== DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST ||
      domain === null ||
      hasLockedOrManualRule
    ) {
      return null;
    }
    const root = RoutingRuleMatcher.extractRootDomain(domain);
    if (!root) return null;
    if (
      this.probedProxyRootDomains.has(root) ||
      RoutingRuleMatcher.hasSameRootDomainProxyRule(domain, this.rules)
    ) {
      return root;
    }
    return null;
  }

  private probeDecisionLabel(decision: 'LOCAL_DIRECT' | 'REMOTE_PROXY'): string {
    const protoName = this.activeProfile
      ? PROXY_PROTOCOL_META[this.activeProfile.protocol].displayName
      : '远程代理';
    return decision === 'LOCAL_DIRECT' ? '本地直连' : `远程转发 (${protoName})`;
  }

  private async openRoutedUpstream(
    sessionId: number,
    srcPort: number,
    targetHost: string,
    targetPort: number
  ): Promise<RoutedStreamResult> {
    const ipInt = parseIpv4OrNull(targetHost);
    const domain = ipInt === null ? targetHost : null;
    let resolvedIp = targetHost;
    let resolvedIpInt = ipInt;

    if (resolvedIpInt === null) {
      try {
        const res = await dns.lookup(targetHost, { family: 4 });
        resolvedIp = res.address;
        resolvedIpInt = parseIpv4OrNull(res.address);
        this.traffic = {
          ...this.traffic,
          dnsQueriesHandled: this.traffic.dnsQueriesHandled + 1,
        };
        this.addLog(LogLevel.PROTOCOL, 'DNS', `解析 ${targetHost} -> ${res.address} (系统原生DNS)`);
      } catch {
        this.addLog(
          LogLevel.INFO,
          'DNS',
          `本地 DNS 未返回 ${targetHost} 记录 -> 交由分流/远程代理继续处理`
        );
      }
    }

    const displayTarget =
      resolvedIp && resolvedIp !== targetHost ? `${targetHost} (${resolvedIp})` : targetHost;

    const rawDecision = RoutingRuleMatcher.evaluate(
      domain,
      resolvedIpInt,
      this.rules,
      this.settings.defaultRoutingMode,
      this.settings.bypassLan,
      targetPort
    );

    const bestRule = RoutingRuleMatcher.findBestMatchingRule(
      domain,
      resolvedIpInt,
      this.rules,
      targetPort
    );
    const hasLockedOrManualRule =
      bestRule !== null &&
      (!bestRule.autoDetected || bestRule.action === RoutingRuleAction.PROXY);
    const inheritedRootDomain = this.resolveInheritedRootDomain(domain, hasLockedOrManualRule);

    const decision =
      inheritedRootDomain !== null ? RoutingRuleAction.PROXY : rawDecision;
    const allowAutoResetFailover =
      this.settings.defaultRoutingMode === DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST &&
      !hasLockedOrManualRule;
    const cacheKey = RoutingRuleMatcher.normalizePattern(`${targetHost}:${targetPort}`);
    const protoName = this.activeProfile
      ? PROXY_PROTOCOL_META[this.activeProfile.protocol].displayName
      : '远程代理';

    if (decision === RoutingRuleAction.DIRECT) {
      const reason = bestRule
        ? `命中${bestRule.autoDetected ? '自动' : '手动'}规则 [${bestRule.pattern}] · 免探测本地直连`
        : `默认策略 (${DEFAULT_ROUTING_MODE_META[this.settings.defaultRoutingMode].label}) · 免探测本地直连`;
      this.addLog(
        LogLevel.PROTOCOL,
        '分流',
        `#${sessionId} 免探测连接 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | ${reason}`
      );
      const allowDirectResetFailover = allowAutoResetFailover && bestRule?.autoDetected === true;
      const connectTimeout = allowDirectResetFailover
        ? LOCAL_PROBE_TIMEOUT_MS
        : LOCAL_CONNECT_TIMEOUT_MS;
      try {
        const stream = await this.openDirectStream(targetHost, targetPort, connectTimeout);
        this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.RULE_DIRECT);
        return {
          stream,
          outcome: RouteOutcome.RULE_DIRECT,
          targetLabel: targetHost,
          cacheKey,
          resolvedIp,
          routeReason: reason,
          canAutoFailoverOnReset: allowDirectResetFailover,
        };
      } catch (localErr) {
        if (allowDirectResetFailover) {
          return this.tryFailoverOnLocalFailure(
            sessionId,
            targetHost,
            resolvedIp,
            targetPort,
            cacheKey,
            localErr
          );
        }
        throw localErr;
      }
    }

    if (decision === RoutingRuleAction.PROXY) {
      const reason =
        inheritedRootDomain !== null
          ? `同主域名(${inheritedRootDomain})免探测 · 自动走远程转发 (${protoName})`
          : bestRule
            ? `命中${bestRule.autoDetected ? '自动锁定' : '手动'}规则 [${bestRule.pattern}] · 免探测远程转发 (${protoName})`
            : `默认策略 (${DEFAULT_ROUTING_MODE_META[this.settings.defaultRoutingMode].label}) · 免探测远程转发 (${protoName})`;
      this.addLog(
        LogLevel.PROTOCOL,
        '分流',
        `#${sessionId} 免探测连接 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | ${reason}`
      );
      if (inheritedRootDomain !== null) {
        this.persistInheritedProxyRuleIfNeeded(targetHost, targetPort, inheritedRootDomain);
      }
      const stream = await this.openUpstreamProxyStream(targetHost, targetPort);
      this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.RULE_PROXY);
      return {
        stream,
        outcome: RouteOutcome.RULE_PROXY,
        targetLabel: targetHost,
        cacheKey,
        resolvedIp,
        routeReason: reason,
        canAutoFailoverOnReset: false,
      };
    }

    const probeRes = await this.openWithAutoProbe(
      sessionId,
      srcPort,
      displayTarget,
      domain,
      targetHost,
      resolvedIp,
      targetPort,
      cacheKey,
      hasLockedOrManualRule
    );
    return {
      stream: probeRes.stream,
      outcome: probeRes.outcome,
      targetLabel: targetHost,
      cacheKey,
      resolvedIp,
      routeReason: probeRes.routeReason,
      canAutoFailoverOnReset:
        probeRes.outcome === RouteOutcome.AUTO_LOCAL ||
        probeRes.outcome === RouteOutcome.AUTO_FALLBACK_LOCAL,
      pendingLocalVerification: probeRes.pendingLocalVerification,
      pendingLocalDetail: probeRes.pendingLocalDetail,
      pendingRemoteVerification: probeRes.pendingRemoteVerification,
      pendingRemoteNote: probeRes.pendingRemoteNote,
    };
  }

  private confirmLocalDirectVerified(sessionId: number, cacheKey: string, detail: string) {
    if (this.probeCache.get(cacheKey) === 'REMOTE_PROXY') {
      return;
    }
    if (this.probeCache.has(cacheKey)) {
      return;
    }
    this.probeCache.set(cacheKey, 'LOCAL_DIRECT');
    const cleanDetail = detail.trim();
    const note = cleanDetail ? `正式访问本地直连正常 (${cleanDetail})` : '正式访问本地直连正常';
    this.addLog(
      LogLevel.PROTOCOL,
      '分流探测',
      `#${sessionId} 正式访问本地直连成功 -> ${cacheKey} | 已记录本地直连规则`
    );
    this.autoRuleUpdates.push({
      pattern: cacheKey,
      action: RoutingRuleAction.DIRECT,
      note,
      updatedAtMillis: Date.now(),
    });
  }

  private confirmRemoteProxyLocked(
    sessionId: number,
    targetLabel: string,
    cacheKey: string,
    reasonNote: string
  ) {
    const alreadyLocked = this.probeCache.get(cacheKey) === 'REMOTE_PROXY';
    this.markRemoteProxyLocked(targetLabel, cacheKey);
    if (alreadyLocked) {
      return;
    }
    const detail = reasonNote.trim() || '远程转发验证通过';
    this.addLog(
      LogLevel.PROTOCOL,
      '分流探测',
      `#${sessionId} 远程转发访问成功 -> ${cacheKey} | ${detail}，已锁定强制远程转发（再次访问不再重测）`
    );
    this.autoRuleUpdates.push({
      pattern: cacheKey,
      action: RoutingRuleAction.PROXY,
      note: `${detail} · 已锁定强制远程转发`,
      updatedAtMillis: Date.now(),
    });
  }

  private handlePendingRemoteVerificationFailed(
    sessionId: number,
    cacheKey: string,
    remoteReason: string
  ) {
    if (this.probeCache.get(cacheKey) === 'REMOTE_PROXY') {
      return;
    }
    this.probeCache.delete(cacheKey);
    this.autoRuleUpdates.push({
      pattern: cacheKey,
      action: RoutingRuleAction.AUTO,
      note: `本地与远程转发均无法访问(${remoteReason})，下次仍先走本地探测`,
      updatedAtMillis: Date.now(),
    });
    this.addLog(
      LogLevel.WARN,
      '分流探测',
      `#${sessionId} 远程转发同样无法访问 (${remoteReason}) -> ${cacheKey} 未锁定远程规则，下次访问仍先走本地探测`
    );
  }

  private async tryFailoverOnLocalFailure(
    sessionId: number,
    targetHost: string,
    resolvedIp: string,
    targetPort: number,
    cacheKey: string,
    localErr: unknown
  ): Promise<RoutedStreamResult> {
    this.probeCache.delete(cacheKey);
    const failReason = this.describeProbeException(localErr);
    const endpoint = this.activeProfile
      ? `${this.activeProfile.host}:${this.activeProfile.port}`
      : '未配置节点';
    try {
      const remoteStream = await this.openUpstreamProxyStream(targetHost, targetPort);
      this.autoRuleUpdates.push({
        pattern: cacheKey,
        action: RoutingRuleAction.AUTO,
        note: `正式访问本地异常(${failReason})，待远程转发验证`,
        updatedAtMillis: Date.now(),
      });
      this.addLog(
        LogLevel.INFO,
        '分流探测',
        `#${sessionId} 正式访问本地异常 (${failReason}) -> ${cacheKey} 已建立远程转发通道（待远程访问验证成功后锁定规则）`
      );
      this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.AUTO_PROXY);
      return {
        stream: remoteStream,
        outcome: RouteOutcome.AUTO_PROXY,
        targetLabel: targetHost,
        cacheKey,
        resolvedIp,
        routeReason: `正式访问本地不可达(${failReason})，已临时转远程转发验证`,
        canAutoFailoverOnReset: false,
        pendingRemoteVerification: true,
        pendingRemoteNote: `正式访问本地不可达(${failReason})`,
      };
    } catch (remoteErr) {
      const remoteMsg = remoteErr instanceof Error ? remoteErr.message : String(remoteErr);
      this.addLog(
        LogLevel.WARN,
        '分流探测',
        `#${sessionId} 正式访问本地异常 (${failReason})，尝试切换远程转发(${endpoint})失败: ${remoteMsg}，下次仍先走本地探测`
      );
      this.autoRuleUpdates.push({
        pattern: cacheKey,
        action: RoutingRuleAction.AUTO,
        note: `正式访问异常(${failReason})且服务端暂不可达，下次仍先走本地探测`,
        updatedAtMillis: Date.now(),
      });
      throw localErr;
    }
  }

  private async openLocalWithFailover(
    sessionId: number,
    targetHost: string,
    resolvedIp: string,
    targetPort: number,
    cacheKey: string,
    prefix: string
  ): Promise<{
    stream: Duplex;
    outcome: RouteOutcome;
    routeReason: string;
    pendingLocalVerification?: boolean;
    pendingLocalDetail?: string;
    pendingRemoteVerification?: boolean;
    pendingRemoteNote?: string;
  }> {
    const alreadyVerified = this.probeCache.get(cacheKey) === 'LOCAL_DIRECT';
    const connectTimeout = alreadyVerified ? LOCAL_CONNECT_TIMEOUT_MS : LOCAL_PROBE_TIMEOUT_MS;
    try {
      const stream = await this.openDirectStream(targetHost, targetPort, connectTimeout);
      this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.AUTO_LOCAL);
      return {
        stream,
        outcome: RouteOutcome.AUTO_LOCAL,
        routeReason: alreadyVerified ? `${prefix} · 免探测本地直连` : `${prefix} · 先走本地直连`,
        pendingLocalVerification: !alreadyVerified,
        pendingLocalDetail: alreadyVerified ? '' : '端口可达',
      };
    } catch (localErr) {
      const failReason = this.describeProbeException(localErr);
      this.probeCache.delete(cacheKey);
      try {
        const remoteStream = await this.openUpstreamProxyStream(targetHost, targetPort);
        this.autoRuleUpdates.push({
          pattern: cacheKey,
          action: RoutingRuleAction.AUTO,
          note: `正式访问本地异常(${failReason})，待远程转发验证`,
          updatedAtMillis: Date.now(),
        });
        this.addLog(
          LogLevel.INFO,
          '分流探测',
          `#${sessionId} 正式访问本地异常 (${failReason}) -> ${cacheKey} 已建立远程转发通道（待远程访问验证成功后锁定规则）`
        );
        this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.AUTO_PROXY);
        return {
          stream: remoteStream,
          outcome: RouteOutcome.AUTO_PROXY,
          routeReason: `正式访问本地不可达(${failReason})，已临时转远程转发验证`,
          pendingRemoteVerification: true,
          pendingRemoteNote: `正式访问本地不可达(${failReason})`,
        };
      } catch {
        this.autoRuleUpdates.push({
          pattern: cacheKey,
          action: RoutingRuleAction.AUTO,
          note: `正式访问异常(${failReason})且服务端暂不可达，下次仍先走本地探测`,
          updatedAtMillis: Date.now(),
        });
        throw localErr;
      }
    }
  }

  private async openRemoteWithVerificationCheck(
    targetHost: string,
    resolvedIp: string,
    targetPort: number,
    cacheKey: string,
    prefix: string
  ): Promise<{
    stream: Duplex;
    outcome: RouteOutcome;
    routeReason: string;
    pendingRemoteVerification: boolean;
    pendingRemoteNote: string;
  }> {
    const alreadyVerified = this.probeCache.get(cacheKey) === 'REMOTE_PROXY';
    let stream: Duplex;
    try {
      stream = await this.openUpstreamProxyStream(targetHost, targetPort);
    } catch (err) {
      if (!alreadyVerified) {
        this.probeCache.delete(cacheKey);
        this.autoRuleUpdates.push({
          pattern: cacheKey,
          action: RoutingRuleAction.AUTO,
          note: '远程转发通道建连失败，下次仍先走本地探测',
          updatedAtMillis: Date.now(),
        });
      }
      throw err;
    }
    this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.AUTO_PROXY);
    return {
      stream,
      outcome: RouteOutcome.AUTO_PROXY,
      routeReason: alreadyVerified ? `${prefix} · 免探测远程转发` : `${prefix} · 尝试远程转发（待验证）`,
      pendingRemoteVerification: !alreadyVerified,
      pendingRemoteNote: alreadyVerified ? '' : '并发远程转发验证',
    };
  }

  private async openWithAutoProbe(
    sessionId: number,
    srcPort: number,
    displayTarget: string,
    domain: string | null,
    targetHost: string,
    resolvedIp: string,
    targetPort: number,
    cacheKey: string,
    hasLockedOrManualRule: boolean
  ): Promise<{
    stream: Duplex;
    outcome: RouteOutcome;
    routeReason: string;
    pendingLocalVerification?: boolean;
    pendingLocalDetail?: string;
    pendingRemoteVerification?: boolean;
    pendingRemoteNote?: string;
  }> {
    const protoName = this.activeProfile
      ? PROXY_PROTOCOL_META[this.activeProfile.protocol].displayName
      : '远程代理';
    const endpoint = this.activeProfile
      ? `${this.activeProfile.host}:${this.activeProfile.port}`
      : '未配置节点';

    const cached = this.probeCache.get(cacheKey);
    if (cached === 'LOCAL_DIRECT') {
      this.addLog(
        LogLevel.PROTOCOL,
        '分流探测',
        `#${sessionId} 非首次探测 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | 命中探测缓存 (${this.probeDecisionLabel(cached)})，免重测直接连接`
      );
      return this.openLocalWithFailover(
        sessionId,
        targetHost,
        resolvedIp,
        targetPort,
        cacheKey,
        '非首次探测 · 命中探测缓存'
      );
    }
    if (cached === 'REMOTE_PROXY') {
      this.addLog(
        LogLevel.PROTOCOL,
        '分流探测',
        `#${sessionId} 非首次探测 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | 命中探测缓存 (${this.probeDecisionLabel(cached)})，免重测直接连接`
      );
      return this.openRemoteWithVerificationCheck(
        targetHost,
        resolvedIp,
        targetPort,
        cacheKey,
        '非首次探测 · 命中探测缓存'
      );
    }

    const existingInflight = this.inflightProbes.get(cacheKey);
    if (existingInflight) {
      this.addLog(
        LogLevel.INFO,
        '分流探测',
        `#${sessionId} 非首次探测 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | 存在同目标并发探测，等待复用结果`
      );
      const awaited = await existingInflight;
      if (awaited === 'LOCAL_DIRECT') {
        this.addLog(
          LogLevel.PROTOCOL,
          '分流探测',
          `#${sessionId} 非首次探测复用 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | 复用探测结果: ${this.probeDecisionLabel(awaited)}`
        );
        return this.openLocalWithFailover(
          sessionId,
          targetHost,
          resolvedIp,
          targetPort,
          cacheKey,
          '非首次探测 · 复用并发探测'
        );
      }
      if (awaited === 'REMOTE_PROXY') {
        this.addLog(
          LogLevel.PROTOCOL,
          '分流探测',
          `#${sessionId} 非首次探测复用 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | 复用探测结果: ${this.probeDecisionLabel(awaited)}`
        );
        return this.openRemoteWithVerificationCheck(
          targetHost,
          resolvedIp,
          targetPort,
          cacheKey,
          '非首次探测 · 复用并发探测'
        );
      }
    }

    let resolveInflight!: (val: 'LOCAL_DIRECT' | 'REMOTE_PROXY' | null) => void;
    const inflightPromise = new Promise<'LOCAL_DIRECT' | 'REMOTE_PROXY' | null>((res) => {
      resolveInflight = res;
    });
    this.inflightProbes.set(cacheKey, inflightPromise);

    // Re-check same-domain proxy inheritance inside probe lock in case a sibling subdomain resolved right before us
    const lateInheritedRoot = this.resolveInheritedRootDomain(domain, hasLockedOrManualRule);
    if (lateInheritedRoot !== null) {
      try {
        this.addLog(
          LogLevel.PROTOCOL,
          '分流探测',
          `#${sessionId} 免探测连接 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | 并发期间同主域名(${lateInheritedRoot})已锁定远程，免测走远程转发 (${protoName})`
        );
        const stream = await this.openUpstreamProxyStream(targetHost, targetPort);
        this.probeCache.set(cacheKey, 'REMOTE_PROXY');
        resolveInflight('REMOTE_PROXY');
        this.inflightProbes.delete(cacheKey);
        this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.RULE_PROXY);
        this.persistInheritedProxyRuleIfNeeded(targetHost, targetPort, lateInheritedRoot);
        return {
          stream,
          outcome: RouteOutcome.RULE_PROXY,
          routeReason: `同主域名(${lateInheritedRoot})免探测 · 自动走远程转发`,
        };
      } catch (err) {
        resolveInflight(null);
        this.inflightProbes.delete(cacheKey);
        throw err;
      }
    }

    this.addLog(
      LogLevel.INFO,
      '分流探测',
      `#${sessionId} 首次连接探测 -> ${displayTarget}:${targetPort} [源端口:${srcPort}] | 开始 TCP 端口可达性探测`
    );

    // Step 1: First-time connection tests TCP port reachability only;
    // formal access validation decides whether live traffic succeeds locally.
    try {
      const localStream = await this.openDirectStream(targetHost, targetPort, LOCAL_PROBE_TIMEOUT_MS);
      resolveInflight('LOCAL_DIRECT');
      this.inflightProbes.delete(cacheKey);
      this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.AUTO_LOCAL);
      this.addLog(
        LogLevel.INFO,
        '分流探测',
        `#${sessionId} 首次探测结果 -> ${displayTarget}:${targetPort} | 本地端口可达，先走本地直连（待正式访问验证）`
      );
      return {
        stream: localStream,
        outcome: RouteOutcome.AUTO_LOCAL,
        routeReason: '首次探测本地端口可达，先走本地直连',
        pendingLocalVerification: true,
        pendingLocalDetail: '端口可达',
      };
    } catch (localErr) {
      const reason = this.describeProbeException(localErr);
      this.addLog(
        LogLevel.INFO,
        '分流探测',
        `#${sessionId} 本地端口不可达 -> ${displayTarget}:${targetPort} | 原因: ${reason} -> 尝试远程节点 (${protoName} ${endpoint})`
      );
      try {
        const remoteStream = await this.openUpstreamProxyStream(targetHost, targetPort);
        resolveInflight('REMOTE_PROXY');
        this.inflightProbes.delete(cacheKey);
        this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.AUTO_PROXY);
        this.addLog(
          LogLevel.INFO,
          '分流探测',
          `#${sessionId} 首次探测结果 -> ${displayTarget}:${targetPort} | ${reason}，已建立远程转发通道（待远程访问验证成功后锁定规则）`
        );
        return {
          stream: remoteStream,
          outcome: RouteOutcome.AUTO_PROXY,
          routeReason: `首次探测本地不可达 (${reason})，尝试远程转发验证`,
          pendingRemoteVerification: true,
          pendingRemoteNote: `首次探测本地不可达(${reason})`,
        };
      } catch (remoteErr) {
        this.probeCache.delete(cacheKey);
        resolveInflight(null);
        this.inflightProbes.delete(cacheKey);
        this.autoRuleUpdates.push({
          pattern: cacheKey,
          action: RoutingRuleAction.AUTO,
          note: `本地(${reason})与服务端均不可达，下次仍先走本地探测`,
          updatedAtMillis: Date.now(),
        });
        this.recordRoute(targetHost, resolvedIp, targetPort, RouteOutcome.AUTO_FALLBACK_LOCAL);
        this.addLog(
          LogLevel.WARN,
          '分流探测',
          `#${sessionId} 首次探测失败 -> ${displayTarget}:${targetPort} | ${reason} 且服务端(${endpoint})不可达，未锁定远程规则（下次访问仍先走本地探测）`
        );
        throw remoteErr;
      }
    }
  }

  async stop(silent = false): Promise<void> {
    if (this.rateTimer) {
      clearInterval(this.rateTimer);
      this.rateTimer = null;
    }
    if (!silent && this.activeSessionClosers.size > 0) {
      this.addLog(
        LogLevel.INFO,
        'ENGINE',
        `正在停止代理引擎，清理 ${this.activeSessionClosers.size} 个活跃会话`
      );
    }
    for (const closer of Array.from(this.activeSessionClosers)) {
      closer('代理服务停止断开', false);
    }
    this.activeSessionClosers.clear();
    for (const sock of this.activeSockets) {
      sock.destroy();
    }
    this.activeSockets.clear();

    if (this.mtlsChannel) {
      this.mtlsChannel.closeAll('代理停止');
      this.mtlsChannel = null;
    }

    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }

    await disableOsSystemProxy();

    if (!silent) {
      this.addLog(LogLevel.INFO, 'VPN', '代理已断开');
    }

    this.traffic = {
      ...this.traffic,
      status: ConnectionStatus.DISCONNECTED,
      uploadBytesPerSec: 0,
      downloadBytesPerSec: 0,
      activeTcpSessions: 0,
      connectedSinceMillis: null,
      errorMessage: null,
    };
  }
}

export const pcProxyEngine = new PcProxyEngine();
