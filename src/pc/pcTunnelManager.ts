import net from 'node:net';
import tls from 'node:tls';
import { Duplex } from 'node:stream';
import {
  getServerEndpoint,
  LogLevel,
  PROXY_PROTOCOL_META,
  ProxyProtocol,
  ProxyServerProfile,
  TunnelConnectionStatus,
  TunnelSnapshot,
} from '../model/proxyModels.js';
import {
  decodeFrameBytes,
  encodeFrame,
  FrameType,
  generateTokenHex,
  MAX_FRAME_LENGTH,
} from '../proxy/bugByCodeCodec.js';
import { pcConfigStore } from './pcConfigStore.js';
import { testProfileHandshake } from './tunnelHandshake.js';

export const HANDSHAKE_TIMEOUT_MS = 12_000;
export const TARGET_CONNECT_TIMEOUT_MS = 10_000;
export const WRITE_IDLE_HEARTBEAT_MS = 20_000;
export const CHANNEL_READ_IDLE_TIMEOUT_MS = 60_000;
export const RECONNECT_AFTER_DROP_GRACE_MS = 400;
export const QUICK_DROP_THRESHOLD_MS = 5_000;

export function computeReconnectBackoffMs(consecutiveFailures: number): number {
  if (consecutiveFailures <= 0) return RECONNECT_AFTER_DROP_GRACE_MS;
  const shift = Math.min(4, consecutiveFailures - 1);
  return Math.min(30_000, 2_000 * (1 << shift));
}

export interface TunnelSpec {
  id: string;
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username: string;
  password: string;
  clientCertPath: string;
  clientCertPassword: string;
  clientCertBase64: string;
  caCertPath: string;
  caCertBase64: string;
  trustAllServerCerts: boolean;
}

export function createTunnelSpec(profile: ProxyServerProfile): TunnelSpec {
  return {
    id: profile.id,
    protocol: profile.protocol,
    host: profile.host.trim(),
    port: profile.port,
    username: profile.username,
    password: profile.password,
    clientCertPath: profile.clientCertPath,
    clientCertPassword: profile.clientCertPassword,
    clientCertBase64: profile.clientCertBase64 ?? '',
    caCertPath: profile.caCertPath,
    caCertBase64: profile.caCertBase64 ?? '',
    trustAllServerCerts: profile.trustAllServerCerts,
  };
}

export function areTunnelSpecsEqual(a: TunnelSpec | null, b: TunnelSpec | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.id === b.id &&
    a.protocol === b.protocol &&
    a.host === b.host &&
    a.port === b.port &&
    a.username === b.username &&
    a.password === b.password &&
    a.clientCertPath === b.clientCertPath &&
    a.clientCertPassword === b.clientCertPassword &&
    a.clientCertBase64 === b.clientCertBase64 &&
    a.caCertPath === b.caCertPath &&
    a.caCertBase64 === b.caCertBase64 &&
    a.trustAllServerCerts === b.trustAllServerCerts
  );
}

export interface TunnelTelemetrySink {
  onLog: (level: LogLevel, tag: string, msg: string) => void;
  setTunnelIdle: (
    serverId: string,
    serverName: string,
    endpoint: string,
    protocol: ProxyProtocol | null,
    statusMessage: string,
    errorMessage?: string | null
  ) => void;
  setTunnelConnecting: (profile: ProxyServerProfile, attempt: number, statusMessage?: string) => void;
  setTunnelConnected: (profile: ProxyServerProfile, tlsProtocol: string, statusMessage: string) => void;
  setTunnelReconnecting: (
    profile: ProxyServerProfile,
    attempt: number,
    statusMessage: string,
    errorMessage?: string | null
  ) => void;
  setTunnelError: (
    profile: ProxyServerProfile,
    attempt: number,
    statusMessage: string,
    errorMessage: string
  ) => void;
  updateTunnelHeartbeatSent: (serverId: string, timestampMs: number) => void;
  updateTunnelHeartbeatReceived: (serverId: string, timestampMs: number) => void;
  updateTunnelServerName: (serverId: string, serverName: string) => void;
  removeTunnelState: (serverId: string) => void;
  retainTunnelStates: (validIds: Set<string>) => void;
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
    // BugByCode mux protocol has no half-close frame (CLOSE_CONNECTION closes both directions).
    // Match Android MtlsMuxTunnelClient (no-op shutdownOutput): keep readable open for response data
    // until remote CLOSE_CONNECTION arrives or _destroy() tears down the session.
    callback();
  }

  _destroy(error: Error | null, callback: (error?: Error | null) => void) {
    if (!this.remoteClosed && !this.localClosed) {
      this.localClosed = true;
      this.onLocalClose();
    }
    callback(error);
  }

  closeFromRemote(err?: Error) {
    if (this.remoteClosed) return;
    this.remoteClosed = true;
    if (err) {
      this.destroy(err);
    } else {
      // Only push EOF; calling destroy() immediately would discard buffered unread chunks.
      this.push(null);
      if (!this.writableEnded) {
        this.end();
      }
    }
  }
}

export class MtlsMuxChannel {
  private socket: tls.TLSSocket | null = null;
  private connectingSocket: tls.TLSSocket | null = null;
  private activeGen = 0;
  private createdAtMs = Date.now();
  private recvBuffer = Buffer.alloc(0);
  private pendingConnects = new Map<
    string,
    { resolve: (ok: boolean) => void; reject: (err: Error) => void; timer: NodeJS.Timeout }
  >();
  private activeStreams = new Map<string, MtlsVirtualStream>();
  private streamTargets = new Map<string, string>();
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private lastWriteMs = Date.now();
  private lastReadMs = Date.now();
  private lastHeartbeatEnqueueMs = Date.now();
  private closed = false;
  private shutdownFlag = false;
  private maintainStarted = false;
  private lastDropWasQuick = false;
  private connectPromise: Promise<{ tlsProtocol: string | null }> | null = null;
  private wakePending = false;
  private wakeResolvers: Array<() => void> = [];

  constructor(
    private profile: ProxyServerProfile,
    private readonly sink: TunnelTelemetrySink,
    private readonly publishTunnelTelemetry = true,
    private readonly onTunnelClosed?: (reason: string) => void
  ) {}

  updateProfileMetadata(profile: ProxyServerProfile) {
    this.profile = profile;
  }

  isConnected(): boolean {
    return !this.shutdownFlag && !this.closed && this.socket !== null && !this.socket.destroyed;
  }

  private wakeMaintainLoop() {
    this.wakePending = true;
    const resolvers = this.wakeResolvers.splice(0, this.wakeResolvers.length);
    for (const resolve of resolvers) {
      resolve();
    }
  }

  private waitForWake(timeoutMs?: number): Promise<void> {
    if (this.wakePending) {
      this.wakePending = false;
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      let timer: NodeJS.Timeout | null = null;
      const onWake = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        const idx = this.wakeResolvers.indexOf(onWake);
        if (idx >= 0) this.wakeResolvers.splice(idx, 1);
        this.wakePending = false;
        resolve();
      };
      this.wakeResolvers.push(onWake);
      if (timeoutMs !== undefined && timeoutMs >= 0) {
        timer = setTimeout(onWake, timeoutMs);
      }
    });
  }

  startPersistentMaintain() {
    if (this.shutdownFlag) return;
    if (this.maintainStarted) {
      this.wakeMaintainLoop();
      return;
    }
    this.maintainStarted = true;
    void this.runMaintainLoop();
  }

  private async runMaintainLoop() {
    let consecutiveFailures = 0;
    while (!this.shutdownFlag) {
      if (this.isConnected()) {
        await this.waitForWake();
        if (this.shutdownFlag) break;
        if (this.lastDropWasQuick) {
          this.lastDropWasQuick = false;
          consecutiveFailures += 1;
        } else {
          consecutiveFailures = 0;
          await new Promise<void>((r) => setTimeout(r, RECONNECT_AFTER_DROP_GRACE_MS));
        }
        continue;
      }

      if (consecutiveFailures > 0) {
        const backoffMs = computeReconnectBackoffMs(consecutiveFailures);
        const endpoint = getServerEndpoint(this.profile);
        this.sink.onLog(
          LogLevel.INFO,
          'mTLS',
          `[${this.profile.name}] 将在 ${backoffMs / 1000}s 后自动重连 ${endpoint} (第 ${consecutiveFailures + 1} 次)...`
        );
        if (this.publishTunnelTelemetry) {
          this.sink.setTunnelReconnecting(
            this.profile,
            consecutiveFailures,
            `等待重连 (${backoffMs / 1000}s 后第 ${consecutiveFailures + 1} 次尝试)...`
          );
        }
        await this.waitForWake(backoffMs);
        if (this.shutdownFlag) break;
        this.wakePending = false;
      }

      if (this.isConnected()) {
        consecutiveFailures = 0;
        continue;
      }

      this.wakePending = false;
      if (this.publishTunnelTelemetry) {
        this.sink.setTunnelConnecting(this.profile, consecutiveFailures);
      }

      try {
        await this.connect(HANDSHAKE_TIMEOUT_MS);
        consecutiveFailures = 0;
      } catch (err) {
        consecutiveFailures += 1;
        const errMsg = err instanceof Error ? err.message : String(err);
        if (this.publishTunnelTelemetry && !this.shutdownFlag) {
          this.sink.setTunnelError(
            this.profile,
            consecutiveFailures,
            `连接失败，即将自动重连 (第 ${consecutiveFailures} 次)`,
            errMsg
          );
        }
      }
    }
  }

  wakeUpReconnect() {
    if (this.shutdownFlag) return;
    if (!this.isConnected()) {
      this.wakeMaintainLoop();
    }
  }

  forceReconnect(reason = '重新建立 mTLS 隧道') {
    if (this.shutdownFlag) return;
    this.closeAll(reason);
    this.wakeMaintainLoop();
  }

  async connect(timeoutMs = HANDSHAKE_TIMEOUT_MS): Promise<{ tlsProtocol: string | null }> {
    if (this.shutdownFlag) {
      throw new Error('mTLS tunnel client is shut down');
    }
    if (this.socket && !this.socket.destroyed && !this.closed) {
      return { tlsProtocol: this.socket.getProtocol() };
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    const endpoint = getServerEndpoint(this.profile);
    const nodeName = this.profile.name;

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
        host: this.profile.host.trim(),
        port: this.profile.port,
        pfx,
        passphrase: this.profile.clientCertPassword,
        rejectUnauthorized: !this.profile.trustAllServerCerts,
        servername: net.isIP(this.profile.host.trim()) ? undefined : this.profile.host.trim(),
      };
      if (this.profile.caCertBase64 && !this.profile.trustAllServerCerts) {
        options.ca = Buffer.from(this.profile.caCertBase64, 'base64');
      }

      this.recvBuffer = Buffer.alloc(0);

      return new Promise<{ tlsProtocol: string | null }>((resolve, reject) => {
        let settled = false;
        const myGen = ++this.activeGen;
        let sock: tls.TLSSocket;
        try {
          sock = tls.connect(options, () => {
            if (settled || this.shutdownFlag || myGen !== this.activeGen) {
              if (this.connectingSocket === sock) this.connectingSocket = null;
              sock.destroy();
              if (!settled) {
                settled = true;
                reject(new Error(this.shutdownFlag ? 'mTLS tunnel client is shut down' : 'mTLS 握手被新连接或重连中断'));
              }
              return;
            }
            settled = true;
            if (this.connectingSocket === sock) this.connectingSocket = null;
            sock.setTimeout(0);
            sock.setKeepAlive(true);
            this.socket = sock;
            this.closed = false;
            const now = Date.now();
            this.createdAtMs = now;
            this.lastWriteMs = now;
            this.lastReadMs = now;
            this.lastHeartbeatEnqueueMs = now;

            const tlsProtocol = sock.getProtocol() ?? '';
            this.sink.onLog(
              LogLevel.INFO,
              'mTLS',
              `[${nodeName}] mTLS 双向 SSL 握手成功 -> ${endpoint} (${tlsProtocol || 'TLSv1.3'})`
            );

            this.sendHeartbeat();
            this.sink.onLog(
              LogLevel.PROTOCOL,
              'mTLS',
              `[${nodeName}] mTLS 复用隧道已就绪，已向 ${endpoint} 发送初始心跳 (20s 心跳 / 60s 读超时重连)`
            );
            if (this.publishTunnelTelemetry) {
              this.sink.setTunnelConnected(
                this.profile,
                tlsProtocol,
                '服务端隧道已连接 · 20s 心跳保活中'
              );
            }
            this.startHeartbeat(myGen);
            resolve({ tlsProtocol });
          });
        } catch (err) {
          reject(err instanceof Error ? err : new Error('加载客户端证书失败'));
          return;
        }

        this.connectingSocket = sock;

        sock.setTimeout(timeoutMs, () => {
          if (!settled) {
            settled = true;
            if (this.connectingSocket === sock) this.connectingSocket = null;
            sock.destroy();
            reject(new Error('mTLS 双向握手超时'));
          }
        });

        sock.on('data', (chunk) => {
          if (myGen === this.activeGen && this.socket === sock) {
            this.handleInboundData(chunk);
          }
        });
        sock.on('error', (err) => {
          if (this.connectingSocket === sock) this.connectingSocket = null;
          if (!settled) {
            settled = true;
            reject(new Error(err.message || 'mTLS 握手失败'));
          } else if (myGen === this.activeGen && this.socket === sock) {
            this.sink.onLog(LogLevel.WARN, 'mTLS-RX', `[${nodeName}] 连接断开: ${err.message}`);
            this.closeAll(`mTLS 读取异常: ${err.message}`);
          }
        });
        sock.on('close', () => {
          if (this.connectingSocket === sock) this.connectingSocket = null;
          if (!settled) {
            settled = true;
            reject(new Error('mTLS 握手期间连接关闭'));
          } else if (settled && myGen === this.activeGen && this.socket === sock) {
            this.closeAll('mTLS 通道已关闭');
          }
        });
      });
    })();

    try {
      return await this.connectPromise;
    } catch (err) {
      this.sink.onLog(
        LogLevel.ERROR,
        'mTLS',
        `[${nodeName}] mTLS 握手/建连失败 -> ${endpoint}: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
      throw err;
    } finally {
      this.connectPromise = null;
    }
  }

  private startHeartbeat(gen: number) {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = setInterval(() => {
      if (this.closed || this.shutdownFlag || gen !== this.activeGen || !this.socket || this.socket.destroyed) {
        return;
      }
      const now = Date.now();
      if (
        now - this.lastWriteMs >= WRITE_IDLE_HEARTBEAT_MS &&
        now - this.lastHeartbeatEnqueueMs >= WRITE_IDLE_HEARTBEAT_MS
      ) {
        this.lastHeartbeatEnqueueMs = now;
        if (!this.sendHeartbeat()) {
          this.sink.onLog(
            LogLevel.WARN,
            'mTLS',
            `[${this.profile.name}] 心跳写入队列阻塞，关闭并重连通道`
          );
          this.closeAll('心跳发送阻塞');
          return;
        }
      }
      if (now - this.lastReadMs >= CHANNEL_READ_IDLE_TIMEOUT_MS) {
        this.sink.onLog(
          LogLevel.WARN,
          'mTLS',
          `[${this.profile.name}] 通道超过 60s 未收到任何服务端数据，关闭并重连通道`
        );
        this.closeAll('通道读超时 (60s)');
      }
    }, 500);
  }

  private sendHeartbeat(): boolean {
    const sent = this.sendFrame(Buffer.from(encodeFrame({ type: FrameType.HEARTBEAT })));
    if (sent) {
      const sentAt = Date.now();
      if (this.publishTunnelTelemetry) {
        this.sink.updateTunnelHeartbeatSent(this.profile.id, sentAt);
      }
      this.sink.onLog(
        LogLevel.PROTOCOL,
        'mTLS-TX',
        `[${this.profile.name}] 发送心跳 HEARTBEAT -> ${getServerEndpoint(this.profile)}`
      );
    }
    return sent;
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
        if (frame.type === FrameType.HEARTBEAT) {
          const readAt = Date.now();
          if (this.publishTunnelTelemetry) {
            this.sink.updateTunnelHeartbeatReceived(this.profile.id, readAt);
          }
          this.sink.onLog(
            LogLevel.PROTOCOL,
            'mTLS-RX',
            `[${this.profile.name}] 收到服务端心跳 HEARTBEAT <- ${getServerEndpoint(this.profile)}`
          );
        } else if (frame.type === FrameType.CONNECTION_SUCCESS) {
          const target = this.streamTargets.get(frame.token) ?? '未知目标';
          const pending = this.pendingConnects.get(frame.token);
          const stream = this.activeStreams.get(frame.token);
          if (pending && stream) {
            clearTimeout(pending.timer);
            this.pendingConnects.delete(frame.token);
            this.sink.onLog(
              LogLevel.PROTOCOL,
              'mTLS-RX',
              `[${this.profile.name}] 收到 CONNECTION_SUCCESS -> ${target} (${frame.token.slice(0, 8)})`
            );
            pending.resolve(true);
          } else {
            this.sendFrame(
              Buffer.from(encodeFrame({ type: FrameType.CLOSE_CONNECTION, token: frame.token }))
            );
          }
        } else if (frame.type === FrameType.CONNECTION_ERROR) {
          const target = this.streamTargets.get(frame.token) ?? '未知目标';
          this.streamTargets.delete(frame.token);
          this.sink.onLog(
            LogLevel.WARN,
            'mTLS-RX',
            `[${this.profile.name}] 服务端拒绝目标建连 -> ${target} (${frame.token.slice(0, 8)})`
          );
          const pending = this.pendingConnects.get(frame.token);
          if (pending) {
            clearTimeout(pending.timer);
            this.pendingConnects.delete(frame.token);
            pending.reject(new Error(`服务端拒绝目标建连 (${target})`));
          }
          const stream = this.activeStreams.get(frame.token);
          if (stream) {
            this.activeStreams.delete(frame.token);
            if (pending) {
              stream.closeFromRemote();
            } else {
              stream.closeFromRemote(new Error(`服务端拒绝目标建连 (${target})`));
            }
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
          this.sink.onLog(
            LogLevel.PROTOCOL,
            'mTLS-RX',
            `[${this.profile.name}] 收到服务端 CLOSE_CONNECTION -> ${target} (${frame.token.slice(0, 8)})`
          );
          const pending = this.pendingConnects.get(frame.token);
          if (pending) {
            clearTimeout(pending.timer);
            this.pendingConnects.delete(frame.token);
            pending.reject(new Error(`服务端主动关闭目标连接 (${target})`));
          }
          const stream = this.activeStreams.get(frame.token);
          if (stream) {
            this.activeStreams.delete(frame.token);
            stream.closeFromRemote();
          }
        }
      } catch (err) {
        this.sink.onLog(
          LogLevel.ERROR,
          'mTLS-RX',
          `[${this.profile.name}] 解帧异常: ${err instanceof Error ? err.message : String(err)}`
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
      this.sink.onLog(
        LogLevel.PROTOCOL,
        'mTLS-TX',
        `[${this.profile.name}] 发送 CLOSE_CONNECTION -> ${target ?? '未知目标'} (${token.slice(0, 8)})`
      );
      this.sendFrame(Buffer.from(encodeFrame({ type: FrameType.CLOSE_CONNECTION, token })));
    }
  }

  async openStream(targetHost: string, targetPort: number): Promise<Duplex> {
    if (this.shutdownFlag) {
      throw new Error('mTLS tunnel client is shut down');
    }
    if (!this.isConnected()) {
      await this.connect();
    }

    const token = generateTokenHex();
    const targetDesc = `${targetHost}:${targetPort}`;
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

    this.streamTargets.set(token, targetDesc);
    this.activeStreams.set(token, stream);

    try {
      const ok = await new Promise<boolean>((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pendingConnects.delete(token);
          reject(new Error(`等待服务端连接目标超时 (${targetDesc})`));
        }, TARGET_CONNECT_TIMEOUT_MS);

        this.pendingConnects.set(token, { resolve, reject, timer });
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
          this.sink.onLog(
            LogLevel.PROTOCOL,
            'mTLS-TX',
            `[${this.profile.name}] 发送 CONNECTION -> ${targetDesc} (${token.slice(0, 8)})`
          );
        }
      });

      if (!ok) {
        throw new Error(`服务端返回 CONNECTION_ERROR (${targetDesc})`);
      }
      return stream;
    } catch (err) {
      this.removeStream(token, true);
      throw err;
    }
  }

  closeAll(reason: string) {
    if (this.closed && !this.socket && !this.connectingSocket) return;
    this.closed = true;
    this.activeGen += 1;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }

    if (this.connectingSocket && !this.connectingSocket.destroyed) {
      this.connectingSocket.destroy();
    }
    this.connectingSocket = null;

    const hadTransport = this.socket !== null;
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
    this.recvBuffer = Buffer.alloc(0);

    if (hadTransport) {
      this.sink.onLog(LogLevel.INFO, 'mTLS', `[${this.profile.name}] 关闭复用通道: ${reason}`);
      try {
        this.onTunnelClosed?.(reason);
      } catch {
        // Ignore listener errors
      }
    }

    const brokenErr = new Error(`服务端隧道已关闭重连: ${reason}`);
    const pendingTokens = new Set<string>(this.pendingConnects.keys());
    for (const [, pending] of this.pendingConnects) {
      clearTimeout(pending.timer);
      pending.reject(brokenErr);
    }
    this.pendingConnects.clear();
    for (const [token, stream] of this.activeStreams) {
      if (pendingTokens.has(token)) {
        stream.closeFromRemote();
      } else {
        stream.closeFromRemote(brokenErr);
      }
    }
    this.activeStreams.clear();
    this.streamTargets.clear();

    if (hadTransport && !this.shutdownFlag) {
      const livedMs = Date.now() - this.createdAtMs;
      this.lastDropWasQuick = livedMs < QUICK_DROP_THRESHOLD_MS;
      if (this.publishTunnelTelemetry) {
        this.sink.setTunnelReconnecting(
          this.profile,
          0,
          `隧道连接断开 (${reason})，正在自动重连...`,
          reason
        );
      }
      this.wakeMaintainLoop();
    }
  }

  shutdown() {
    if (this.shutdownFlag) return;
    this.shutdownFlag = true;
    this.closeAll('切换节点或停止隧道');
    this.wakeMaintainLoop();
  }
}

interface ManagedNodeEntry {
  serverId: string;
  profile: ProxyServerProfile;
  spec: TunnelSpec | null;
  muxChannel: MtlsMuxChannel | null;
  probeToken: number;
  probeTimer: NodeJS.Timeout | null;
}

class PcTunnelManagerImpl {
  private managedNodes = new Map<string, ManagedNodeEntry>();
  private tunnels = new Map<string, TunnelSnapshot>();
  private tunnelClosedListeners = new Set<(serverId: string, reason: string) => void>();
  private initialized = false;
  private onLog: (level: LogLevel, tag: string, msg: string) => void = () => {};
  private onLatencyUpdated?: (serverId: string, latencyMs: number) => void;

  private readonly sink: TunnelTelemetrySink = {
    onLog: (level, tag, msg) => this.onLog(level, tag, msg),
    setTunnelIdle: (serverId, serverName, endpoint, protocol, statusMessage, errorMessage = null) => {
      if (!serverId.trim()) return;
      this.tunnels.set(serverId, {
        status:
          errorMessage !== null ? TunnelConnectionStatus.ERROR : TunnelConnectionStatus.DISCONNECTED,
        serverId,
        serverName,
        endpoint,
        protocol,
        tlsProtocol: '',
        connectedSinceMillis: null,
        lastHeartbeatSentMillis: null,
        lastHeartbeatReceivedMillis: null,
        reconnectAttempt: 0,
        statusMessage,
        errorMessage,
      });
    },
    setTunnelConnecting: (profile, attempt, statusMessage) => {
      const endpoint = getServerEndpoint(profile);
      const prev = this.tunnels.get(profile.id);
      this.tunnels.set(profile.id, {
        status: attempt > 0 ? TunnelConnectionStatus.RECONNECTING : TunnelConnectionStatus.CONNECTING,
        serverId: profile.id,
        serverName: profile.name,
        endpoint,
        protocol: profile.protocol,
        tlsProtocol: '',
        connectedSinceMillis: null,
        lastHeartbeatSentMillis: null,
        lastHeartbeatReceivedMillis: null,
        reconnectAttempt: attempt,
        statusMessage:
          statusMessage ??
          (attempt > 0
            ? `正在重连服务端 ${endpoint} (第 ${attempt + 1} 次)...`
            : `正在连接服务端 ${endpoint}...`),
        errorMessage: attempt > 0 ? (prev?.errorMessage ?? null) : null,
      });
    },
    setTunnelConnected: (profile, tlsProtocol, statusMessage) => {
      const prev = this.tunnels.get(profile.id);
      const now = Date.now();
      this.tunnels.set(profile.id, {
        status: TunnelConnectionStatus.CONNECTED,
        serverId: profile.id,
        serverName: profile.name,
        endpoint: getServerEndpoint(profile),
        protocol: profile.protocol,
        tlsProtocol,
        connectedSinceMillis: prev?.connectedSinceMillis ?? now,
        lastHeartbeatSentMillis: prev?.lastHeartbeatSentMillis ?? null,
        lastHeartbeatReceivedMillis: prev?.lastHeartbeatReceivedMillis ?? null,
        reconnectAttempt: 0,
        statusMessage,
        errorMessage: null,
      });
    },
    setTunnelReconnecting: (profile, attempt, statusMessage, errorMessage = null) => {
      const prev = this.tunnels.get(profile.id);
      this.tunnels.set(profile.id, {
        status: TunnelConnectionStatus.RECONNECTING,
        serverId: profile.id,
        serverName: profile.name,
        endpoint: getServerEndpoint(profile),
        protocol: profile.protocol,
        tlsProtocol: '',
        connectedSinceMillis: null,
        lastHeartbeatSentMillis: null,
        lastHeartbeatReceivedMillis: null,
        reconnectAttempt: attempt,
        statusMessage,
        errorMessage: errorMessage ?? prev?.errorMessage ?? null,
      });
    },
    setTunnelError: (profile, attempt, statusMessage, errorMessage) => {
      this.tunnels.set(profile.id, {
        status: TunnelConnectionStatus.ERROR,
        serverId: profile.id,
        serverName: profile.name,
        endpoint: getServerEndpoint(profile),
        protocol: profile.protocol,
        tlsProtocol: '',
        connectedSinceMillis: null,
        lastHeartbeatSentMillis: null,
        lastHeartbeatReceivedMillis: null,
        reconnectAttempt: attempt,
        statusMessage,
        errorMessage,
      });
    },
    updateTunnelHeartbeatSent: (serverId, timestampMs) => {
      const existing = this.tunnels.get(serverId);
      if (existing) {
        this.tunnels.set(serverId, { ...existing, lastHeartbeatSentMillis: timestampMs });
      }
    },
    updateTunnelHeartbeatReceived: (serverId, timestampMs) => {
      const existing = this.tunnels.get(serverId);
      if (existing) {
        this.tunnels.set(serverId, { ...existing, lastHeartbeatReceivedMillis: timestampMs });
      }
    },
    updateTunnelServerName: (serverId, serverName) => {
      const existing = this.tunnels.get(serverId);
      if (existing && existing.serverName !== serverName) {
        this.tunnels.set(serverId, { ...existing, serverName });
      }
    },
    removeTunnelState: (serverId) => {
      this.tunnels.delete(serverId);
    },
    retainTunnelStates: (validIds) => {
      for (const id of Array.from(this.tunnels.keys())) {
        if (!validIds.has(id)) {
          this.tunnels.delete(id);
        }
      }
    },
  };

  async initialize(options: {
    onLog: (level: LogLevel, tag: string, msg: string) => void;
    onLatencyUpdated?: (serverId: string, latencyMs: number) => void;
  }): Promise<void> {
    this.onLog = options.onLog;
    this.onLatencyUpdated = options.onLatencyUpdated;
    if (this.initialized) return;
    this.initialized = true;

    try {
      const { exists, config } = await pcConfigStore.readConfig();
      if (exists && config.servers.length > 0) {
        this.syncServersSnapshot(config.servers);
      }
    } catch {
      // Ignore initial disk read errors
    }
  }

  registerTunnelClosedListener(listener: (serverId: string, reason: string) => void) {
    this.tunnelClosedListeners.add(listener);
  }

  unregisterTunnelClosedListener(listener: (serverId: string, reason: string) => void) {
    this.tunnelClosedListeners.delete(listener);
  }

  private notifyTunnelClosed(serverId: string, reason: string) {
    for (const listener of this.tunnelClosedListeners) {
      try {
        listener(serverId, reason);
      } catch {
        // Ignore listener errors
      }
    }
  }

  getTunnelsSnapshot(): Record<string, TunnelSnapshot> {
    const out: Record<string, TunnelSnapshot> = {};
    for (const [id, snap] of this.tunnels.entries()) {
      out[id] = snap;
    }
    return out;
  }

  borrowActiveMuxChannel(profile: ProxyServerProfile): MtlsMuxChannel | null {
    this.reconcileSingleNode(profile);
    return this.managedNodes.get(profile.id)?.muxChannel ?? null;
  }

  syncServersSnapshot(servers: ProxyServerProfile[]) {
    const incomingIds = new Set(servers.map((s) => s.id));
    for (const removedId of Array.from(this.managedNodes.keys())) {
      if (!incomingIds.has(removedId)) {
        const entry = this.managedNodes.get(removedId);
        this.managedNodes.delete(removedId);
        if (entry) {
          this.shutdownNodeEntry(entry, '节点已删除');
        }
        this.sink.removeTunnelState(removedId);
      }
    }

    for (const profile of servers) {
      this.reconcileSingleNode(profile);
    }
    this.sink.retainTunnelStates(incomingIds);
  }

  private reconcileSingleNode(profile: ProxyServerProfile) {
    const existing = this.managedNodes.get(profile.id) ?? null;
    const endpoint = getServerEndpoint(profile);

    if (!profile.host.trim() || !Number.isInteger(profile.port) || profile.port < 1 || profile.port > 65535) {
      if (existing) {
        this.shutdownNodeEntry(existing, '节点地址或端口无效');
      }
      this.managedNodes.set(profile.id, {
        serverId: profile.id,
        profile,
        spec: null,
        muxChannel: null,
        probeToken: (existing?.probeToken ?? 0) + 1,
        probeTimer: null,
      });
      this.sink.setTunnelIdle(
        profile.id,
        profile.name,
        endpoint,
        profile.protocol,
        '服务端地址或端口无效',
        '请检查服务器地址和端口'
      );
      return;
    }

    if (profile.protocol === ProxyProtocol.MTLS_MUX) {
      if (!profile.clientCertBase64) {
        if (existing) {
          this.shutdownNodeEntry(existing, '节点未配置客户端证书');
        }
        this.managedNodes.set(profile.id, {
          serverId: profile.id,
          profile,
          spec: null,
          muxChannel: null,
          probeToken: (existing?.probeToken ?? 0) + 1,
          probeTimer: null,
        });
        this.sink.setTunnelIdle(
          profile.id,
          profile.name,
          endpoint,
          profile.protocol,
          '请先导入 mTLS 客户端证书 (.p12 / .bks)',
          null
        );
        return;
      }
    }

    const newSpec = createTunnelSpec(profile);
    if (existing && areTunnelSpecsEqual(existing.spec, newSpec)) {
      existing.profile = profile;
      this.sink.updateTunnelServerName(profile.id, profile.name);
      existing.muxChannel?.updateProfileMetadata(profile);
      existing.muxChannel?.wakeUpReconnect();
      return;
    }

    if (existing) {
      this.shutdownNodeEntry(existing, '节点配置已更新');
    }

    if (profile.protocol === ProxyProtocol.MTLS_MUX) {
      const muxChannel = new MtlsMuxChannel(
        profile,
        this.sink,
        true,
        (reason) => this.notifyTunnelClosed(profile.id, reason)
      );
      this.managedNodes.set(profile.id, {
        serverId: profile.id,
        profile,
        spec: newSpec,
        muxChannel,
        probeToken: (existing?.probeToken ?? 0) + 1,
        probeTimer: null,
      });
      this.sink.onLog(
        LogLevel.INFO,
        'TUNNEL',
        `[${profile.name}] 节点已就绪，建立独立后台服务端隧道 -> ${endpoint}`
      );
      this.sink.setTunnelConnecting(profile, 0);
      muxChannel.startPersistentMaintain();
    } else {
      const entry: ManagedNodeEntry = {
        serverId: profile.id,
        profile,
        spec: newSpec,
        muxChannel: null,
        probeToken: (existing?.probeToken ?? 0) + 1,
        probeTimer: null,
      };
      this.managedNodes.set(profile.id, entry);
      this.startNonMuxReachabilityLoop(entry);
    }
  }

  private shutdownNodeEntry(entry: ManagedNodeEntry, reason: string) {
    entry.probeToken += 1;
    if (entry.probeTimer) {
      clearTimeout(entry.probeTimer);
      entry.probeTimer = null;
    }
    const hadClient = entry.muxChannel !== null || entry.spec !== null;
    if (entry.muxChannel) {
      entry.muxChannel.shutdown();
      entry.muxChannel = null;
    }
    if (hadClient) {
      this.notifyTunnelClosed(entry.serverId, reason);
    }
  }

  private startNonMuxReachabilityLoop(entry: ManagedNodeEntry) {
    const token = entry.probeToken;
    const runAttempt = async (attempt: number) => {
      const current = this.managedNodes.get(entry.serverId);
      if (!current || current.probeToken !== token) return;
      const profile = current.profile;
      const endpoint = getServerEndpoint(profile);

      this.sink.setTunnelConnecting(
        profile,
        attempt,
        attempt === 0
          ? `正在检测节点连通性 (${endpoint})...`
          : `正在重新检测节点连通性 (第 ${attempt + 1} 次)...`
      );

      try {
        const res = await testProfileHandshake(profile, 5000);
        const after = this.managedNodes.get(entry.serverId);
        if (!after || after.probeToken !== token) return;

        const protoName = PROXY_PROTOCOL_META[profile.protocol].displayName;
        this.sink.setTunnelConnected(
          profile,
          '',
          `${protoName} 节点已连通 (${res.latencyMs} ms · 按需建连)`
        );
        this.sink.onLog(
          LogLevel.INFO,
          'TUNNEL',
          `[${profile.name}] 节点连通性验证成功 -> ${endpoint} (${res.latencyMs} ms)`
        );
        this.onLatencyUpdated?.(profile.id, res.latencyMs);
      } catch (err) {
        const after = this.managedNodes.get(entry.serverId);
        if (!after || after.probeToken !== token) return;

        const nextAttempt = attempt + 1;
        const errMsg = err instanceof Error ? err.message : '无法连接服务端';
        this.sink.setTunnelError(
          profile,
          nextAttempt,
          `节点探测失败，等待重试 (第 ${nextAttempt} 次)`,
          errMsg
        );
        const backoff = computeReconnectBackoffMs(nextAttempt);
        after.probeTimer = setTimeout(() => {
          after.probeTimer = null;
          void runAttempt(nextAttempt);
        }, backoff);
      }
    };

    void runAttempt(0);
  }

  forceReconnect(serverId: string): boolean {
    const entry = this.managedNodes.get(serverId);
    if (!entry) return false;
    if (entry.muxChannel) {
      if (entry.muxChannel.isConnected()) {
        entry.muxChannel.forceReconnect('手动触发隧道重连');
      } else {
        this.notifyTunnelClosed(serverId, '手动触发隧道重连');
        entry.muxChannel.forceReconnect('手动触发隧道重连');
      }
      return true;
    }

    if (entry.spec) {
      this.notifyTunnelClosed(serverId, '手动触发节点重连');
      entry.probeToken += 1;
      if (entry.probeTimer) {
        clearTimeout(entry.probeTimer);
        entry.probeTimer = null;
      }
      this.startNonMuxReachabilityLoop(entry);
      return true;
    }

    return false;
  }

  ensureAliveOnForeground() {
    for (const entry of this.managedNodes.values()) {
      if (entry.muxChannel) {
        entry.muxChannel.wakeUpReconnect();
      } else if (entry.spec && !entry.probeTimer) {
        const status = this.tunnels.get(entry.serverId)?.status;
        if (status !== TunnelConnectionStatus.CONNECTED) {
          this.startNonMuxReachabilityLoop(entry);
        }
      }
    }
  }

  shutdownAll() {
    for (const entry of this.managedNodes.values()) {
      this.shutdownNodeEntry(entry, '进程退出');
    }
    this.managedNodes.clear();
    this.tunnels.clear();
  }
}

export const pcTunnelManager = new PcTunnelManagerImpl();
