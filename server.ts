import express from 'express';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFrame, FrameType } from './src/proxy/bugByCodeCodec.js';
import { LocalProbeEvaluator } from './src/proxy/routingEngine.js';
import { pcProxyEngine } from './src/pc/pcProxyEngine.js';
import { pcConfigStore, type PersistedNetRelayConfig } from './src/pc/pcConfigStore.js';
import type { ProxyServerProfile, ProxySettings, RoutingRule } from './src/model/proxyModels.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';

interface HandshakeBody {
  protocol?: string;
  host?: string;
  port?: number;
  username?: string;
  password?: string;
  clientCertBase64?: string;
  clientCertPassword?: string;
  caCertBase64?: string;
  trustAllServerCerts?: boolean;
  timeoutMs?: number;
}

function buildSocks5Greeting(includeUserPass: boolean): Buffer {
  return includeUserPass
    ? Buffer.from([0x05, 0x02, 0x00, 0x02])
    : Buffer.from([0x05, 0x01, 0x00]);
}

function buildSocks5UserPass(username: string, password: string): Buffer {
  const userBuf = Buffer.from(username, 'utf8').subarray(0, 255);
  const passBuf = Buffer.from(password, 'utf8').subarray(0, 255);
  return Buffer.concat([
    Buffer.from([0x01, userBuf.length]),
    userBuf,
    Buffer.from([passBuf.length]),
    passBuf,
  ]);
}

function testSocks5Handshake(
  host: string,
  port: number,
  username: string,
  password: string,
  timeoutMs: number
): Promise<{ latencyMs: number }> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const hasCreds = username.trim().length > 0;
    const socket = net.createConnection({ host, port });
    let stage: 'greeting' | 'auth' = 'greeting';
    let buffer = Buffer.alloc(0);
    let settled = false;

    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve({ latencyMs: Math.max(1, Date.now() - start) });
    };

    socket.setTimeout(timeoutMs, () => {
      finish(new Error('SOCKS5 握手超时'));
    });

    socket.on('error', (err) => {
      finish(new Error(err.message || '无法到达 SOCKS5 服务端'));
    });

    socket.on('connect', () => {
      socket.setNoDelay(true);
      socket.write(buildSocks5Greeting(hasCreds));
    });

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (stage === 'greeting' && buffer.length >= 2) {
        const ver = buffer[0];
        const method = buffer[1];
        buffer = buffer.subarray(2);

        if (ver !== 0x05) {
          finish(new Error(`服务端返回非 SOCKS5 协议响应 (ver=${ver})`));
          return;
        }
        if (method === 0x00) {
          finish();
          return;
        }
        if (method === 0x02) {
          if (!hasCreds) {
            finish(new Error('服务端要求用户名/密码认证'));
            return;
          }
          stage = 'auth';
          socket.write(buildSocks5UserPass(username, password));
          return;
        }
        if (method === 0xff) {
          finish(new Error('SOCKS5 服务端拒绝当前认证方式'));
          return;
        }
        finish(new Error(`不支持的 SOCKS5 认证方式: ${method}`));
      } else if (stage === 'auth' && buffer.length >= 2) {
        const authVer = buffer[0];
        const authStatus = buffer[1];
        if (authVer !== 0x01 || authStatus !== 0x00) {
          finish(new Error('SOCKS5 账号或密码认证失败'));
        } else {
          finish();
        }
      }
    });
  });
}

function testHttpConnectHandshake(
  host: string,
  port: number,
  username: string,
  password: string,
  timeoutMs: number
): Promise<{ latencyMs: number }> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const socket = net.createConnection({ host, port });
    let responseText = '';
    let settled = false;

    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve({ latencyMs: Math.max(1, Date.now() - start) });
    };

    socket.setTimeout(timeoutMs, () => {
      finish(new Error('HTTP 代理握手超时'));
    });

    socket.on('error', (err) => {
      finish(new Error(err.message || '无法到达 HTTP 代理服务端'));
    });

    socket.on('connect', () => {
      socket.setNoDelay(true);
      const lines = [`OPTIONS * HTTP/1.1`, `Host: ${host}:${port}`];
      if (username.trim().length > 0) {
        const token = Buffer.from(`${username}:${password}`, 'utf8').toString('base64');
        lines.push(`Proxy-Authorization: Basic ${token}`);
      }
      lines.push('Connection: close', '', '');
      socket.write(lines.join('\r\n'), 'latin1');

      // Mirror Android HttpConnectTunnelClient: wait up to 1500ms for HTTP 407 or accept connection
      setTimeout(() => {
        if (!settled) finish();
      }, 1500);
    });

    socket.on('data', (chunk) => {
      responseText += chunk.toString('latin1');
      if (responseText.includes('\r\n\r\n') || responseText.includes('\n\n')) {
        const firstLine = responseText.split(/\r?\n/)[0] ?? '';
        const parts = firstLine.trim().split(' ');
        const statusCode = parts.length >= 2 ? Number(parts[1]) : -1;
        if (statusCode === 407) {
          finish(new Error('HTTP 代理认证失败 (407 Proxy Authentication Required)'));
        } else {
          finish();
        }
      }
    });
  });
}

function testMtlsHandshake(
  host: string,
  port: number,
  clientCertBase64: string | undefined,
  clientCertPassword: string,
  caCertBase64: string | undefined,
  trustAllServerCerts: boolean,
  timeoutMs: number
): Promise<{ latencyMs: number; tlsProtocol?: string | null }> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    if (!clientCertBase64) {
      reject(new Error('请先导入客户端证书 (.p12 / .pfx / .bks)'));
      return;
    }

    const pfxBuf = Buffer.from(clientCertBase64, 'base64');
    const options: tls.ConnectionOptions = {
      host,
      port,
      pfx: pfxBuf,
      passphrase: clientCertPassword,
      rejectUnauthorized: !trustAllServerCerts,
      servername: net.isIP(host) ? undefined : host,
    };

    if (caCertBase64 && !trustAllServerCerts) {
      options.ca = Buffer.from(caCertBase64, 'base64');
    }

    let settled = false;
    let tlsSocket: tls.TLSSocket;

    const finish = (err?: Error, tlsProto?: string | null) => {
      if (settled) return;
      settled = true;
      if (tlsSocket) tlsSocket.destroy();
      if (err) reject(err);
      else resolve({ latencyMs: Math.max(1, Date.now() - start), tlsProtocol: tlsProto });
    };

    try {
      tlsSocket = tls.connect(options, () => {
        const tlsProto = tlsSocket.getProtocol();
        const heartbeat = Buffer.from(encodeFrame({ type: FrameType.HEARTBEAT }));
        tlsSocket.write(heartbeat);
        // Brief probe read window (450ms): server should not immediately close or alert
        setTimeout(() => {
          finish(undefined, tlsProto);
        }, 450);
      });
    } catch (err) {
      reject(err instanceof Error ? err : new Error('加载客户端证书失败'));
      return;
    }

    tlsSocket.setTimeout(timeoutMs, () => {
      finish(new Error('mTLS 握手超时'));
    });

    tlsSocket.on('error', (err) => {
      finish(new Error(err.message || 'mTLS 握手失败'));
    });

    tlsSocket.on('end', () => {
      finish(new Error('服务端在心跳后主动断开连接（请检查客户端证书信任或解码日志）'));
    });
  });
}

async function probeTargetReachability(target: string, port: number): Promise<{
  reachable: boolean;
  resolvedIp: string;
  detail: string;
}> {
  let resolvedIp = target;
  if (!net.isIP(target)) {
    try {
      const lookup = await dns.lookup(target, { family: 4 });
      resolvedIp = lookup.address;
    } catch {
      return { reachable: false, resolvedIp: target, detail: '本地 DNS 解析失败' };
    }
  }

  return new Promise((resolve) => {
    const socket = net.createConnection({ host: resolvedIp, port });
    let settled = false;
    const finish = (reachable: boolean, detail: string) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ reachable, resolvedIp, detail });
    };

    socket.setTimeout(2200, () => {
      finish(false, '本地连接或响应超时');
    });

    socket.on('error', (err) => {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ECONNREFUSED') finish(false, '本地端口拒绝连接');
      else if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') finish(false, '本地网络/网关不可达');
      else finish(false, `本地不可达 (${err.message})`);
    });

    socket.on('connect', () => {
      if (LocalProbeEvaluator.isHttpPort(port)) {
        socket.write(LocalProbeEvaluator.buildHeadProbeRequest(target), 'latin1');
      } else {
        finish(true, LocalProbeEvaluator.isHttpsPort(port) ? 'HTTPS 端口可达' : '端口可达');
      }
    });

    socket.on('data', (chunk) => {
      const text = chunk.toString('latin1');
      const statusLine = text.split(/\r?\n/).find((l) => l.trim().length > 0);
      const code = LocalProbeEvaluator.parseHttpStatusCode(statusLine);
      if (code === null) {
        finish(false, '本地 HTTP 响应无效或被重置');
        return;
      }
      if (LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(code)) {
        finish(false, `本地返回 HTTP ${code}`);
        return;
      }
      const locLine = text
        .split(/\r?\n/)
        .find((l) => l.toLowerCase().startsWith('location:'));
      const loc = locLine ? locLine.slice(locLine.indexOf(':') + 1).trim() : null;
      if (LocalProbeEvaluator.isLoopbackHijackRedirect(code, loc)) {
        finish(false, `本地 HTTP 重定向劫持 (${code})`);
        return;
      }
      finish(true, `HTTP ${code}`);
    });
  });
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '25mb' }));

  app.post('/api/handshake', async (req, res) => {
    const body = (req.body ?? {}) as HandshakeBody;
    const host = String(body.host ?? '').trim();
    const port = Number(body.port);
    const protocol = String(body.protocol ?? 'MTLS_MUX');
    const timeoutMs = Math.min(10000, Math.max(1000, Number(body.timeoutMs ?? 5000)));

    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      res.status(400).json({ ok: false, error: '服务端地址或端口无效' });
      return;
    }

    try {
      if (protocol === 'SOCKS5') {
        const result = await testSocks5Handshake(
          host,
          port,
          String(body.username ?? ''),
          String(body.password ?? ''),
          timeoutMs
        );
        res.json({ ok: true, latencyMs: result.latencyMs });
      } else if (protocol === 'HTTP_CONNECT') {
        const result = await testHttpConnectHandshake(
          host,
          port,
          String(body.username ?? ''),
          String(body.password ?? ''),
          timeoutMs
        );
        res.json({ ok: true, latencyMs: result.latencyMs });
      } else {
        const result = await testMtlsHandshake(
          host,
          port,
          body.clientCertBase64,
          String(body.clientCertPassword ?? ''),
          body.caCertBase64,
          Boolean(body.trustAllServerCerts),
          timeoutMs
        );
        res.json({
          ok: true,
          latencyMs: result.latencyMs,
          tlsProtocol: result.tlsProtocol ?? undefined,
        });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : '无法到达服务端';
      res.json({ ok: false, error: message });
    }
  });

  app.post('/api/probe-target', async (req, res) => {
    const target = String(req.body?.target ?? '').trim();
    const port = Number(req.body?.port ?? 443);
    if (!target || !Number.isInteger(port) || port < 1 || port > 65535) {
      res.status(400).json({ ok: false, error: '无效的目标地址或端口' });
      return;
    }
    const result = await probeTargetReachability(target, port);
    res.json({ ok: true, ...result });
  });

  app.post('/api/tunnel/start', async (req, res) => {
    const body = (req.body ?? {}) as {
      profile?: ProxyServerProfile;
      settings?: ProxySettings;
      rules?: RoutingRule[];
    };
    if (!body.profile || !body.settings) {
      res.status(400).json({ ok: false, error: '缺少服务端节点或代理配置参数' });
      return;
    }
    const result = await pcProxyEngine.start(
      body.profile,
      body.settings,
      Array.isArray(body.rules) ? body.rules : []
    );
    res.json(result);
  });

  app.post('/api/tunnel/stop', async (_req, res) => {
    await pcProxyEngine.stop(false);
    res.json({ ok: true });
  });

  app.get('/api/tunnel/status', (_req, res) => {
    const snapshot = pcProxyEngine.getStatusSnapshot();
    const autoRuleUpdates = pcProxyEngine.consumeAutoRuleUpdates();
    res.json({
      ok: true,
      traffic: snapshot.traffic,
      logs: snapshot.logs,
      routeRecords: snapshot.routeRecords,
      localProxyEndpoint: snapshot.localProxyEndpoint,
      autoRuleUpdates,
    });
  });

  app.post('/api/tunnel/config', (req, res) => {
    const body = (req.body ?? {}) as {
      settings?: ProxySettings;
      rules?: RoutingRule[];
    };
    if (!body.settings) {
      res.status(400).json({ ok: false, error: '缺少代理配置参数' });
      return;
    }
    pcProxyEngine.updateConfig(body.settings, Array.isArray(body.rules) ? body.rules : []);
    res.json({ ok: true });
  });

  app.post('/api/tunnel/clear-probes', (_req, res) => {
    pcProxyEngine.clearProbeCache();
    res.json({ ok: true });
  });

  app.post('/api/tunnel/clear-logs', (_req, res) => {
    pcProxyEngine.clearLogs();
    res.json({ ok: true });
  });

  app.get('/api/config', async (_req, res) => {
    try {
      const result = await pcConfigStore.readConfig();
      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : '读取持久化配置失败',
      });
    }
  });

  app.put('/api/config', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Partial<PersistedNetRelayConfig>;
      await pcConfigStore.writeConfig(body);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : '写入持久化配置失败',
      });
    }
  });

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'netrelay-pc-daemon' });
  });

  if (process.env.NODE_ENV === 'production') {
    const distPath = path.resolve(__dirname, '..', 'dist');
    const resolvedDist = path.basename(__dirname) === 'dist-server' ? distPath : path.resolve(__dirname, 'dist');
    app.use(express.static(resolvedDist));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(resolvedDist, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const server = app.listen(PORT, HOST, () => {
    console.log(`NetRelay server listening on http://${HOST}:${PORT}`);
  });

  const shutdown = async () => {
    await pcProxyEngine.stop(true).catch(() => {});
    server.close(() => {
      process.exit(0);
    });
  };
  process.on('SIGINT', () => {
    void shutdown();
  });
  process.on('SIGTERM', () => {
    void shutdown();
  });
}

startServer();
