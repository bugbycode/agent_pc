if (!process.env.UV_THREADPOOL_SIZE) {
  process.env.UV_THREADPOOL_SIZE = '32';
}
import express from 'express';
import net from 'node:net';
import dns from 'node:dns/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LocalProbeEvaluator } from './src/proxy/routingEngine.js';
import { pcProxyEngine } from './src/pc/pcProxyEngine.js';
import { pcConfigStore, type PersistedNetRelayConfig } from './src/pc/pcConfigStore.js';
import { pcTunnelManager } from './src/pc/pcTunnelManager.js';
import {
  testHttpConnectHandshake,
  testMtlsHandshake,
  testSocks5Handshake,
} from './src/pc/tunnelHandshake.js';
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
  await pcTunnelManager.initialize({
    onLog: (level, tag, message) => pcProxyEngine.appendExternalLog(level, tag, message),
  });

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
      tunnels: snapshot.tunnels,
      logs: snapshot.logs,
      routeRecords: snapshot.routeRecords,
      localProxyEndpoint: snapshot.localProxyEndpoint,
      autoRuleUpdates,
    });
  });

  app.post('/api/tunnel/reconnect', (req, res) => {
    const serverId = String(req.body?.serverId ?? '').trim();
    if (!serverId) {
      res.status(400).json({ ok: false, error: '缺少节点 ID' });
      return;
    }
    const ok = pcTunnelManager.forceReconnect(serverId);
    res.json(ok ? { ok: true } : { ok: false, error: '未找到指定服务端节点' });
  });

  app.post('/api/tunnel/ensure-alive', (_req, res) => {
    pcTunnelManager.ensureAliveOnForeground();
    res.json({ ok: true });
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
      if (result.exists && Array.isArray(result.config.servers)) {
        pcTunnelManager.syncServersSnapshot(result.config.servers);
      }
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
      if (Array.isArray(body.servers)) {
        pcTunnelManager.syncServersSnapshot(body.servers);
      }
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
    pcTunnelManager.shutdownAll();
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
