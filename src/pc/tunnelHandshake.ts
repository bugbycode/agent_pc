import net from 'node:net';
import tls from 'node:tls';
import { encodeFrame, FrameType } from '../proxy/bugByCodeCodec.js';
import { ProxyProtocol, ProxyServerProfile } from '../model/proxyModels.js';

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

export function testSocks5Handshake(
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

export function testHttpConnectHandshake(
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

export function testMtlsHandshake(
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
    if (pfxBuf.length >= 4) {
      const bksVersion = pfxBuf.readUInt32BE(0);
      if ((bksVersion === 1 || bksVersion === 2) && pfxBuf[0] !== 0x30) {
        reject(
          new Error(
            'PC 桌面端基于 OpenSSL，不支持直接加载 Android .bks 证书，请在节点配置中改用 PKCS12 (.p12 / .pfx) 客户端证书'
          )
        );
        return;
      }
    }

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

export async function testProfileHandshake(
  profile: ProxyServerProfile,
  timeoutMs = 5000
): Promise<{ latencyMs: number; tlsProtocol?: string | null }> {
  if (profile.protocol === ProxyProtocol.SOCKS5) {
    return testSocks5Handshake(
      profile.host.trim(),
      profile.port,
      profile.username,
      profile.password,
      timeoutMs
    );
  }
  if (profile.protocol === ProxyProtocol.HTTP_CONNECT) {
    return testHttpConnectHandshake(
      profile.host.trim(),
      profile.port,
      profile.username,
      profile.password,
      timeoutMs
    );
  }
  return testMtlsHandshake(
    profile.host.trim(),
    profile.port,
    profile.clientCertBase64,
    profile.clientCertPassword,
    profile.caCertBase64,
    profile.trustAllServerCerts,
    timeoutMs
  );
}
