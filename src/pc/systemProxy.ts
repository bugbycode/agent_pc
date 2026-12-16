import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export interface SystemProxyResult {
  applied: boolean;
  detail: string;
}

export async function enableOsSystemProxy(
  host: string,
  port: number,
  bypassLan: boolean
): Promise<SystemProxyResult> {
  const platform = process.platform;
  try {
    if (platform === 'win32') {
      const regKey = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
      await execFileAsync('reg', ['add', regKey, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f']);
      await execFileAsync('reg', ['add', regKey, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', `${host}:${port}`, '/f']);
      const overrideValue = bypassLan
        ? '<local>;localhost;127.*;10.*;172.16.*;192.168.*'
        : '<local>;localhost;127.*';
      await execFileAsync('reg', [
        'add',
        regKey,
        '/v',
        'ProxyOverride',
        '/t',
        'REG_SZ',
        '/d',
        overrideValue,
        '/f',
      ]);
      return { applied: true, detail: `已设置 Windows 系统代理 (${host}:${port})` };
    }

    if (platform === 'darwin') {
      const { stdout } = await execFileAsync('networksetup', ['-listallnetworkservices']);
      const services = stdout
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.startsWith('An asterisk') && !line.startsWith('*'));

      const bypassDomains = bypassLan
        ? ['localhost', '127.0.0.1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']
        : ['localhost', '127.0.0.1'];

      for (const service of services) {
        await execFileAsync('networksetup', ['-setwebproxy', service, host, String(port)]).catch(() => {});
        await execFileAsync('networksetup', ['-setsecurewebproxy', service, host, String(port)]).catch(() => {});
        await execFileAsync('networksetup', ['-setsocksfirewallproxy', service, host, String(port)]).catch(() => {});
        await execFileAsync('networksetup', ['-setwebproxystate', service, 'on']).catch(() => {});
        await execFileAsync('networksetup', ['-setsecurewebproxystate', service, 'on']).catch(() => {});
        await execFileAsync('networksetup', ['-setsocksfirewallproxystate', service, 'on']).catch(() => {});
        await execFileAsync('networksetup', ['-setproxybypassdomains', service, ...bypassDomains]).catch(
          () => {}
        );
      }
      return { applied: true, detail: `已设置 macOS 系统代理 (${host}:${port})` };
    }

    if (platform === 'linux') {
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy', 'mode', 'manual']);
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy.http', 'host', host]);
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy.http', 'port', String(port)]);
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy.https', 'host', host]);
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy.https', 'port', String(port)]);
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy.socks', 'host', host]);
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy.socks', 'port', String(port)]);
      return { applied: true, detail: `已设置 Linux GNOME 系统代理 (${host}:${port})` };
    }

    return { applied: false, detail: `当前系统 (${platform}) 需手动配置代理 ${host}:${port}` };
  } catch {
    return {
      applied: false,
      detail: `本地代理监听已就绪 (${host}:${port})，无桌面系统代理服务时请手动配置 HTTP/SOCKS5 代理`,
    };
  }
}

export async function disableOsSystemProxy(): Promise<void> {
  const platform = process.platform;
  try {
    if (platform === 'win32') {
      const regKey = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
      await execFileAsync('reg', ['add', regKey, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '0', '/f']).catch(
        () => {}
      );
      return;
    }

    if (platform === 'darwin') {
      const { stdout } = await execFileAsync('networksetup', ['-listallnetworkservices']);
      const services = stdout
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.startsWith('An asterisk') && !line.startsWith('*'));
      for (const service of services) {
        await execFileAsync('networksetup', ['-setwebproxystate', service, 'off']).catch(() => {});
        await execFileAsync('networksetup', ['-setsecurewebproxystate', service, 'off']).catch(() => {});
        await execFileAsync('networksetup', ['-setsocksfirewallproxystate', service, 'off']).catch(() => {});
      }
      return;
    }

    if (platform === 'linux') {
      await execFileAsync('gsettings', ['set', 'org.gnome.system.proxy', 'mode', 'none']).catch(() => {});
    }
  } catch {
    // Ignore cleanup errors on headless/container environments
  }
}
