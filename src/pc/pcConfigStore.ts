import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_PROXY_SETTINGS,
  DefaultRoutingMode,
  ProxyServerProfile,
  ProxySettings,
  RoutingRule,
} from '../model/proxyModels.js';

export interface PersistedNetRelayConfig {
  servers: ProxyServerProfile[];
  activeServerId: string | null;
  settings: ProxySettings;
  routingRules: RoutingRule[];
}

function resolveConfigDir(): string {
  const customDir = process.env.NETRELAY_DATA_DIR?.trim();
  if (customDir) return customDir;
  return path.join(os.homedir(), '.netrelay');
}

function normalizeSettings(raw: Partial<ProxySettings> | undefined): ProxySettings {
  const mtuRaw = typeof raw?.mtu === 'number' ? raw.mtu : DEFAULT_PROXY_SETTINGS.mtu;
  const mode = Object.values(DefaultRoutingMode).includes(
    raw?.defaultRoutingMode as DefaultRoutingMode
  )
    ? (raw?.defaultRoutingMode as DefaultRoutingMode)
    : DEFAULT_PROXY_SETTINGS.defaultRoutingMode;

  return {
    autoConnectOnLaunch:
      typeof raw?.autoConnectOnLaunch === 'boolean'
        ? raw.autoConnectOnLaunch
        : DEFAULT_PROXY_SETTINGS.autoConnectOnLaunch,
    autoStartOnBoot:
      typeof raw?.autoStartOnBoot === 'boolean'
        ? raw.autoStartOnBoot
        : DEFAULT_PROXY_SETTINGS.autoStartOnBoot,
    bypassLan:
      typeof raw?.bypassLan === 'boolean' ? raw.bypassLan : DEFAULT_PROXY_SETTINGS.bypassLan,
    mtu: Math.min(1500, Math.max(1280, mtuRaw)),
    defaultRoutingMode: mode,
  };
}

class PcConfigStore {
  private writeQueue: Promise<void> = Promise.resolve();

  getConfigFilePath(): string {
    return path.join(resolveConfigDir(), 'netrelay-config.json');
  }

  async readConfig(): Promise<{ exists: boolean; config: PersistedNetRelayConfig }> {
    const filePath = this.getConfigFilePath();
    try {
      const rawText = await fs.readFile(filePath, 'utf8');
      const parsed = JSON.parse(rawText) as Partial<PersistedNetRelayConfig>;
      return {
        exists: true,
        config: {
          servers: Array.isArray(parsed.servers) ? parsed.servers : [],
          activeServerId: typeof parsed.activeServerId === 'string' ? parsed.activeServerId : null,
          settings: normalizeSettings(parsed.settings),
          routingRules: Array.isArray(parsed.routingRules) ? parsed.routingRules : [],
        },
      };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === 'ENOENT') {
        return {
          exists: false,
          config: {
            servers: [],
            activeServerId: null,
            settings: { ...DEFAULT_PROXY_SETTINGS },
            routingRules: [],
          },
        };
      }
      return {
        exists: false,
        config: {
          servers: [],
          activeServerId: null,
          settings: { ...DEFAULT_PROXY_SETTINGS },
          routingRules: [],
        },
      };
    }
  }

  writeConfig(next: Partial<PersistedNetRelayConfig>): Promise<void> {
    const payload: PersistedNetRelayConfig = {
      servers: Array.isArray(next.servers) ? next.servers : [],
      activeServerId: typeof next.activeServerId === 'string' && next.activeServerId ? next.activeServerId : null,
      settings: normalizeSettings(next.settings),
      routingRules: Array.isArray(next.routingRules) ? next.routingRules : [],
    };

    const run = async () => {
      const filePath = this.getConfigFilePath();
      const dir = path.dirname(filePath);
      await fs.mkdir(dir, { recursive: true });
      const tmpPath = `${filePath}.tmp`;
      await fs.writeFile(tmpPath, JSON.stringify(payload, null, 2), 'utf8');
      await fs.rename(tmpPath, filePath);
    };

    this.writeQueue = this.writeQueue.then(run, run);
    return this.writeQueue;
  }
}

export const pcConfigStore = new PcConfigStore();
