import {
  DEFAULT_PROXY_SETTINGS,
  DefaultRoutingMode,
  PROXY_PROTOCOL_META,
  ProxyProtocol,
  ProxyServerProfile,
  ProxySettings,
  RoutingRule,
  RoutingRuleAction,
} from '../model/proxyModels';
import { RoutingRuleMatcher } from '../proxy/routingEngine';

const STORAGE_KEYS = {
  SERVERS_JSON: 'netrelay_servers_json',
  ACTIVE_SERVER_ID: 'netrelay_active_server_id',
  SETTINGS_JSON: 'netrelay_settings_json',
  ROUTING_RULES_JSON: 'netrelay_routing_rules_json',
} as const;

const MAX_AUTO_DETECTED_RULES = 300;

function generateId(): string {
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `nr-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export class ProxyConfigRepository {
  private syncQueue: Promise<void> = Promise.resolve();

  private persistToServer(): void {
    if (typeof fetch !== 'function') return;
    const snapshot = {
      servers: this.getServers(),
      activeServerId: this.getActiveServerId(),
      settings: this.getSettings(),
      routingRules: this.getRoutingRules(),
    };

    const send = async () => {
      try {
        await fetch('/api/config', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(snapshot),
        });
      } catch {
        // Ignore transient server sync errors when offline
      }
    };

    this.syncQueue = this.syncQueue.then(send, send);
  }

  async hydrateFromServer(): Promise<{ hydrated: boolean }> {
    if (typeof fetch !== 'function') return { hydrated: false };
    try {
      const res = await fetch('/api/config');
      if (!res.ok) return { hydrated: false };
      const data = (await res.json()) as {
        ok?: boolean;
        exists?: boolean;
        config?: {
          servers?: unknown[];
          activeServerId?: string | null;
          settings?: Partial<ProxySettings>;
          routingRules?: unknown[];
        };
      };
      if (!data.ok || !data.config) return { hydrated: false };

      if (data.exists) {
        const servers = ProxyConfigRepository.decodeServers(
          JSON.stringify(data.config.servers ?? [])
        );
        const rules = ProxyConfigRepository.decodeRoutingRules(
          JSON.stringify(data.config.routingRules ?? [])
        );
        const rawSettings = data.config.settings ?? {};
        const mtuRaw =
          typeof rawSettings.mtu === 'number' ? rawSettings.mtu : DEFAULT_PROXY_SETTINGS.mtu;
        const mode = Object.values(DefaultRoutingMode).includes(
          rawSettings.defaultRoutingMode as DefaultRoutingMode
        )
          ? (rawSettings.defaultRoutingMode as DefaultRoutingMode)
          : DEFAULT_PROXY_SETTINGS.defaultRoutingMode;
        const normalizedSettings: ProxySettings = {
          autoConnectOnLaunch:
            typeof rawSettings.autoConnectOnLaunch === 'boolean'
              ? rawSettings.autoConnectOnLaunch
              : DEFAULT_PROXY_SETTINGS.autoConnectOnLaunch,
          autoStartOnBoot:
            typeof rawSettings.autoStartOnBoot === 'boolean'
              ? rawSettings.autoStartOnBoot
              : DEFAULT_PROXY_SETTINGS.autoStartOnBoot,
          bypassLan:
            typeof rawSettings.bypassLan === 'boolean'
              ? rawSettings.bypassLan
              : DEFAULT_PROXY_SETTINGS.bypassLan,
          mtu: Math.min(1500, Math.max(1280, mtuRaw)),
          defaultRoutingMode: mode,
        };

        const activeId =
          typeof data.config.activeServerId === 'string' &&
          servers.some((s) => s.id === data.config?.activeServerId)
            ? data.config.activeServerId
            : (servers[0]?.id ?? '');

        localStorage.setItem(STORAGE_KEYS.SERVERS_JSON, JSON.stringify(servers));
        localStorage.setItem(STORAGE_KEYS.ACTIVE_SERVER_ID, activeId);
        localStorage.setItem(STORAGE_KEYS.SETTINGS_JSON, JSON.stringify(normalizedSettings));
        localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(rules));
        return { hydrated: true };
      }

      const hasLocalData =
        Boolean(localStorage.getItem(STORAGE_KEYS.SERVERS_JSON)) ||
        Boolean(localStorage.getItem(STORAGE_KEYS.ROUTING_RULES_JSON)) ||
        Boolean(localStorage.getItem(STORAGE_KEYS.SETTINGS_JSON));
      if (hasLocalData) {
        this.persistToServer();
      }
      return { hydrated: false };
    } catch {
      return { hydrated: false };
    }
  }

  getServers(): ProxyServerProfile[] {
    try {
      return ProxyConfigRepository.decodeServers(localStorage.getItem(STORAGE_KEYS.SERVERS_JSON));
    } catch {
      return [];
    }
  }

  getActiveServerId(): string | null {
    const list = this.getServers();
    const storedId = localStorage.getItem(STORAGE_KEYS.ACTIVE_SERVER_ID);
    if (storedId && list.some((s) => s.id === storedId)) {
      return storedId;
    }
    return list[0]?.id ?? null;
  }

  getActiveServer(): ProxyServerProfile | null {
    const list = this.getServers();
    const activeId = this.getActiveServerId();
    return list.find((s) => s.id === activeId) ?? list[0] ?? null;
  }

  getSettings(): ProxySettings {
    try {
      const raw = localStorage.getItem(STORAGE_KEYS.SETTINGS_JSON);
      if (!raw) return { ...DEFAULT_PROXY_SETTINGS };
      const parsed = JSON.parse(raw) as Partial<ProxySettings>;
      const mtuRaw = typeof parsed.mtu === 'number' ? parsed.mtu : 1500;
      const mode = Object.values(DefaultRoutingMode).includes(
        parsed.defaultRoutingMode as DefaultRoutingMode
      )
        ? (parsed.defaultRoutingMode as DefaultRoutingMode)
        : DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST;

      return {
        autoConnectOnLaunch:
          typeof parsed.autoConnectOnLaunch === 'boolean' ? parsed.autoConnectOnLaunch : true,
        autoStartOnBoot:
          typeof parsed.autoStartOnBoot === 'boolean' ? parsed.autoStartOnBoot : false,
        bypassLan: typeof parsed.bypassLan === 'boolean' ? parsed.bypassLan : false,
        mtu: Math.min(1500, Math.max(1280, mtuRaw)),
        defaultRoutingMode: mode,
      };
    } catch {
      return { ...DEFAULT_PROXY_SETTINGS };
    }
  }

  getRoutingRules(): RoutingRule[] {
    try {
      return ProxyConfigRepository.decodeRoutingRules(
        localStorage.getItem(STORAGE_KEYS.ROUTING_RULES_JSON)
      );
    } catch {
      return [];
    }
  }

  async importCertificateFile(
    file: File,
    prefix: 'client' | 'ca'
  ): Promise<{ path: string; displayName: string; base64Data: string }> {
    const displayName = file.name || 'certificate';
    const ext = displayName.includes('.') ? displayName.split('.').pop()?.toLowerCase() ?? '' : '';

    if (ext === 'jks' || ext === 'keystore') {
      throw new Error(
        `浏览器/客户端不直接支持 JKS 格式，请在电脑使用 keytool 转为 PKCS12 (.p12)：\n` +
          `keytool -importkeystore -srckeystore ${displayName} -destkeystore client.p12 -deststoretype PKCS12`
      );
    }

    const buffer = await file.arrayBuffer();
    if (buffer.byteLength === 0) {
      throw new Error('所选证书文件为空');
    }

    if (prefix === 'client' && buffer.byteLength >= 4) {
      const header = new Uint8Array(buffer, 0, 4);
      const isJksMagic =
        header[0] === 0xfe && header[1] === 0xed && header[2] === 0xfe && header[3] === 0xed;
      if (isJksMagic) {
        throw new Error(
          `检测到 ${displayName} 是 Java JKS 格式，不支持直接读取，请用 convert_keystore_to_p12.bat 转为 .p12 后再导入`
        );
      }

      const isPkcs12 = header[0] === 0x30;
      const bksVersion =
        ((header[0] & 0xff) << 24) |
        ((header[1] & 0xff) << 16) |
        ((header[2] & 0xff) << 8) |
        (header[3] & 0xff);
      const isBks = bksVersion === 1 || bksVersion === 2;
      if (!isPkcs12 && !isBks) {
        const hex = Array.from(header)
          .map((b) => (b & 0xff).toString(16).padStart(2, '0').toUpperCase())
          .join('');
        throw new Error(
          `不支持的证书格式 (${displayName}, 文件头=${hex})，请导入 .p12 / .pfx 或 .bks 证书`
        );
      }
    }

    const base64Data = arrayBufferToBase64(buffer);
    const virtualPath = `certs/${prefix}_${generateId()}${ext ? `.${ext}` : ''}`;
    return { path: virtualPath, displayName, base64Data };
  }

  saveServer(profile: ProxyServerProfile, setAsActive = true): ProxyServerProfile[] {
    const current = [...this.getServers()];
    const normalized: ProxyServerProfile = profile.id.trim()
      ? profile
      : { ...profile, id: generateId() };
    const idx = current.findIndex((s) => s.id === normalized.id);
    if (idx >= 0) {
      current[idx] = normalized;
    } else {
      current.unshift(normalized);
    }
    localStorage.setItem(STORAGE_KEYS.SERVERS_JSON, JSON.stringify(current));
    if (setAsActive || !localStorage.getItem(STORAGE_KEYS.ACTIVE_SERVER_ID)) {
      localStorage.setItem(STORAGE_KEYS.ACTIVE_SERVER_ID, normalized.id);
    }
    this.persistToServer();
    return current;
  }

  deleteServer(serverId: string): ProxyServerProfile[] {
    const updated = this.getServers().filter((s) => s.id !== serverId);
    localStorage.setItem(STORAGE_KEYS.SERVERS_JSON, JSON.stringify(updated));
    if (localStorage.getItem(STORAGE_KEYS.ACTIVE_SERVER_ID) === serverId) {
      localStorage.setItem(STORAGE_KEYS.ACTIVE_SERVER_ID, updated[0]?.id ?? '');
    }
    this.persistToServer();
    return updated;
  }

  setActiveServer(serverId: string) {
    localStorage.setItem(STORAGE_KEYS.ACTIVE_SERVER_ID, serverId);
    this.persistToServer();
  }

  updateServerLatency(serverId: string, latencyMs: number | null): ProxyServerProfile[] {
    const updated = this.getServers().map((s) => (s.id === serverId ? { ...s, latencyMs } : s));
    localStorage.setItem(STORAGE_KEYS.SERVERS_JSON, JSON.stringify(updated));
    this.persistToServer();
    return updated;
  }

  saveRoutingRule(rule: RoutingRule): RoutingRule[] {
    const updated = ProxyConfigRepository.applyManualRoutingRule(
      this.getRoutingRules(),
      rule,
      Date.now()
    );
    localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(updated));
    this.persistToServer();
    return updated;
  }

  deleteRoutingRule(ruleId: string): RoutingRule[] {
    const updated = this.getRoutingRules().filter((r) => r.id !== ruleId);
    localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(updated));
    this.persistToServer();
    return updated;
  }

  toggleRoutingRuleEnabled(ruleId: string, enabled: boolean): RoutingRule[] {
    const updated = this.getRoutingRules().map((r) =>
      r.id === ruleId ? { ...r, enabled } : r
    );
    const toggled = updated.find((r) => r.id === ruleId);
    const finalRules =
      toggled && toggled.enabled && toggled.action === RoutingRuleAction.PROXY
        ? ProxyConfigRepository.promoteSameDomainAutoRules(updated, toggled.pattern)
        : updated;
    localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(finalRules));
    this.persistToServer();
    return finalRules;
  }

  saveAutoDetectedRule(pattern: string, action: RoutingRuleAction, note: string): RoutingRule[] {
    const cleanPattern = RoutingRuleMatcher.normalizePattern(pattern);
    if (!cleanPattern) return this.getRoutingRules();
    const current = this.getRoutingRules();
    const updated = ProxyConfigRepository.applyAutoDetectedRule(
      current,
      cleanPattern,
      action,
      note,
      Date.now()
    );
    localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(updated));
    this.persistToServer();
    return updated;
  }

  resetAutoDetectedRulesToAuto(): RoutingRule[] {
    const updated = ProxyConfigRepository.resetAutoRulesForReprobe(
      this.getRoutingRules(),
      Date.now()
    );
    localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(updated));
    this.persistToServer();
    return updated;
  }

  clearAutoDetectedRules(): RoutingRule[] {
    const updated = ProxyConfigRepository.removeAutoRulesKeepingForced(this.getRoutingRules());
    localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(updated));
    this.persistToServer();
    return updated;
  }

  clearForcedProxyRules(): { rules: RoutingRule[]; removedCount: number } {
    const current = this.getRoutingRules();
    const updated = ProxyConfigRepository.removeForcedProxyRules(current);
    const removedCount = current.length - updated.length;
    if (removedCount > 0) {
      localStorage.setItem(STORAGE_KEYS.ROUTING_RULES_JSON, JSON.stringify(updated));
      this.persistToServer();
    }
    return { rules: updated, removedCount };
  }

  updateSettings(transform: (prev: ProxySettings) => ProxySettings): ProxySettings {
    const current = this.getSettings();
    const next = transform(current);
    const clamped: ProxySettings = {
      ...next,
      mtu: Math.min(1500, Math.max(1280, next.mtu)),
    };
    localStorage.setItem(STORAGE_KEYS.SETTINGS_JSON, JSON.stringify(clamped));
    this.persistToServer();
    return clamped;
  }

  static decodeServers(rawJson: string | null): ProxyServerProfile[] {
    if (!rawJson || !rawJson.trim()) return [];
    try {
      const arr = JSON.parse(rawJson);
      if (!Array.isArray(arr)) return [];
      return arr.map((obj) => {
        const proto = Object.values(ProxyProtocol).includes(obj.protocol)
          ? (obj.protocol as ProxyProtocol)
          : ProxyProtocol.MTLS_MUX;
        return {
          id: String(obj.id ?? generateId()),
          name: String(obj.name ?? ''),
          protocol: proto,
          host: String(obj.host ?? ''),
          port:
            typeof obj.port === 'number' && obj.port > 0
              ? obj.port
              : PROXY_PROTOCOL_META[proto].defaultPort,
          username: String(obj.username ?? ''),
          password: String(obj.password ?? ''),
          clientCertPath: String(obj.clientCertPath ?? ''),
          clientCertName: String(obj.clientCertName ?? ''),
          clientCertPassword: String(obj.clientCertPassword ?? ''),
          clientCertBase64:
            typeof obj.clientCertBase64 === 'string' ? obj.clientCertBase64 : undefined,
          caCertPath: String(obj.caCertPath ?? ''),
          caCertName: String(obj.caCertName ?? ''),
          caCertBase64: typeof obj.caCertBase64 === 'string' ? obj.caCertBase64 : undefined,
          trustAllServerCerts: Boolean(obj.trustAllServerCerts),
          latencyMs: typeof obj.latencyMs === 'number' ? obj.latencyMs : null,
        };
      });
    } catch {
      return [];
    }
  }

  static decodeRoutingRules(rawJson: string | null): RoutingRule[] {
    if (!rawJson || !rawJson.trim()) return [];
    try {
      const arr = JSON.parse(rawJson);
      if (!Array.isArray(arr)) return [];
      const seenIds = new Set<string>();
      const out: RoutingRule[] = [];
      for (const obj of arr) {
        const pattern = String(obj.pattern ?? '').trim();
        if (!pattern) continue;
        let ruleId = String(obj.id ?? '').trim() || generateId();
        if (seenIds.has(ruleId)) {
          ruleId = generateId();
        }
        seenIds.add(ruleId);
        const action = Object.values(RoutingRuleAction).includes(obj.action)
          ? (obj.action as RoutingRuleAction)
          : RoutingRuleAction.AUTO;
        out.push(
          this.normalizeDecodedRule({
            id: ruleId,
            pattern,
            action,
            enabled: typeof obj.enabled === 'boolean' ? obj.enabled : true,
            note: String(obj.note ?? ''),
            autoDetected: Boolean(obj.autoDetected),
            updatedAtMillis: typeof obj.updatedAtMillis === 'number' ? obj.updatedAtMillis : 0,
          })
        );
      }
      return this.promoteSameDomainAutoRules(out);
    } catch {
      return [];
    }
  }

  static normalizeDecodedRule(rule: RoutingRule): RoutingRule {
    if (rule.action === RoutingRuleAction.PROXY && rule.autoDetected) {
      return { ...rule, autoDetected: false };
    }
    if (
      rule.autoDetected &&
      rule.action === RoutingRuleAction.DIRECT &&
      rule.note.includes('待正式访问验证')
    ) {
      return {
        ...rule,
        action: RoutingRuleAction.AUTO,
        note: '待重新探测验证',
      };
    }
    return rule;
  }

  static applyManualRoutingRule(
    current: RoutingRule[],
    rule: RoutingRule,
    now = Date.now()
  ): RoutingRule[] {
    const updatedList = [...current];
    const normalizedId = rule.id.trim() || generateId();
    const normalizedRule: RoutingRule = { ...rule, id: normalizedId };
    const idx = updatedList.findIndex(
      (r) =>
        r.id === normalizedId ||
        RoutingRuleMatcher.normalizePattern(r.pattern) ===
          RoutingRuleMatcher.normalizePattern(normalizedRule.pattern)
    );
    if (idx >= 0) {
      updatedList[idx] = { ...normalizedRule, id: updatedList[idx].id };
    } else {
      updatedList.unshift(normalizedRule);
    }
    if (normalizedRule.enabled && normalizedRule.action === RoutingRuleAction.PROXY) {
      return this.promoteSameDomainAutoRules(updatedList, normalizedRule.pattern, now);
    }
    return updatedList;
  }

  static applyAutoDetectedRule(
    current: RoutingRule[],
    pattern: string,
    action: RoutingRuleAction,
    note: string,
    now = Date.now()
  ): RoutingRule[] {
    const cleanPattern = RoutingRuleMatcher.normalizePattern(pattern);
    if (!cleanPattern) return current;

    const updatedList = [...current];
    const idx = updatedList.findIndex(
      (r) => RoutingRuleMatcher.normalizePattern(r.pattern) === cleanPattern
    );
    const existing = idx >= 0 ? updatedList[idx] : null;

    if (existing !== null && !existing.autoDetected && existing.action !== RoutingRuleAction.AUTO) {
      return current;
    }
    if (existing === null && action === RoutingRuleAction.AUTO) {
      return current;
    }

    const autoDetectedFlag = action !== RoutingRuleAction.PROXY;
    const newRule: RoutingRule = {
      id: existing?.id ?? generateId(),
      pattern: cleanPattern,
      action,
      enabled: true,
      note,
      autoDetected: autoDetectedFlag,
      updatedAtMillis: now,
    };

    if (idx >= 0) {
      updatedList[idx] = newRule;
    } else {
      updatedList.unshift(newRule);
    }

    const afterPromotion =
      action === RoutingRuleAction.PROXY
        ? this.promoteSameDomainAutoRules(updatedList, cleanPattern, now)
        : updatedList;

    const autoRules = afterPromotion.filter((r) => r.autoDetected);
    if (autoRules.length > MAX_AUTO_DETECTED_RULES) {
      const toRemoveCount = autoRules.length - MAX_AUTO_DETECTED_RULES;
      const oldestIds = new Set(
        [...autoRules]
          .sort((a, b) => a.updatedAtMillis - b.updatedAtMillis)
          .slice(0, toRemoveCount)
          .map((r) => r.id)
      );
      return afterPromotion.filter((r) => !oldestIds.has(r.id));
    }

    return afterPromotion;
  }

  static promoteSameDomainAutoRules(
    current: RoutingRule[],
    sourcePattern: string | null = null,
    now = Date.now()
  ): RoutingRule[] {
    const proxyRoots = new Set<string>();
    if (sourcePattern !== null) {
      const root = RoutingRuleMatcher.extractRootDomainFromPattern(sourcePattern);
      if (!root) return current;
      proxyRoots.add(root);
    } else {
      for (const rule of current) {
        if (rule.enabled && rule.action === RoutingRuleAction.PROXY) {
          const root = RoutingRuleMatcher.extractRootDomainFromPattern(rule.pattern);
          if (root) proxyRoots.add(root);
        }
      }
    }
    if (proxyRoots.size === 0) return current;

    let changed = false;
    const result = current.map((rule) => {
      if (rule.autoDetected && rule.action !== RoutingRuleAction.PROXY) {
        const ruleRoot = RoutingRuleMatcher.extractRootDomainFromPattern(rule.pattern);
        if (ruleRoot && proxyRoots.has(ruleRoot)) {
          changed = true;
          return {
            ...rule,
            action: RoutingRuleAction.PROXY,
            enabled: true,
            autoDetected: false,
            note: `同域名(${ruleRoot})已走远程 · 自动升级为强制远程转发`,
            updatedAtMillis: now,
          };
        }
      }
      return rule;
    });
    return changed ? result : current;
  }

  static resetAutoRulesForReprobe(current: RoutingRule[], now = Date.now()): RoutingRule[] {
    return current.map((rule) => {
      if (rule.autoDetected && rule.action !== RoutingRuleAction.PROXY) {
        return {
          ...rule,
          action: RoutingRuleAction.AUTO,
          note: '缓存已重置，待重新探测',
          updatedAtMillis: now,
        };
      }
      return rule;
    });
  }

  static removeAutoRulesKeepingForced(current: RoutingRule[]): RoutingRule[] {
    return current.filter((r) => !(r.autoDetected && r.action !== RoutingRuleAction.PROXY));
  }

  static removeForcedProxyRules(current: RoutingRule[]): RoutingRule[] {
    return current.filter((r) => r.action !== RoutingRuleAction.PROXY);
  }
}

export const proxyConfigRepository = new ProxyConfigRepository();
