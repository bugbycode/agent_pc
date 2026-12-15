import {
  DefaultRoutingMode,
  RoutingRule,
  RoutingRuleAction,
} from '../model/proxyModels.js';
import { isPrivateOrReservedIp, parseIpv4OrNull } from './ipPacketCodec.js';

export enum RuleTargetType {
  IP = 'IP',
  CIDR = 'CIDR',
  WILDCARD_DOMAIN = 'WILDCARD_DOMAIN',
  EXACT_DOMAIN = 'EXACT_DOMAIN',
}

export const RULE_TARGET_TYPE_LABELS: Record<RuleTargetType, string> = {
  [RuleTargetType.IP]: 'IP',
  [RuleTargetType.CIDR]: '网段',
  [RuleTargetType.WILDCARD_DOMAIN]: '泛域名',
  [RuleTargetType.EXACT_DOMAIN]: '域名',
};

export function splitTargetAndPort(normalized: string): [string, string | null] {
  const colonIdx = normalized.lastIndexOf(':');
  if (colonIdx <= 0) return [normalized, null];
  return [normalized.slice(0, colonIdx), normalized.slice(colonIdx + 1)];
}

const SECOND_LEVEL_PUBLIC_LABELS = new Set([
  'com',
  'net',
  'org',
  'edu',
  'gov',
  'mil',
  'ac',
  'co',
  'ne',
  'or',
  'go',
  'ad',
  'me',
  'id',
  'biz',
  'info',
]);

export const RoutingRuleMatcher = {
  normalizePattern(raw: string): string {
    let cleaned = raw.trim().toLowerCase();
    const hadScheme = cleaned.startsWith('http://') || cleaned.startsWith('https://');
    if (cleaned.startsWith('http://')) cleaned = cleaned.slice('http://'.length);
    if (cleaned.startsWith('https://')) cleaned = cleaned.slice('https://'.length);

    if (hadScheme) {
      cleaned = cleaned.split('/')[0].split('?')[0];
    } else if (cleaned.includes('/')) {
      const slashIdx = cleaned.indexOf('/');
      const afterSlash = cleaned.slice(slashIdx + 1);
      const cidrPart = afterSlash.split(':')[0];
      const isNumericCidr = cidrPart.length > 0 && /^\d+$/.test(cidrPart);
      if (!isNumericCidr) {
        cleaned = cleaned.slice(0, slashIdx).split('?')[0];
      } else {
        cleaned = cleaned.split('?')[0];
      }
    } else {
      cleaned = cleaned.split('?')[0];
    }

    if (cleaned.startsWith('[')) {
      const closeBracket = cleaned.indexOf(']');
      if (closeBracket > 1) {
        const hostOnly = cleaned.slice(1, closeBracket);
        const suffix = cleaned.slice(closeBracket + 1);
        cleaned = suffix.startsWith(':') ? `${hostOnly}${suffix}` : hostOnly;
      }
    }

    const colonIdx = cleaned.lastIndexOf(':');
    if (colonIdx > 0) {
      const hostPart = cleaned.slice(0, colonIdx).replace(/\.+$/, '');
      const portPart = cleaned.slice(colonIdx + 1);
      return portPart.length === 0 ? hostPart : `${hostPart}:${portPart}`;
    }
    return cleaned.replace(/\.+$/, '');
  },

  validatePattern(raw: string): string | null {
    const normalized = this.normalizePattern(raw);
    if (!normalized) return '请输入域名、站点:端口、IP 或 CIDR 网段';
    if (/\s/.test(normalized)) return '规则中不能包含空格';

    const [target, portStr] = splitTargetAndPort(normalized);
    if (portStr !== null) {
      if (!/^\d+$/.test(portStr)) {
        return '端口必须是 1-65535 之间的数字（例如 example.com:443）';
      }
      const portNum = Number(portStr);
      if (portNum < 1 || portNum > 65535) {
        return '端口范围必须在 1-65535 之间';
      }
    }
    if (!target) return '请输入有效的域名或 IP 地址';

    if (target.includes('/')) {
      const parts = target.split('/');
      if (parts.length !== 2) return 'CIDR 网段格式错误，例如 192.168.1.0/24';
      if (parseIpv4OrNull(parts[0]) === null) return 'CIDR IPv4 地址无效';
      if (!/^\d+$/.test(parts[1])) return 'CIDR 前缀长度必须是 0-32 的数字';
      const prefix = Number(parts[1]);
      if (prefix < 0 || prefix > 32) return 'CIDR 前缀长度必须在 0-32 之间';
      return null;
    }

    if (parseIpv4OrNull(target) !== null) return null;

    let domainBody = target;
    if (target.startsWith('*.')) domainBody = target.slice(2);
    else if (target.startsWith('.')) domainBody = target.slice(1);

    if (!domainBody || domainBody.includes('*')) {
      return '泛域名仅支持 *.example.com 格式';
    }
    if (!domainBody.includes('.')) {
      return '请输入完整域名（如 example.com:443）或 IPv4 地址';
    }
    if (!/^[a-z0-9.-]+$/.test(domainBody) || domainBody.startsWith('-') || domainBody.endsWith('-')) {
      return '域名格式不正确';
    }
    return null;
  },

  classifyPattern(raw: string): RuleTargetType {
    const [target] = splitTargetAndPort(this.normalizePattern(raw));
    if (target.includes('/')) return RuleTargetType.CIDR;
    if (parseIpv4OrNull(target) !== null) return RuleTargetType.IP;
    if (target.startsWith('*.') || target.startsWith('.')) return RuleTargetType.WILDCARD_DOMAIN;
    return RuleTargetType.EXACT_DOMAIN;
  },

  extractRootDomain(host: string | null | undefined): string | null {
    const clean = host?.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean || clean.includes('/') || clean.includes('*')) return null;
    if (parseIpv4OrNull(clean) !== null) return null;
    const labels = clean.split('.');
    if (labels.length < 2 || labels.some((l) => l.length === 0)) return null;
    const last = labels[labels.length - 1];
    if (last === 'localhost') return null;
    if (
      labels.length >= 3 &&
      last.length === 2 &&
      SECOND_LEVEL_PUBLIC_LABELS.has(labels[labels.length - 2])
    ) {
      return labels.slice(-3).join('.');
    }
    return labels.slice(-2).join('.');
  },

  extractRootDomainFromPattern(rawPattern: string): string | null {
    const [target] = splitTargetAndPort(this.normalizePattern(rawPattern));
    if (!target || target.includes('/')) return null;
    let cleanHost = target;
    if (target.startsWith('*.')) cleanHost = target.slice(2);
    else if (target.startsWith('.')) cleanHost = target.slice(1);
    return this.extractRootDomain(cleanHost);
  },

  matches(
    rawPattern: string,
    domain: string | null,
    ipInt: number | null,
    port: number | null = null
  ): boolean {
    const [target, portStr] = splitTargetAndPort(this.normalizePattern(rawPattern));
    if (!target) return false;

    if (portStr !== null) {
      const rulePort = /^\d+$/.test(portStr) ? Number(portStr) : null;
      if (rulePort === null || port === null || port !== rulePort) return false;
    }

    if (target.includes('/')) {
      if (ipInt === null) return false;
      const parts = target.split('/');
      if (parts.length !== 2) return false;
      const networkIp = parseIpv4OrNull(parts[0]);
      if (networkIp === null || !/^\d+$/.test(parts[1])) return false;
      const prefix = Number(parts[1]);
      if (prefix < 0 || prefix > 32) return false;
      if (prefix === 0) return true;
      const mask = -1 << (32 - prefix);
      return (ipInt & mask) === (networkIp & mask);
    }

    const exactIp = parseIpv4OrNull(target);
    if (exactIp !== null) {
      return ipInt !== null && (ipInt | 0) === (exactIp | 0);
    }

    const cleanDomain = domain?.trim().toLowerCase().replace(/\.+$/, '') ?? '';
    if (!cleanDomain) return false;

    if (target.startsWith('*.')) {
      const suffix = target.slice(2);
      return cleanDomain === suffix || cleanDomain.endsWith(`.${suffix}`);
    }
    if (target.startsWith('.')) {
      const suffix = target.slice(1);
      return cleanDomain === suffix || cleanDomain.endsWith(`.${suffix}`);
    }
    return cleanDomain === target;
  },

  hasMatchingRule(
    domain: string | null,
    ipInt: number | null,
    rules: RoutingRule[],
    port: number | null = null
  ): boolean {
    return rules.some((rule) => rule.enabled && this.matches(rule.pattern, domain, ipInt, port));
  },

  hasSameRootDomainProxyRule(domain: string | null, rules: RoutingRule[]): boolean {
    const root = this.extractRootDomain(domain);
    if (!root) return false;
    return rules.some(
      (rule) =>
        rule.enabled &&
        rule.action === RoutingRuleAction.PROXY &&
        this.extractRootDomainFromPattern(rule.pattern) === root
    );
  },

  ruleSpecificityScore(rule: RoutingRule): number {
    const [target, portStr] = splitTargetAndPort(this.normalizePattern(rule.pattern));
    const manualBoost = rule.autoDetected ? 0 : 100;
    const portBoost = portStr !== null ? 20 : 0;
    let targetRank = 4;
    if (target.includes('/')) targetRank = 1;
    else if (target.startsWith('*.') || target.startsWith('.')) targetRank = 2;
    else if (parseIpv4OrNull(target) !== null) targetRank = 3;
    return manualBoost + portBoost + targetRank;
  },

  findBestMatchingRule(
    domain: string | null,
    ipInt: number | null,
    rules: RoutingRule[],
    port: number | null = null
  ): RoutingRule | null {
    let bestRule: RoutingRule | null = null;
    let bestScore = -1;

    for (const rule of rules) {
      if (!rule.enabled) continue;
      if (this.matches(rule.pattern, domain, ipInt, port)) {
        const score = this.ruleSpecificityScore(rule);
        if (score > bestScore) {
          bestScore = score;
          bestRule = rule;
        }
      }
    }
    return bestRule;
  },

  evaluate(
    domain: string | null,
    ipInt: number | null,
    rules: RoutingRule[],
    defaultMode: DefaultRoutingMode,
    legacyBypassLan: boolean,
    port: number | null = null
  ): RoutingRuleAction {
    const bestRule = this.findBestMatchingRule(domain, ipInt, rules, port);

    if (bestRule !== null) {
      if (
        defaultMode === DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST &&
        bestRule.autoDetected &&
        bestRule.action !== RoutingRuleAction.PROXY &&
        this.hasSameRootDomainProxyRule(domain, rules)
      ) {
        return RoutingRuleAction.PROXY;
      }
      return bestRule.action;
    }

    switch (defaultMode) {
      case DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST:
        return this.hasSameRootDomainProxyRule(domain, rules)
          ? RoutingRuleAction.PROXY
          : RoutingRuleAction.AUTO;
      case DefaultRoutingMode.PROXY_ALL:
        if (legacyBypassLan && ipInt !== null && isPrivateOrReservedIp(ipInt)) {
          return RoutingRuleAction.DIRECT;
        }
        return RoutingRuleAction.PROXY;
      case DefaultRoutingMode.DIRECT_ALL:
        return RoutingRuleAction.DIRECT;
    }
  },
};

export const LocalProbeEvaluator = {
  HTTP_PORTS: new Set([80, 8080, 8000, 8008, 8880]),
  HTTPS_PORTS: new Set([443, 8443]),

  isHttpPort(port: number): boolean {
    return this.HTTP_PORTS.has(port);
  },

  isHttpsPort(port: number): boolean {
    return this.HTTPS_PORTS.has(port);
  },

  parseHttpStatusCode(statusLine: string | null | undefined): number | null {
    if (!statusLine || !statusLine.trim()) return null;
    const trimmed = statusLine.trim();
    if (!trimmed.toUpperCase().startsWith('HTTP/')) return null;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) return null;
    const code = Number(parts[1]);
    return Number.isInteger(code) && code >= 100 && code <= 599 ? code : null;
  },

  isBlockedOrUnreachableHttpStatus(statusCode: number): boolean {
    return (
      statusCode === 403 ||
      statusCode === 407 ||
      statusCode === 451 ||
      (statusCode >= 502 && statusCode <= 599)
    );
  },

  isLoopbackHijackRedirect(statusCode: number, locationHeader: string | null | undefined): boolean {
    if (statusCode < 300 || statusCode > 399 || !locationHeader || !locationHeader.trim()) {
      return false;
    }
    const lower = locationHeader.trim().toLowerCase();
    return (
      lower.startsWith('http://127.0.0.1') ||
      lower.startsWith('https://127.0.0.1') ||
      lower.startsWith('http://localhost') ||
      lower.startsWith('https://localhost') ||
      lower.startsWith('http://0.0.0.0')
    );
  },

  isConnectionResetThrowable(err: unknown): boolean {
    if (err === null || err === undefined) return false;
    const visited = new Set<unknown>();
    const queue: unknown[] = [err];

    while (queue.length > 0 && visited.size < 32) {
      const current = queue.shift();
      if (current === null || current === undefined || visited.has(current)) continue;
      visited.add(current);

      if (typeof current === 'object') {
        const rec = current as {
          name?: unknown;
          code?: unknown;
          message?: unknown;
          cause?: unknown;
          suppressed?: unknown;
          errors?: unknown;
        };
        const name = typeof rec.name === 'string' ? rec.name : '';
        const code = typeof rec.code === 'string' ? rec.code.toUpperCase() : '';
        if (
          name === 'EOFError' ||
          code === 'ECONNRESET' ||
          code === 'EPIPE' ||
          code === 'ECONNABORTED'
        ) {
          return true;
        }
        const msg = typeof rec.message === 'string' ? rec.message.toLowerCase() : '';
        if (
          msg.includes('connection reset') ||
          msg.includes('reset by peer') ||
          msg.includes('econnreset') ||
          msg.includes('broken pipe') ||
          msg.includes('epipe') ||
          msg.includes('connection abort') ||
          msg.includes('econnaborted') ||
          msg.includes('unexpected eof')
        ) {
          return true;
        }
        if (rec.cause !== undefined && rec.cause !== null) {
          queue.push(rec.cause);
        }
        if (Array.isArray(rec.suppressed)) {
          for (const sup of rec.suppressed) queue.push(sup);
        }
        if (Array.isArray(rec.errors)) {
          for (const nested of rec.errors) queue.push(nested);
        }
      } else if (typeof current === 'string') {
        const msg = current.toLowerCase();
        if (
          msg.includes('connection reset') ||
          msg.includes('reset by peer') ||
          msg.includes('econnreset') ||
          msg.includes('broken pipe') ||
          msg.includes('epipe') ||
          msg.includes('connection abort') ||
          msg.includes('econnaborted') ||
          msg.includes('unexpected eof')
        ) {
          return true;
        }
      }
    }
    return false;
  },

  shouldIgnoreProbeException(tcpConnected: boolean, err: unknown): boolean {
    return tcpConnected && this.isConnectionResetThrowable(err);
  },

  parseHttpStatusAndLocationFromBytes(bytes: Uint8Array): {
    code: number | null;
    location: string | null;
  } {
    if (bytes.length === 0) return { code: null, location: null };
    let text = '';
    for (let i = 0; i < bytes.length; i += 1) {
      text += String.fromCharCode(bytes[i]);
    }
    const lines = text.split(/\r?\n/);
    const statusLine = lines.find((line) => line.trim().length > 0);
    const code = this.parseHttpStatusCode(statusLine);
    if (code === null) return { code: null, location: null };
    const locationLine = lines.find((line) => line.toLowerCase().startsWith('location:'));
    const location = locationLine
      ? locationLine.slice(locationLine.indexOf(':') + 1).trim()
      : null;
    return { code, location };
  },

  describeUnreachableHttpResponse(bytes: Uint8Array): string | null {
    const { code, location } = this.parseHttpStatusAndLocationFromBytes(bytes);
    if (code === null) return null;
    if (this.isBlockedOrUnreachableHttpStatus(code)) {
      return `本地返回异常 HTTP ${code}`;
    }
    if (this.isLoopbackHijackRedirect(code, location)) {
      return `本地返回重定向劫持 (${code})`;
    }
    return null;
  },

  buildHeadProbeRequest(hostHeader: string): string {
    return [
      'HEAD / HTTP/1.1',
      `Host: ${hostHeader}`,
      'User-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36',
      'Accept: */*',
      'Connection: close',
      '',
      '',
    ].join('\r\n');
  },
};
