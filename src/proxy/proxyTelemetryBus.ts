import {
  ConnectionStatus,
  INITIAL_TRAFFIC_SNAPSHOT,
  LogLevel,
  ProxyLogEntry,
  ProxyProtocol,
  RouteOutcome,
  RouteTraceRecord,
  TrafficSnapshot,
} from '../model/proxyModels';

const MAX_LOG_ENTRIES = 2000;
const MAX_ROUTE_RECORDS = 120;

export interface TelemetryState {
  traffic: TrafficSnapshot;
  logs: ProxyLogEntry[];
  routeRecords: RouteTraceRecord[];
}

type Listener = (state: TelemetryState) => void;

class ProxyTelemetryBusImpl {
  private state: TelemetryState = {
    traffic: { ...INITIAL_TRAFFIC_SNAPSHOT },
    logs: [],
    routeRecords: [],
  };

  private listeners = new Set<Listener>();
  private probeCacheEpochValue = 0;
  private ipToDomainMap = new Map<number, string>();

  private logSeq = 0;
  private bytesUpTotal = 0;
  private bytesDownTotal = 0;
  private totalConnections = 0;
  private dnsQueries = 0;
  private activeSessions = 0;

  private lastSampleUp = 0;
  private lastSampleDown = 0;
  private lastSampleTimeMs = Date.now();

  get probeCacheEpoch(): number {
    return this.probeCacheEpochValue;
  }

  getSnapshot(): TelemetryState {
    return this.state;
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit() {
    for (const listener of this.listeners) {
      listener(this.state);
    }
  }

  setConnecting(serverName: string, endpoint: string, protocol: ProxyProtocol) {
    this.bytesUpTotal = 0;
    this.bytesDownTotal = 0;
    this.totalConnections = 0;
    this.dnsQueries = 0;
    this.activeSessions = 0;
    this.lastSampleUp = 0;
    this.lastSampleDown = 0;
    this.lastSampleTimeMs = Date.now();

    this.state = {
      ...this.state,
      traffic: {
        ...INITIAL_TRAFFIC_SNAPSHOT,
        status: ConnectionStatus.CONNECTING,
        activeServerName: serverName,
        activeEndpoint: endpoint,
        activeProtocol: protocol,
      },
    };
    this.emit();
  }

  setConnected(serverName: string, endpoint: string, protocol: ProxyProtocol) {
    this.state = {
      ...this.state,
      traffic: {
        ...this.state.traffic,
        status: ConnectionStatus.CONNECTED,
        activeServerName: serverName,
        activeEndpoint: endpoint,
        activeProtocol: protocol,
        connectedSinceMillis: this.state.traffic.connectedSinceMillis ?? Date.now(),
        errorMessage: null,
      },
    };
    this.emit();
  }

  setDisconnected(errorMessage: string | null = null) {
    this.activeSessions = 0;
    this.state = {
      ...this.state,
      traffic: {
        ...this.state.traffic,
        status: errorMessage !== null ? ConnectionStatus.ERROR : ConnectionStatus.DISCONNECTED,
        activeDnsSummary: '本地网卡默认',
        uploadBytesPerSec: 0,
        downloadBytesPerSec: 0,
        activeTcpSessions: 0,
        connectedSinceMillis: null,
        errorMessage,
      },
    };
    this.emit();
  }

  setActiveDnsSummary(summary: string) {
    const clean = summary.trim() || '本地网卡默认';
    this.state = {
      ...this.state,
      traffic: {
        ...this.state.traffic,
        activeDnsSummary: clean,
      },
    };
    this.emit();
  }

  addBytesUp(delta: number) {
    if (delta > 0) this.bytesUpTotal += delta;
  }

  addBytesDown(delta: number) {
    if (delta > 0) this.bytesDownTotal += delta;
  }

  onTcpSessionOpened(): number {
    this.totalConnections += 1;
    this.activeSessions += 1;
    return this.activeSessions;
  }

  onTcpSessionClosed() {
    this.activeSessions = Math.max(0, this.activeSessions - 1);
  }

  onDnsQueryHandled() {
    this.dnsQueries += 1;
  }

  publishRateTick() {
    const now = Date.now();
    const elapsedMs = Math.max(250, now - this.lastSampleTimeMs);
    const upNow = this.bytesUpTotal;
    const downNow = this.bytesDownTotal;
    const upRate = Math.floor((Math.max(0, upNow - this.lastSampleUp) * 1000) / elapsedMs);
    const downRate = Math.floor((Math.max(0, downNow - this.lastSampleDown) * 1000) / elapsedMs);

    this.lastSampleUp = upNow;
    this.lastSampleDown = downNow;
    this.lastSampleTimeMs = now;

    this.state = {
      ...this.state,
      traffic: {
        ...this.state.traffic,
        bytesUp: upNow,
        bytesDown: downNow,
        uploadBytesPerSec: upRate,
        downloadBytesPerSec: downRate,
        activeTcpSessions: Math.max(0, this.activeSessions),
        totalConnectionsHandled: this.totalConnections,
        dnsQueriesHandled: this.dnsQueries,
      },
    };
    this.emit();
  }

  log(level: LogLevel, tag: string, message: string) {
    this.logSeq += 1;
    const entry: ProxyLogEntry = {
      id: this.logSeq,
      timestampMillis: Date.now(),
      level,
      tag,
      message,
    };
    const nextLogs = [...this.state.logs, entry];
    this.state = {
      ...this.state,
      logs: nextLogs.length > MAX_LOG_ENTRIES ? nextLogs.slice(-MAX_LOG_ENTRIES) : nextLogs,
    };
    this.emit();
  }

  recordRouteEvent(target: string, resolvedIp: string, port: number, outcome: RouteOutcome) {
    const now = Date.now();
    const keyTarget = target.trim().toLowerCase();
    const current = this.state.routeRecords;
    const existingIdx = current.findIndex((r) => r.target === keyTarget && r.port === port);

    let updatedList: RouteTraceRecord[];
    if (existingIdx >= 0) {
      const old = current[existingIdx];
      const updated: RouteTraceRecord = {
        ...old,
        resolvedIp,
        outcome,
        hitCount: old.hitCount + 1,
        updatedAtMillis: now,
      };
      updatedList = [updated, ...current.filter((_, idx) => idx !== existingIdx)];
    } else {
      updatedList = [
        {
          target: keyTarget,
          resolvedIp,
          port,
          outcome,
          hitCount: 1,
          updatedAtMillis: now,
        },
        ...current,
      ];
    }

    if (updatedList.length > MAX_ROUTE_RECORDS) {
      updatedList = updatedList.slice(0, MAX_ROUTE_RECORDS);
    }

    this.state = {
      ...this.state,
      routeRecords: updatedList,
    };
    this.emit();
  }

  recordDnsMapping(domain: string, ips: number[]) {
    if (this.ipToDomainMap.size > 4096) {
      this.ipToDomainMap.clear();
    }
    const normalized = domain.trim().toLowerCase().replace(/\.+$/, '');
    if (!normalized) return;
    for (const ip of ips) {
      this.ipToDomainMap.set(ip | 0, normalized);
    }
  }

  lookupDomainByIp(ipInt: number): string | null {
    return this.ipToDomainMap.get(ipInt | 0) ?? null;
  }

  private lastDaemonLogId = 0;

  syncFromDaemon(
    daemonTraffic: TrafficSnapshot,
    daemonLogs: ProxyLogEntry[],
    daemonRouteRecords: RouteTraceRecord[]
  ) {
    let nextLogs = this.state.logs;
    if (
      daemonLogs.length > 0 &&
      daemonLogs[daemonLogs.length - 1].id < this.lastDaemonLogId
    ) {
      this.lastDaemonLogId = 0;
    }
    const unseenDaemonLogs = daemonLogs.filter((entry) => entry.id > this.lastDaemonLogId);
    if (unseenDaemonLogs.length > 0) {
      this.lastDaemonLogId = unseenDaemonLogs[unseenDaemonLogs.length - 1].id;
      const mapped = unseenDaemonLogs.map((entry) => {
        this.logSeq += 1;
        return {
          ...entry,
          id: this.logSeq,
        };
      });
      const merged = [...nextLogs, ...mapped];
      nextLogs = merged.length > MAX_LOG_ENTRIES ? merged.slice(-MAX_LOG_ENTRIES) : merged;
    }

    this.state = {
      ...this.state,
      traffic: daemonTraffic,
      logs: nextLogs,
      routeRecords: daemonRouteRecords,
    };
    this.emit();
  }

  clearProbeCache() {
    this.probeCacheEpochValue += 1;
    this.state = {
      ...this.state,
      routeRecords: [],
    };
    this.emit();
  }

  clearLogs() {
    this.state = {
      ...this.state,
      logs: [],
    };
    this.emit();
  }
}

export const ProxyTelemetryBus = new ProxyTelemetryBusImpl();
