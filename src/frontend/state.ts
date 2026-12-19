import type { FlowRecord, LogRecord, ProfileTick, TrafficSegment } from "./contracts.js";

export type SortColumn = "throughput" | "pps" | "total" | "rtt" | "process";

export interface HistoryPoint {
  readonly timestampMs: number;
  readonly bytesInPerSec: number;
  readonly bytesOutPerSec: number;
}

export const REFRESH_PRESETS_MS = [250, 500, 1000, 2000, 3000, 5000, 10000] as const;

type Listener = () => void;

export class ProfilerStore {
  private liveTick: ProfileTick | null = null;
  private displayedTick: ProfileTick | null = null;
  private lastDisplayCommitMs = 0;
  private refreshIntervalMs = 2000;

  private readonly history: HistoryPoint[] = [];
  private readonly logs: LogRecord[] = [];
  private lastLogSeq = 0;

  private paused = false;
  private connected = false;
  private segmentFilter: TrafficSegment | "ALL" = "ALL";
  private searchQuery = "";
  private selectedClusterId: string | null = null;
  private selectedProcess: string | null = null;
  private sortColumn: SortColumn = "throughput";
  private logLevelFilter: "ALL" | "WARN" = "ALL";

  private readonly listeners: Listener[] = [];
  private eventSource: EventSource | null = null;

  public connect(): void {
    if (this.eventSource) {
      this.eventSource.close();
    }
    const es = new EventSource("/api/stream");
    this.eventSource = es;

    es.addEventListener("open", () => {
      this.connected = true;
      this.notify();
    });

    es.addEventListener("tick", (ev: MessageEvent<string>) => {
      this.connected = true;
      if (this.paused) {
        return;
      }
      const parsed = JSON.parse(ev.data) as ProfileTick;
      this.ingestTick(parsed);
    });

    es.addEventListener("error", () => {
      this.connected = false;
      this.notify();
    });
  }

  public subscribe(fn: Listener): void {
    this.listeners.push(fn);
  }

  public getTick(): ProfileTick | null {
    return this.displayedTick;
  }

  public getHistory(): readonly HistoryPoint[] {
    return this.history;
  }

  public getLogs(): readonly LogRecord[] {
    if (this.logLevelFilter === "WARN") {
      return this.logs.filter((l) => l.level === "WARN" || l.level === "ERROR");
    }
    return this.logs;
  }

  public getRefreshIntervalMs(): number {
    return this.refreshIntervalMs;
  }

  public setRefreshIntervalMs(ms: number): void {
    this.refreshIntervalMs = Math.max(250, ms);
    this.commitLiveTickNow();
  }

  public getRefreshProgress(nowPerfMs: number): number {
    if (this.paused || this.lastDisplayCommitMs === 0) {
      return 0;
    }
    return Math.min(1, Math.max(0, (nowPerfMs - this.lastDisplayCommitMs) / this.refreshIntervalMs));
  }

  public commitLiveTickNow(): void {
    if (this.liveTick) {
      this.displayedTick = this.liveTick;
      this.lastDisplayCommitMs = performance.now();
    }
    this.notify();
  }

  public isPaused(): boolean {
    return this.paused;
  }

  public isConnected(): boolean {
    return this.connected;
  }

  public togglePaused(): void {
    this.paused = !this.paused;
    if (!this.paused) {
      this.commitLiveTickNow();
    } else {
      this.notify();
    }
  }

  public getSegmentFilter(): TrafficSegment | "ALL" {
    return this.segmentFilter;
  }

  public setSegmentFilter(seg: TrafficSegment | "ALL"): void {
    this.segmentFilter = seg;
    this.notify();
  }

  public setSearchQuery(q: string): void {
    this.searchQuery = q.trim().toLowerCase();
    this.notify();
  }

  public getSelectedClusterId(): string | null {
    return this.selectedClusterId;
  }

  public getSelectedProcess(): string | null {
    return this.selectedProcess;
  }

  public selectCluster(clusterId: string | null): void {
    this.selectedClusterId = this.selectedClusterId === clusterId ? null : clusterId;
    this.notify();
  }

  public selectProcess(processName: string | null): void {
    this.selectedProcess = this.selectedProcess === processName ? null : processName;
    this.selectedClusterId = null;
    this.notify();
  }

  public clearSelection(): void {
    this.selectedClusterId = null;
    this.selectedProcess = null;
    this.notify();
  }

  public getSortColumn(): SortColumn {
    return this.sortColumn;
  }

  public setSortColumn(col: SortColumn): void {
    this.sortColumn = col;
    this.notify();
  }

  public setLogLevelFilter(filter: "ALL" | "WARN"): void {
    this.logLevelFilter = filter;
    this.notify();
  }

  public getFilteredFlows(): FlowRecord[] {
    if (!this.displayedTick) {
      return [];
    }
    const q = this.searchQuery;
    const filtered = this.displayedTick.flows.filter((f) => {
      if (this.segmentFilter !== "ALL" && f.segment !== this.segmentFilter) {
        return false;
      }
      if (this.selectedProcess && f.processName !== this.selectedProcess) {
        return false;
      }
      if (this.selectedClusterId) {
        const parts = this.selectedClusterId.split("|");
        const proc = parts[0] ?? "";
        const target = parts[1] ?? "";
        const cleanTarget = target.startsWith("*.") ? target.slice(2) : target;
        const matchesTarget =
          f.domain === target ||
          (cleanTarget.length > 0 && f.domain.endsWith(cleanTarget)) ||
          f.remoteIp.startsWith(target.replace(".0/24", "."));
        if (f.processName !== proc || !matchesTarget) {
          return false;
        }
      }
      if (q.length > 0) {
        const hay = `${f.processName} ${f.pid} ${f.domain} ${f.remoteIp}:${f.remotePort} ${f.protocol}`.toLowerCase();
        if (!hay.includes(q)) {
          return false;
        }
      }
      return true;
    });

    filtered.sort((a, b) => {
      switch (this.sortColumn) {
        case "pps":
          return b.packetsPerSec - a.packetsPerSec;
        case "total":
          return b.totalBytes - a.totalBytes;
        case "rtt":
          return b.rttMs - a.rttMs;
        case "process":
          return a.processName.localeCompare(b.processName);
        case "throughput":
        default:
          return b.bytesInPerSec + b.bytesOutPerSec - (a.bytesInPerSec + a.bytesOutPerSec);
      }
    });
    return filtered;
  }

  private ingestTick(tick: ProfileTick): void {
    this.liveTick = tick;
    this.history.push({
      timestampMs: tick.timestampMs,
      bytesInPerSec: tick.totals.bytesInPerSec,
      bytesOutPerSec: tick.totals.bytesOutPerSec
    });
    if (this.history.length > 240) {
      this.history.shift();
    }

    for (const lg of tick.recentLogs) {
      if (lg.seq > this.lastLogSeq) {
        this.lastLogSeq = lg.seq;
        this.logs.push(lg);
        if (this.logs.length > 200) {
          this.logs.shift();
        }
      }
    }

    const now = performance.now();
    if (!this.displayedTick || now - this.lastDisplayCommitMs >= this.refreshIntervalMs) {
      this.displayedTick = tick;
      this.lastDisplayCommitMs = now;
      this.notify();
    }
  }

  private notify(): void {
    for (const fn of this.listeners) {
      fn();
    }
  }
}
