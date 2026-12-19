import {
  directionalRate,
  type FlowRecord,
  type LogRecord,
  type ProfileTick,
  type TrafficDirection,
  type TrafficSegment
} from "./contracts.js";

export type FlowSortColumn =
  | "process"
  | "target"
  | "proto"
  | "segment"
  | "down"
  | "up"
  | "pps"
  | "total"
  | "rtt";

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
  private readonly tickArchive: ProfileTick[] = [];
  private lastArchiveMs = 0;
  private scrubIndex: number | null = null;
  private readonly logs: LogRecord[] = [];
  private lastLogSeq = 0;

  private paused = false;
  private connected = false;
  private direction: TrafficDirection = "BOTH";
  private segmentFilter: TrafficSegment | "ALL" = "ALL";
  private protocolFilter: "ALL" | "TCP" | "UDP" | "ICMP" = "ALL";
  private activeOnly = false;
  private urlOnly = false;
  private searchQuery = "";
  private selectedClusterId: string | null = null;
  private selectedProcess: string | null = null;

  private sortColumn: FlowSortColumn = "down";
  private sortAsc = false;

  private logLevelFilter: "ALL" | "WARN" = "ALL";
  private logTagFilter = "ALL";
  private logSearchQuery = "";
  private logNewestFirst = true;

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
    if (this.scrubIndex !== null) {
      return this.tickArchive[this.scrubIndex] ?? this.displayedTick;
    }
    return this.displayedTick;
  }

  public isScrubbing(): boolean {
    return this.scrubIndex !== null;
  }

  public getScrubOffsetSec(): number {
    if (this.scrubIndex === null || !this.liveTick) return 0;
    const snap = this.tickArchive[this.scrubIndex];
    if (!snap) return 0;
    return Math.max(0, Math.round((this.liveTick.timestampMs - snap.timestampMs) / 1000));
  }

  public getScrubFraction(): number | null {
    if (this.scrubIndex === null || this.tickArchive.length <= 1) return null;
    return this.scrubIndex / (this.tickArchive.length - 1);
  }

  public scrubToFraction(frac: number): void {
    if (this.tickArchive.length === 0) return;
    const clamped = Math.min(1, Math.max(0, frac));
    if (clamped >= 0.985) {
      this.exitScrub();
      return;
    }
    this.scrubIndex = Math.round(clamped * (this.tickArchive.length - 1));
    this.notify();
  }

  public exitScrub(): void {
    if (this.scrubIndex !== null) {
      this.scrubIndex = null;
      this.commitLiveTickNow();
    }
  }

  public getHistory(): readonly HistoryPoint[] {
    return this.history;
  }

  public getDirection(): TrafficDirection {
    return this.direction;
  }

  public setDirection(dir: TrafficDirection): void {
    this.direction = dir;
    if (dir === "INGRESS" && this.sortColumn === "up") {
      this.sortColumn = "down";
      this.sortAsc = false;
    } else if (dir === "EGRESS" && this.sortColumn === "down") {
      this.sortColumn = "up";
      this.sortAsc = false;
    }
    this.notify();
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

  public getProtocolFilter(): "ALL" | "TCP" | "UDP" | "ICMP" {
    return this.protocolFilter;
  }

  public setProtocolFilter(proto: "ALL" | "TCP" | "UDP" | "ICMP"): void {
    this.protocolFilter = proto;
    this.notify();
  }

  public isActiveOnly(): boolean {
    return this.activeOnly;
  }

  public setActiveOnly(active: boolean): void {
    this.activeOnly = active;
    this.notify();
  }

  public setUrlOnly(urlOnly: boolean): void {
    this.urlOnly = urlOnly;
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

  public getSortState(): { column: FlowSortColumn; asc: boolean } {
    return { column: this.sortColumn, asc: this.sortAsc };
  }

  public toggleSortColumn(col: FlowSortColumn): void {
    if (this.sortColumn === col) {
      this.sortAsc = !this.sortAsc;
    } else {
      this.sortColumn = col;
      this.sortAsc = col === "process" || col === "target" || col === "proto" || col === "segment";
    }
    this.notify();
  }

  public setLogFilters(opts: {
    level?: "ALL" | "WARN";
    tag?: string;
    query?: string;
    newestFirst?: boolean;
  }): void {
    if (opts.level !== undefined) this.logLevelFilter = opts.level;
    if (opts.tag !== undefined) this.logTagFilter = opts.tag;
    if (opts.query !== undefined) this.logSearchQuery = opts.query.trim().toLowerCase();
    if (opts.newestFirst !== undefined) this.logNewestFirst = opts.newestFirst;
    this.notify();
  }

  public isLogNewestFirst(): boolean {
    return this.logNewestFirst;
  }

  public getLogs(): LogRecord[] {
    const q = this.logSearchQuery;
    const out = this.logs.filter((l) => {
      if (this.logLevelFilter === "WARN" && l.level !== "WARN" && l.level !== "ERROR") {
        return false;
      }
      if (this.logTagFilter !== "ALL" && l.tag !== this.logTagFilter) {
        return false;
      }
      if (q.length > 0) {
        const hay = `${l.tag} ${l.level} ${l.message}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    return this.logNewestFirst ? out.slice().reverse() : out;
  }

  public getFilteredFlows(): FlowRecord[] {
    const activeTick = this.getTick();
    if (!activeTick) {
      return [];
    }
    const q = this.searchQuery;
    const dir = this.direction;

    const filtered = activeTick.flows.filter((f) => {
      if (this.segmentFilter !== "ALL" && f.segment !== this.segmentFilter) {
        return false;
      }
      if (this.protocolFilter !== "ALL" && f.protocol !== this.protocolFilter) {
        return false;
      }
      if (dir === "INGRESS" && f.bytesOutPerSec > 0 && f.bytesInPerSec === 0) {
        return false;
      }
      if (dir === "EGRESS" && f.bytesInPerSec > 0 && f.bytesOutPerSec === 0) {
        return false;
      }
      if (this.activeOnly && directionalRate(f.bytesInPerSec, f.bytesOutPerSec, dir) === 0) {
        return false;
      }
      if (this.urlOnly && f.url.length === 0) {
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
        const hay =
          `${f.processName} ${f.pid} ${f.domain} ${f.localIp}:${f.localPort} ` +
          `${f.remoteIp}:${f.remotePort} ${f.protocol} ${f.tcpFlags} ${f.segment} ${f.url}`.toLowerCase();
        if (!hay.includes(q)) {
          return false;
        }
      }
      return true;
    });

    const sign = this.sortAsc ? 1 : -1;
    filtered.sort((a, b) => {
      let cmp = 0;
      switch (this.sortColumn) {
        case "process":
          cmp = a.processName.localeCompare(b.processName) || a.pid - b.pid;
          break;
        case "target":
          cmp = (a.domain || a.remoteIp).localeCompare(b.domain || b.remoteIp);
          break;
        case "proto":
          cmp = a.protocol.localeCompare(b.protocol);
          break;
        case "segment":
          cmp = a.segment.localeCompare(b.segment);
          break;
        case "down":
          cmp = a.bytesInPerSec - b.bytesInPerSec;
          break;
        case "up":
          cmp = a.bytesOutPerSec - b.bytesOutPerSec;
          break;
        case "pps":
          cmp = a.packetsPerSec - b.packetsPerSec;
          break;
        case "total":
          cmp = a.totalBytes - b.totalBytes;
          break;
        case "rtt":
          cmp = a.rttMs - b.rttMs;
          break;
      }
      return cmp * sign;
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
        if (this.logs.length > 250) {
          this.logs.shift();
        }
      }
    }

    const now = performance.now();
    if (now - this.lastArchiveMs >= 1000 || this.tickArchive.length === 0) {
      this.lastArchiveMs = now;
      this.tickArchive.push(tick);
      if (this.tickArchive.length > 60) {
        this.tickArchive.shift();
        if (this.scrubIndex !== null && this.scrubIndex > 0) {
          this.scrubIndex -= 1;
        }
      }
    }

    if (this.scrubIndex === null && (!this.displayedTick || now - this.lastDisplayCommitMs >= this.refreshIntervalMs)) {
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
