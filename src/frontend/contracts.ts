export type CaptureMode = "RAW_PACKET" | "IPHLPAPI_FALLBACK";

export type TrafficSegment =
  | "CONTROL_SIGNALING"
  | "INTERACTIVE_REALTIME"
  | "WEB_API_BURST"
  | "STREAMING_BULK";

export type LogLevel = "DEBUG" | "INFO" | "WARN" | "ERROR";

export interface TotalsSummary {
  readonly bytesInPerSec: number;
  readonly bytesOutPerSec: number;
  readonly packetsInPerSec: number;
  readonly packetsOutPerSec: number;
  readonly activeFlows: number;
  readonly activeClusters: number;
  readonly activeProcesses: number;
}

export interface ClusterNode {
  readonly id: string;
  readonly processName: string;
  readonly pid: number;
  readonly targetGroup: string;
  readonly dominantSegment: TrafficSegment;
  readonly bytesInPerSec: number;
  readonly bytesOutPerSec: number;
  readonly packetsPerSec: number;
  readonly flowCount: number;
  readonly avgRttMs: number;
}

export interface FlowRecord {
  readonly id: string;
  readonly protocol: string;
  readonly localIp: string;
  readonly localPort: number;
  readonly remoteIp: string;
  readonly remotePort: number;
  readonly domain: string;
  readonly pid: number;
  readonly processName: string;
  readonly segment: TrafficSegment;
  readonly bytesInPerSec: number;
  readonly bytesOutPerSec: number;
  readonly totalBytes: number;
  readonly packetsPerSec: number;
  readonly meanPacketBytes: number;
  readonly rttMs: number;
  readonly ttl: number;
  readonly tcpFlags: string;
}

export interface LogRecord {
  readonly seq: number;
  readonly timestampMs: number;
  readonly level: LogLevel;
  readonly tag: string;
  readonly message: string;
}

export interface ProfileTick {
  readonly timestampMs: number;
  readonly uptimeSec: number;
  readonly captureMode: CaptureMode;
  readonly localIp: string;
  readonly totals: TotalsSummary;
  readonly packetSizeBins: readonly [number, number, number, number];
  readonly segmentBytesPerSec: Readonly<Record<TrafficSegment, number>>;
  readonly clusters: readonly ClusterNode[];
  readonly flows: readonly FlowRecord[];
  readonly recentLogs: readonly LogRecord[];
}

export interface SegmentStyle {
  readonly label: string;
  readonly shortLabel: string;
  readonly color: string;
  readonly glow: string;
}

export const SEGMENT_STYLES: Readonly<Record<TrafficSegment, SegmentStyle>> = {
  STREAMING_BULK: {
    label: "Streaming / Bulk",
    shortLabel: "BULK",
    color: "#5b8ab5",
    glow: "rgba(91, 138, 181, 0.18)"
  },
  WEB_API_BURST: {
    label: "Web / API Burst",
    shortLabel: "WEB/API",
    color: "#7f8ab8",
    glow: "rgba(127, 138, 184, 0.18)"
  },
  INTERACTIVE_REALTIME: {
    label: "Interactive / RPC",
    shortLabel: "REALTIME",
    color: "#6a9f7b",
    glow: "rgba(106, 159, 123, 0.18)"
  },
  CONTROL_SIGNALING: {
    label: "Control / Signal",
    shortLabel: "CONTROL",
    color: "#c29b61",
    glow: "rgba(194, 155, 97, 0.18)"
  }
};

export function formatRate(bytesPerSec: number): string {
  if (bytesPerSec < 1024) {
    return `${Math.round(bytesPerSec)} B/s`;
  }
  if (bytesPerSec < 1024 * 1024) {
    return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  }
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatUptime(totalSec: number): string {
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = Math.floor(totalSec % 60);
  const pad = (n: number): string => String(n).padStart(2, "0");
  return hrs > 0 ? `${pad(hrs)}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}
