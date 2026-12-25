export type CaptureMode = "RAW_PACKET" | "IPHLPAPI_FALLBACK";

export type TrafficDirection = "BOTH" | "INGRESS" | "EGRESS";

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
  readonly url: string;
  readonly hasGeo: boolean;
  readonly geoLat: number;
  readonly geoLon: number;
  readonly geoCity: string;
  readonly geoCountry: string;
  readonly geoIsp: string;
}

export interface LogRecord {
  readonly seq: number;
  readonly timestampMs: number;
  readonly level: LogLevel;
  readonly tag: string;
  readonly message: string;
}

export interface EndpointSummary {
  readonly host: string;
  readonly remoteIp: string;
  readonly url: string;
  readonly topProcess: string;
  readonly dominantSegment: TrafficSegment;
  readonly bytesInPerSec: number;
  readonly bytesOutPerSec: number;
  readonly peakBps: number;
  readonly totalBytes: number;
  readonly packetsPerSec: number;
  readonly flowCount: number;
  readonly processCount: number;
}

export interface TrafficAlert {
  readonly seq: number;
  readonly timestampMs: number;
  readonly kind: string;
  readonly severity: string;
  readonly processName: string;
  readonly endpoint: string;
  readonly detail: string;
}

export interface ListeningPort {
  readonly protocol: string;
  readonly bindAddress: string;
  readonly processName: string;
  readonly exposure: string;
  readonly port: number;
  readonly pid: number;
}

export interface DnsCacheEntry {
  readonly domain: string;
  readonly type: string;
  readonly source: string;
}

export interface NetworkAdapterInfo {
  readonly name: string;
  readonly description: string;
  readonly ipv4: string;
  readonly speedMbps: number;
  readonly isCurrent: boolean;
}

export interface PingResult {
  readonly ok: boolean;
  readonly rttMs: number;
  readonly replyTtl: number;
  readonly target: string;
  readonly resolvedIp: string;
  readonly status: string;
  readonly error: string;
}

export interface OriginGeo {
  readonly valid: boolean;
  readonly lat: number;
  readonly lon: number;
  readonly city: string;
  readonly country: string;
}

export interface ProfileTick {
  readonly timestampMs: number;
  readonly uptimeSec: number;
  readonly captureMode: CaptureMode;
  readonly localIp: string;
  readonly originGeo: OriginGeo;
  readonly totals: TotalsSummary;
  readonly packetSizeBins: readonly [number, number, number, number];
  readonly segmentBytesPerSec: Readonly<Record<TrafficSegment, number>>;
  readonly clusters: readonly ClusterNode[];
  readonly flows: readonly FlowRecord[];
  readonly topEndpoints: readonly EndpointSummary[];
  readonly alerts: readonly TrafficAlert[];
  readonly recentLogs: readonly LogRecord[];
}

export interface ResolvedTarget {
  readonly ok: boolean;
  readonly isIpv6: boolean;
  readonly input: string;
  readonly resolvedIp: string;
  readonly canonicalHost: string;
  readonly error: string;
}

export interface TraceHopDetail {
  readonly ttl: number;
  readonly reached: boolean;
  readonly timedOut: boolean;
  readonly sent: number;
  readonly received: number;
  readonly lossPct: number;
  readonly replyTtl: number;
  readonly probesMs: readonly [number, number, number];
  readonly minMs: number;
  readonly avgMs: number;
  readonly maxMs: number;
  readonly jitterMs: number;
  readonly hasGeo: boolean;
  readonly lat: number;
  readonly lon: number;
  readonly city: string;
  readonly country: string;
  readonly isp: string;
  readonly address: string;
  readonly hostname: string;
  readonly zone: string;
  readonly icmpStatus: string;
  deltaMs?: number;
}

export interface UrlProbeResult {
  readonly ok: boolean;
  readonly statusCode: number;
  readonly dnsMs: number;
  readonly connectMs: number;
  readonly tlsMs: number;
  readonly ttfbMs: number;
  readonly totalMs: number;
  readonly url: string;
  readonly resolvedIp: string;
  readonly statusText: string;
  readonly serverHeader: string;
  readonly error: string;
  timestampMs?: number;
}

export interface SegmentStyle {
  readonly label: string;
  readonly shortLabel: string;
  readonly color: string;
  readonly glow: string;
}

export const DIRECTION_COLORS = {
  ingress: "#6494bf",
  ingressSoft: "rgba(100, 148, 191, 0.20)",
  egress: "#bf7e64",
  egressSoft: "rgba(191, 126, 100, 0.20)"
} as const;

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

export function directionalRate(
  bytesIn: number,
  bytesOut: number,
  dir: TrafficDirection
): number {
  if (dir === "INGRESS") return bytesIn;
  if (dir === "EGRESS") return bytesOut;
  return bytesIn + bytesOut;
}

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
