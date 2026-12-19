# Data Contract — `net-sysinfo`

This document specifies all internal and external data structures flowing from Windows kernel/packet capture through `spdlog` JSONL files and the `SSE` frontend stream.

---

## 1. Internal C++ Pipeline Contracts (`include/contracts.hpp`)

1. **`PacketSample` (Capture -> Profiler)**
   - `timestamp_ms` (`uint64_t`): Monotonic tick (`GetTickCount64()`).
   - `key` (`FlowKey`): Normalized `{ local_ip, remote_ip, local_port, remote_port, protocol }` in host byte order (`local` always refers to the host interface endpoint).
   - `packet_bytes` (`uint16_t`): IPv4 total packet length in bytes.
   - `tcp_flags` (`uint8_t`): Bitmask of `FIN (0x01)`, `SYN (0x02)`, `RST (0x04)`, `PSH (0x08)`, `ACK (0x10)`.
   - `ttl` (`uint8_t`): IPv4 Time-To-Live.
   - `is_outbound` (`bool`): `true` when packet source IP matches the bound local interface.
   - `hostname` (`char[128]`): Extracted DNS query name or TLS ClientHello SNI domain when present; empty string otherwise.

2. **Hostname Resolution Cache**
   - DNS queries/responses and TLS SNI domains observed on wire populate an in-memory IP-to-domain map so subsequent packets on the same remote IP automatically inherit the resolved domain name, supplemented by non-blocking unicast PTR reverse-DNS (`DnsQuery_A`).
   - When no domain name has been observed for a remote IPv4 `A.B.C.D`, `target_group` falls back to its `/24` network prefix (`A.B.C.0/24`), or `[ipv6]` for active IPv6 TCP sockets enumerated via `iphlpapi`.

---

## 2. Live SSE Stream Contract (`GET /api/stream`)

- **Transport:** HTTP `text/event-stream` on `http://127.0.0.1:<port>/api/stream`
- **Cadence:** Every `250 ms` (`event: tick\ndata: <JSON>\n\n`)

### `ProfileTick` JSON Schema

```json
{
  "timestampMs": 1766151000250,
  "uptimeSec": 42,
  "captureMode": "RAW_PACKET",
  "localIp": "192.168.1.45",
  "totals": {
    "bytesInPerSec": 1452000,
    "bytesOutPerSec": 94200,
    "packetsInPerSec": 1120,
    "packetsOutPerSec": 310,
    "activeFlows": 28,
    "activeClusters": 9,
    "activeProcesses": 6
  },
  "packetSizeBins": [210, 340, 180, 700],
  "segmentBytesPerSec": {
    "CONTROL_SIGNALING": 4200,
    "INTERACTIVE_REALTIME": 38000,
    "WEB_API_BURST": 214000,
    "STREAMING_BULK": 1290000
  },
  "clusters": [
    {
      "id": "chrome.exe|*.googlevideo.com",
      "processName": "chrome.exe",
      "pid": 14320,
      "targetGroup": "rr3---sn-4g5ednly.googlevideo.com",
      "dominantSegment": "STREAMING_BULK",
      "bytesInPerSec": 1290000,
      "bytesOutPerSec": 32000,
      "packetsPerSec": 960,
      "flowCount": 3,
      "avgRttMs": 18
    }
  ],
  "flows": [
    {
      "id": "6:192.168.1.45:54321-142.250.185.206:443",
      "protocol": "TCP",
      "localIp": "192.168.1.45",
      "localPort": 54321,
      "remoteIp": "142.250.185.206",
      "remotePort": 443,
      "domain": "rr3---sn-4g5ednly.googlevideo.com",
      "pid": 14320,
      "processName": "chrome.exe",
      "segment": "STREAMING_BULK",
      "bytesInPerSec": 1240000,
      "bytesOutPerSec": 28000,
      "totalBytes": 18450200,
      "packetsPerSec": 920,
      "meanPacketBytes": 1378,
      "rttMs": 18,
      "ttl": 57,
      "tcpFlags": "PA"
    }
  ],
  "recentLogs": [
    {
      "seq": 14,
      "timestampMs": 1766151000100,
      "level": "INFO",
      "tag": "CAPTURE",
      "message": "TLS SNI observed: rr3---sn-4g5ednly.googlevideo.com -> 142.250.185.206"
    }
  ]
}
```

### Field Invariants
- `packetSizeBins`: Always length 4 representing packets/sec in byte ranges `[0..127]`, `[128..511]`, `[512..1199]`, `[1200+]`.
- `captureMode`: `"RAW_PACKET"` when `SIO_RCVALL` raw socket capture is active; `"IPHLPAPI_FALLBACK"` when running without Administrator privileges.
- `recentLogs`: Monotonically sequenced entries (`seq`); the frontend deduplicates using `lastSeenSeq`.

---

## 3. Persistent Disk Logs (`logs/`)

Managed via `spdlog` rotating file sinks (default 5 MB max size, 2 rotated backups):

1. **`logs/net-profiler.log`** (Human-readable operational diagnostics):
   `2026-12-19 17:45:02.114 [info] [CAPTURE] Bound SIO_RCVALL raw socket on 192.168.1.45`
2. **`logs/traffic-events.jsonl`** (Machine-readable newline-delimited JSON events emitted every 2 seconds for summary checkpoints and immediately on new domain/cluster discoveries or TCP `RST` spikes):
   ```json
   {"ts":1766151002000,"event":"summary","mode":"RAW_PACKET","inBps":1452000,"outBps":94200,"pps":1430,"flows":28,"clusters":9}
   {"ts":1766151002250,"event":"domain_discovered","process":"chrome.exe","pid":14320,"domain":"api.github.com","remoteIp":"140.82.121.6","segment":"WEB_API_BURST"}
   ```
