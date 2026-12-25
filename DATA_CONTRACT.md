# Data Contract — `net-sysinfo`

This document specifies all internal and external data structures flowing from Windows kernel/packet capture through `spdlog` JSONL files, the `SSE` frontend stream, and the Diagnostics HTTP APIs.

---

## 1. Internal C++ Pipeline Contracts (`include/contracts.hpp`)

1. **`PacketSample` (Capture -> Profiler)**
   - `timestamp_ms` (`uint64_t`): Monotonic tick (`GetTickCount64()`).
   - `key` (`FlowKey`): Normalized `{ local_ip, remote_ip, local_port, remote_port, protocol }` in host byte order (`local` always refers to the host interface endpoint).
   - `packet_bytes` (`uint16_t`): IPv4 total packet length in bytes.
   - `tcp_flags` (`uint8_t`): Bitmask of `FIN (0x01)`, `SYN (0x02)`, `RST (0x04)`, `PSH (0x08)`, `ACK (0x10)`.
   - `ttl` (`uint8_t`): IPv4 Time-To-Live.
   - `is_outbound` (`bool`): `true` when packet source IP matches the bound local interface.
   - `hostname` (`char[128]`): Extracted DNS query name, TLS ClientHello SNI domain, or plaintext HTTP `Host` header when present; empty string otherwise.
   - `http_path` (`char[192]`): Request path from an outbound plaintext HTTP request line (`GET /path HTTP/1.1`), truncated to 191 bytes; empty otherwise. Held in memory only, never written to disk logs.

2. **Hostname Resolution Cache**
   - DNS queries/responses and TLS SNI domains observed on wire populate an in-memory IP-to-domain map so subsequent packets on the same remote IP automatically inherit the resolved domain name, supplemented by non-blocking unicast PTR reverse-DNS (`DnsQuery_A`).
   - When no domain name has been observed for a remote IPv4 `A.B.C.D`, `target_group` falls back to its `/24` network prefix (`A.B.C.0/24`), or `[ipv6]` for active IPv6 TCP sockets enumerated via `iphlpapi`.
   - DNS-port packets (`53`, `5353`) carry the *queried* name while the remote IP is the resolver, so they never mark an IP as wire-named.

3. **Flow URL (`FlowSnapshot.url`)**
   - Built from **wire-observed** names: TLS ClientHello SNI (IPv4 & IPv6), plaintext HTTP `Host`, and DNS response `A`/`AAAA` answer records (associating the queried domain with resolved IPv4 & IPv6 addresses so QUIC/HTTP3 UDP 443 and IPv6 flows also show `https://<domain>`). PTR reverse-DNS names are never turned into URLs.
   - Plaintext HTTP with an observed request path: `http://<host>[:port]/<path>`.
   - HTTPS (TCP `443`/`8443`) or QUIC (UDP `443`): `https://<host>` — paths are encrypted inside TLS and cannot be observed.
   - Empty string when no wire-observed name exists (always the case in `IPHLPAPI_FALLBACK` mode without Administrator elevation).

---

## 2. Live SSE Stream Contract (`GET /api/stream`)

- **Transport:** HTTP `text/event-stream` on `http://127.0.0.1:<port>/api/stream`
- **Cadence:** Server broadcasts every `250 ms` (`event: tick\ndata: <JSON>\n\n`); frontend UI commits display snapshots at the user's selected **Cadence Dial** interval (`0.25s..10s`, default `2.0s`) while continuously recording 250 ms waveform history.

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
      "targetGroup": "*.googlevideo.com",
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
      "tcpFlags": "PA",
      "url": "https://rr3---sn-4g5ednly.googlevideo.com"
    }
  ],
  "recentLogs": [
    {
      "seq": 14,
      "timestampMs": 1766151000100,
      "level": "INFO",
      "tag": "SNI",
      "message": "Observed TLS host rr3---sn-4g5ednly.googlevideo.com (142.250.185.206)"
    }
  ]
}
```

---

## 3. Persistent Disk Logs (`logs/`)

Managed via `spdlog` rotating file sinks (default 5 MB max size, 2 rotated backups):

1. **`logs/net-profiler.log`** (Operational & diagnostic log):
   `2026-12-19 17:45:02.114 [info] [CAPTURE] Active raw packet capture (SIO_RCVALL) on 192.168.1.45`
2. **`logs/traffic-events.jsonl`** (Newline-delimited JSON checkpoints):
   `{"ts":1766151002000,"event":"summary","mode":"RAW_PACKET","inBps":1452000,"outBps":94200,"inPps":1120,"outPps":310,"flows":28,"clusters":9,"processes":6}`

---

## 4. Network Diagnostics HTTP Contracts (`include/diagnostics.hpp`)

1. **`GET /api/tracert/resolve?target=<host_or_ip>`**
   ```json
   {"ok":true,"isIpv6":false,"input":"github.com","resolvedIp":"140.82.121.4","canonicalHost":"github.com","error":""}
   ```
2. **`GET /api/tracert/hop?ip=<resolved_ip>&ttl=<1..30>`** (3 ICMP probes per TTL + PTR + GeoIP):
   ```json
   {
     "ttl": 7,
     "reached": false,
     "timedOut": false,
     "sent": 3,
     "received": 3,
     "lossPct": 0,
     "replyTtl": 249,
     "probesMs": [91.4, 91.8, 92.1],
     "minMs": 91.4,
     "avgMs": 91.8,
     "maxMs": 92.1,
     "jitterMs": 0.7,
     "hasGeo": true,
     "lat": 50.1109,
     "lon": 8.6821,
     "city": "Frankfurt",
     "country": "DE",
     "isp": "Telia Carrier",
     "address": "62.115.138.42",
     "hostname": "ffm-bb2-link.ip.twelve99.net",
     "zone": "BACKBONE",
     "icmpStatus": "TTL_EXPIRED"
   }
   ```
3. **`GET /api/probe?url=<http(s)://...>`** (`WinHTTP` timing breakdown):
   ```json
   {
     "ok": true,
     "statusCode": 200,
     "dnsMs": 14.2,
     "connectMs": 38.5,
     "tlsMs": 52.1,
     "ttfbMs": 64.0,
     "totalMs": 168.8,
     "url": "https://github.com",
     "resolvedIp": "140.82.121.4",
     "statusText": "OK",
     "serverHeader": "github.com",
     "error": ""
   }
   ```
4. **`GET /api/ping?target=<host_or_ip>`**: Returns `{ ok, rttMs, replyTtl, target, resolvedIp, status, error }`.
5. **`GET /api/audit/ports`** & **`GET /api/audit/dns`**: Return `{ ports: [...] }` (`protocol`, `bindAddress`, `port`, `pid`, `processName`, `exposure`) and `{ entries: [...] }` (`domain`, `type`, `source`).
6. **`GET /api/adapters`**, **`GET /api/adapter?ip=<A.B.C.D>`**, & **`GET /api/elevate`**: Enumerate active IPv4 NICs, live-rebind capture to a chosen adapter, or trigger UAC elevation.
7. **`ProfileTick.topEndpoints`, `ProfileTick.alerts`, & Live GeoIP (`originGeo` / Flow Geo)**: Cumulative session heavy-hitter websites/IPs, cooldown-debounced alerts (`EGRESS_SPIKE`, `HIGH_RTT`, `TCP_RST`), home origin geolocation (`originGeo: { valid, lat, lon, city, country }`), and per-flow destination coordinates (`hasGeo`, `geoLat`, `geoLon`, `geoCity`, `geoCountry`, `geoIsp`) resolved asynchronously via `geoip.cpp`.
