# System Design — `net-sysinfo` (`net-profiler.exe`)

## 1. Architectural Overview

`net-profiler.exe` is a self-contained realtime Windows network traffic profiler and activity-cluster visualizer compiled into a single native x64 executable with zero runtime DLL or driver dependencies.

```mermaid
flowchart LR
    NIC["Winsock2 Raw Socket (SIO_RCVALL)"] --> CAP["capture.cpp (IPv4/TCP/UDP/DNS/SNI)"]
    IPHLP["Win32 iphlpapi (PID + TCP EStats)"] --> PMAP["process_map.cpp"]
    CAP --> PROF["profiler.cpp (Sliding-Window Flow Table)"]
    PMAP --> PROF
    PROF --> CLUST["clustering.cpp (Behavioral Segments & Entity Clusters)"]
    CLUST --> SRV["server.cpp (127.0.0.1 HTTP + 4 Hz SSE)"]
    CLUST --> LOG["logger.cpp (spdlog Rotating Log + JSONL + UI Ring)"]
    LOG --> SRV
    SRV --> UI["Embedded TypeScript Canvas HUD (msedge --app)"]
```

## 2. Module Boundaries

| Layer | File | Responsibility |
| :--- | :--- | :--- |
| **Contracts** | `include/contracts.hpp` | Plain data structures (`ProfilerConfig`, `FlowKey`, `PacketSample`, `FlowSnapshot`, `ClusterNode`, `TickSnapshot`). |
| **Logging** | `include/logger.hpp`, `src/backend/logger.cpp` | `spdlog` multi-sink setup: color console, rotating `logs/net-profiler.log`, rotating `logs/traffic-events.jsonl`, and thread-safe UI ring buffer sink. |
| **Packet Capture & Parsing** | `include/capture.hpp`, `src/backend/capture.cpp`, `include/packet_parse.hpp`, `src/backend/packet_parse.cpp` | Binds dual-stack IPv4 + IPv6 raw sockets (`SIO_RCVALL`) on primary interfaces; bounds-checks IPv4/IPv6/TCP/UDP/ICMP headers and extracts DNS `A`/`AAAA` answer bindings, TLS ClientHello SNI hostnames, and plaintext HTTP request paths + `Host` headers. Signals fallback when unprivileged (`WSAEACCES`). |
| **Process & Kernel Stats** | `include/process_map.hpp`, `src/backend/process_map.cpp` | Polls `GetExtendedTcpTable` (IPv4 & IPv6, excluding `LISTEN`/`TIME_WAIT`) and `GetExtendedUdpTable` to map active endpoints to `PID` + `.exe` basename, verifying `EnableCollection` before reading `GetPerTcpConnectionEStats` RTT/byte counters, and reads NIC counters via `GetIfEntry2` in unprivileged fallback mode. |
| **Flow Profiler** | `include/profiler.hpp`, `src/backend/profiler.cpp` | Thread-safe flow table computing 4 Hz sliding-window ingress/egress byte rates, PPS, mean packet size, packet-size histogram bins, and idle flow eviction. |
| **Clustering** | `include/clustering.hpp`, `src/backend/clustering.cpp` | Classifies flows into behavioral segments (`STREAMING_BULK`, `INTERACTIVE_REALTIME`, `WEB_API_BURST`, `CONTROL_SIGNALING`) and groups them into `Process -> Target Group (Domain or /24)` clusters. |
| **GeoIP Service** | `include/geoip.hpp`, `src/backend/geoip.cpp` | Shared background batch GeoIP worker (`POST ip-api.com/batch`, `/24` prefix caching, `__SELF__` home origin lookup, and 24-city IXP PTR fallback) powering both the Live Global Traffic Map and `tracert` hops. |
| **Diagnostics** | `include/diagnostics.hpp`, `src/backend/traceroute.cpp`, `src/backend/url_probe.cpp` | Dual-stack IPv4/IPv6 per-hop `tracert` (`IcmpSendEcho` / `Icmp6SendEcho2`, 3 probes/hop, PTR reverse-DNS) and `WinHTTP` URL phase timing (`DNS`, `TCP`, `TLS`, `TTFB`). |
| **System Audit & Control** | `include/sys_audit.hpp`, `src/backend/sys_audit.cpp` | Enumerates local listening TCP/UDP ports (`LAN_EXPOSED` vs `LOOPBACK`), dumps Windows DNS resolver cache (`DnsGetCacheDataTable`), lists/switches active IPv4 NIC adapters, runs 1 Hz ICMP pings, and triggers UAC `runas` elevation. |
| **Loopback Server** | `include/server.hpp`, `src/backend/server.cpp` | Serves embedded single-page UI from `build/generated/embedded_ui.hpp` on `127.0.0.1:<port>`, streams 4 Hz `text/event-stream` JSON snapshots at `/api/stream`, and dispatches async `/api/tracert/*`, `/api/probe`, `/api/ping`, `/api/audit/*`, `/api/adapters`, and `/api/elevate` workers. |
| **Entrypoint** | `src/backend/main.cpp` | CLI config parsing, subsystem lifecycle, graceful `Ctrl+C` shutdown, and optional `msedge --app` frameless window launch. |
| **Frontend UI** | `src/frontend/*.ts`, `index.html`, `styles*.css` | Zero-dependency TypeScript visualizer with a subtle classical mineral palette, `− / +` persistent `rem` UI & Canvas zoom (`zoom.ts`), `Both / Ingress / Egress` directional conduits (`canvas_conduits.ts`), drill-down endpoint tree (`cluster_tree.ts`), offline vector Global Hop Map (`world_map.ts`), Diagnostics Studio (`diagnostics_panel.ts`), and sortable/searchable/filterable tables across flows, hops, URL probes, and `spdlog` entries. |

## 3. Threading & Concurrency Model

1. **Capture Thread (`capture.cpp`):** Dedicated blocking `recv()` loop on a 64 KB aligned buffer pushing parsed `PacketSample` records into `FlowProfiler` under a short mutex hold (no heap allocations per packet).
2. **Sampler & Tick Thread (`main.cpp`):** Runs every `tick_interval_ms` (default `250 ms`), refreshes `ProcessMap` every `1000 ms`, computes rate deltas & `ClusterNode` rollups, emits notable events to `traffic-events.jsonl`, and broadcasts the serialized JSON tick to active SSE clients.
3. **HTTP/SSE Server Thread (`server.cpp`):** Non-blocking / `select()`-driven loopback listener serving `/` and maintaining connected SSE client sockets on `127.0.0.1`.

## 4. Behavioral Traffic Segmentation Rules

Each active flow is assigned a `TrafficSegment` per tick using deterministic wire features:
- **`CONTROL_SIGNALING`:** Protocol is ICMP, port is DNS/mDNS/SSDP/NTP (`53`, `5353`, `1900`, `123`), or `packets_per_sec <= 4` with `mean_packet_bytes <= 160` (handshakes/keepalives).
- **`STREAMING_BULK`:** Total throughput `>= 128 KB/s` and `mean_packet_bytes >= 900` (high MTU utilization media, downloads, bulk transfers).
- **`INTERACTIVE_REALTIME`:** `packets_per_sec >= 15` and `mean_packet_bytes < 450` (VoIP, gaming, SSH/RPC, low-latency telemetry).
- **`WEB_API_BURST`:** All remaining active application data flows (HTTPS/API request-response bursts).

## 5. Build Pipeline (`build.cmd`)

1. `tsc -p tsconfig.json` type-checks and compiles `src/frontend/*.ts` -> `build/ui/*.js`.
2. `node tools/embed_ui.js` bundles `styles.css` and `build/ui/*.js` into `index.html` and emits `build/generated/embedded_ui.hpp` as a C++ `uint8_t[]` byte array (avoiding MSVC's 16 KB string literal limit).
3. MSVC `vcvars64.bat` + `cl.exe /std:c++20 /O2 /EHsc /utf-8` compiles `src/backend/*.cpp` against `third_party/spdlog/include`, linking `ws2_32.lib` and `iphlpapi.lib` into `net-profiler.exe`.
