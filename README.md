# net-sysinfo (`net-profiler.exe`)

A lightweight, self-contained realtime Windows network traffic profiler and activity-cluster visualizer built with **C++20** (`MSVC` + `spdlog` + Win32 `Winsock2` / `iphlpapi`) and **strict TypeScript** (60 FPS HTML5 Canvas 2D + SSE telemetry HUD), compiled into a **single standalone executable**.

![Net-Profiler](net-profiler.png)

## Highlights

- **Zero Drivers Required:** Uses Windows raw sockets (`SIO_RCVALL`) when run as Administrator to inspect IPv4/TCP/UDP/ICMP headers, TCP flags, packet lengths, DNS queries, and TLS ClientHello SNI hostnames — with automatic unprivileged `iphlpapi` fallback when run as a standard user.
- **Process & Kernel Telemetry:** Maps active flows to owning `PID` and `.exe` process names (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and reads kernel TCP RTT (`GetPerTcpConnectionEStats`).
- **Directional Cluster Map & Drill-Down Tree:** Separates **Ingress (`↓` Steel Blue)** and **Egress (`↑` Muted Copper)** traffic lanes with directional arrowheads and selector modes (`Both`, `Ingress`, `Egress`), persistent **`− / +` UI & Canvas Zoom** (`85%–175%`), and an interactive `Process -> Segment -> Cluster -> Flow` tree.
- **Global Route Tracer (`tracert`) & URL Connectivity Probe:** Built-in Diagnostics Studio featuring a self-contained **Global Hop Geolocation World Map**, 3-probe per-hop ICMP route telemetry (min/avg/max/jitter, `+Δ` link jump, loss %, PTR hostnames, city/ISP), and a native `WinHTTP` URL timing waterfall (`DNS`, `TCP Connect`, `TLS Handshake`, `HTTP TTFB`).
- **Sortable, Searchable, Filterable Tables:** Every table (Deep Flow Inspector, Traceroute Hops, URL Probe History, and `spdlog` Console) supports live search, multi-criteria filtering, and ascending/descending column sorting.
- **Observed URLs (IPv4, IPv6 & QUIC):** In elevated (`RAW PACKET`) mode, flows show `https://<host>` from IPv4/IPv6 TLS SNI and DNS `A`/`AAAA` response answers (covering QUIC/HTTP3 UDP 443 too), plus full `http://<host>/<path>` for plaintext HTTP; click any URL to run a connectivity probe, or tick **Has URL** to filter. HTTPS paths are encrypted and never visible.
- **High-Traffic Sites & IPs, Alerts & Time-Machine:** Track cumulative heavy-hitter websites/IPs across processes, click anywhere on the 60s Throughput Timeline to rewind and inspect past spikes, export any table to CSV/JSON, and monitor Egress/RTT/TCP-RST alerts.
- **Dedicated Global Traffic Map View:** Switch between **Cluster & Flows** and **Global Traffic Map** in the top bar to watch live outgoing (`↑` Copper) and returning (`↓` Steel Blue) geodesic traffic arcs between your Home City and remote servers worldwide, measure great-circle distances (`km`), isolate any process from the reach tree, and overlay live `tracert` intermediate router hops directly onto the map.
- **Live Ping Monitor, Ports/DNS Audit & NIC Controls:** Monitor up to 3 hosts at 1 Hz with live jitter sparklines, audit open listening ports (`LAN EXPOSED` vs `LOOPBACK`) and Windows DNS cache, switch active IPv4 adapters live, or click **⚡ Elevate** to relaunch via UAC into raw packet mode.
- **Structured `spdlog` Logging:** Multi-sink logging to console, rotating `logs/net-profiler.log`, structured `logs/traffic-events.jsonl`, and an interactive live log drawer inside the UI.

## Build

Requires Visual Studio (MSVC C++20 + Windows 10/11 SDK), Git, and Node.js:

```bat
git clone --depth 1 --branch v1.15.1 https://github.com/gabime/spdlog.git third_party/spdlog
npm install
build.cmd
```

This compiles `src/frontend/*.ts`, embeds the single-page UI into `build/generated/embedded_ui.hpp`, and builds standalone `net-profiler.exe`.

## Run

- **Full Packet-Level Mode (Recommended):** Run `net-profiler.exe` from an **Administrator** terminal (or right-click → _Run as administrator_) to enable `SIO_RCVALL` raw packet capture, TCP flag inspection, and passive DNS/TLS-SNI hostname discovery.
- **Standard User Mode:** Run `net-profiler.exe` directly without elevation; it automatically falls back to Win32 `iphlpapi` socket tables, unicast PTR reverse-DNS, and live NIC counters.

### CLI Options

```text
net-profiler.exe [--port 7890] [--ip <A.B.C.D>] [--log-dir logs] [--no-window] [--duration <sec>]
```

- `--port <N>`: Loopback HTTP/SSE port on `127.0.0.1` (default `7890`).
- `--ip <A.B.C.D>`: Explicit local IPv4 interface to bind for raw packet capture (auto-detected by default).
- `--log-dir <path>`: Directory for rotating `net-profiler.log` and `traffic-events.jsonl` (default `logs`).
- `--no-window`: Serve on `http://127.0.0.1:<port>` without auto-launching a frameless Edge app window.
- `--duration <sec>`: Automatically exit cleanly after `<sec>` seconds (`0` = run until `Ctrl+C`).

## Architecture & Contracts

- [design.md](design.md) — Module boundaries, threading model, and segmentation rules.
- [DATA_CONTRACT.md](DATA_CONTRACT.md) — Internal structs, 4 Hz SSE JSON schema, and JSONL event schema.
- [AEGNTS.md](AEGNTS.md) — Engineering principles and repository guardrails.
