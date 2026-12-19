# Goal

Achieve a deep, lightweight, and insightful realtime network traffic profiler and visualizer for Windows:
- **Packet & Kernel Network Telemetry:** Dig into system packet-level data (Winsock2 Raw Sockets `SIO_RCVALL` for IPv4/TCP/UDP/ICMP headers, TCP flags, packet sizes, DNS queries, and TLS SNI domains) enriched with Windows IP Helper (`iphlpapi`) process attribution (`PID`, executable name) and kernel TCP RTT statistics, with seamless unprivileged fallback.
- **Activity Segmentation & Clustering UI:** Visualize live network profiles grouped into behavioral traffic segments (`STREAMING_BULK`, `INTERACTIVE_REALTIME`, `WEB_API_BURST`, `CONTROL_SIGNALING`) and topological entity clusters (`Process` -> `Domain / /24 Subnet` -> `Flows`).
- **Self-Contained Delivery:** Compile native C++20 (`cl.exe` + `spdlog`) and strict TypeScript (HTML5 Canvas 2D + CSS) into a single standalone `net-profiler.exe` with structured rotating logs (`logs/net-profiler.log` and `logs/traffic-events.jsonl`).

---

# Unified AI Development Guidelines & Guardrails

This file serves as the single source of truth for all AI-assisted coding in this repository.

## Table of Contents

1. [Interactive Guardrails](#1-interactive-guardrails)
2. [Core Coding Guardrails](#2-core-coding-guardrails)
3. [Design Principles & Constraints (HARD RULE)](#3-design-principles--constraints-hard-rule)
4. [Readability & Conciseness](#4-readability--conciseness)
5. [File Size & Modularization](#5-file-size--modularization)
6. [No Speculative Corner Cases](#6-no-speculative-corner-cases)
7. [Non-Bloating Comments](#7-non-bloating-comments)
8. [Documentation Maintenance](#8-documentation-maintenance)

---

## 1. Interactive Guardrails

Keep the user in control of architectural, dependency, and public-contract decisions.

- **Approval before architecture or dependency shifts:** Propose file splits, core struct/interface signatures, and any new third-party dependency before introducing them, and wait for user confirmation.
- **Hard stops requiring re-confirmation:**
  1. **File split limit:** Any change that would push a file past **500 lines** (see section 5).
  2. **Methodology:** Any unrequested change to flow clustering rules, capture semantics, or telemetry aggregation windows.
  3. **Dependencies:** Introducing any third-party package beyond approved build tools (`typescript` devDependency and header-only `spdlog`).
  4. **Public surface:** Deleting or breaking documented SSE / JSONL contracts in `DATA_CONTRACT.md`.

## 2. Core Coding Guardrails

- **Respect user intent:** Implement what was requested with zero speculative abstractions, unused flags, or framework bloat.
- **Modern, typed C++20 & TypeScript:**
  - **C++20 (`MSVC /std:c++20 /W4`):** Use fixed-width integer types (`uint32_t`, `uint16_t`), RAII ownership, `std::span` / explicit bounds checking on raw packet buffers, and `spdlog` for all diagnostics and structured event logging.
  - **TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`):** Explicit interfaces for all wire payloads and UI state; avoid `any`.
- **Less bloat & KISS:** Prefer Win32 system APIs (`ws2_32.lib`, `iphlpapi.lib`), the C++20 standard library, and browser-native Canvas/SSE APIs. No abstraction before the third occurrence.
- **Correctness first:** Bounds-check every network header offset (`IHL`, TCP data offset, DNS pointers, TLS record/extension lengths) before reading wire bytes. Never silently drop accounting metrics.
- **Config over hardcoding:** Ports, tick intervals, log paths, rotation limits, and clustering thresholds belong in `ProfilerConfig` with clear defaults and CLI overrides.
- **Dead code and cleanup:** Remove unused includes/imports, dead variables, and debug prints immediately when touching a module.

## 3. Design Principles & Constraints (HARD RULE)

> **HARD RULE:** Refactor to the principle FIRST, then change behavior.

1. **Separation of Concerns:** Keep packet capture, kernel process mapping, flow aggregation, behavioral clustering, HTTP/SSE serving, logging, and Canvas rendering in distinct modules.
2. **Encapsulation / Information Hiding:** Small, stable module headers; hide Win32 socket and table internals inside `.cpp` translation units.
3. **High Cohesion + Loose Coupling:** Modules communicate through plain data structs defined in `include/contracts.hpp` and `src/frontend/contracts.ts`.
4. **DRY:** One authoritative definition of wire schemas and segment classifications.
5. **Single Responsibility:** One reason to change per module (`capture.cpp`, `process_map.cpp`, `profiler.cpp`, `clustering.cpp`, `server.cpp`, `logger.cpp`).
6. **YAGNI:** No speculative plugin hooks or unused extension hierarchies.

## 4. Readability & Conciseness

- **Functions stay concise:** One responsibility per function, targeting **<= 50 lines** with shallow nesting (<= 2-3 levels) using guard clauses and early returns.
- **Classes stay concise:** Single well-defined responsibility, targeting **<= 200 lines** and **<= 8 public methods**.
- **Naming over comments:** Self-explanatory identifiers (`bytes_in_per_sec`, `dominant_segment`, `extract_tls_sni`, not `b1`, `seg`, `parse2`).

## 5. File Size & Modularization

- **500-line ceiling:** Every `.cpp`, `.hpp`, `.ts`, and `.css` source file stays strictly under **500 lines** (targeting 100-300 lines per cohesive unit).
- **Split by responsibility:** Group by domain role (`capture`, `process_map`, `profiler`, `clustering`, `server`, `logger`, `canvas_clusters`, `canvas_timeline`, `inspector`, `log_drawer`).

## 6. No Speculative Corner Cases

- Handle real wire conditions (truncated packets, non-Admin `WSAEACCES` fallback, disconnected SSE clients) explicitly with clear `spdlog` diagnostics.
- Never use bare `catch (...)` that swallows errors silently, and do not add defensive branches for impossible internal states.

## 7. Non-Bloating Comments

- Comments explain **why** (e.g., `SIO_RCVALL` binding constraints or TLS ClientHello offset invariants), never **what**.
- No ASCII section banners, `# imports` markers, changelog headers, or commented-out dead code.

## 8. Documentation Maintenance

- **Update in the same turn:** Keep architecture and schema docs synchronized whenever module boundaries, CLI options, or wire contracts change.
- **`design.md`:** System architecture, threading model, capture pipeline, clustering logic, and single-binary build flow.
- **`DATA_CONTRACT.md`:** Exact C++ -> SSE JSON -> TypeScript and `traffic-events.jsonl` data contracts.
