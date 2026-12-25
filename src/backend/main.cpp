#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "capture.hpp"
#include "clustering.hpp"
#include "contracts.hpp"
#include "geoip.hpp"
#include "logger.hpp"
#include "process_map.hpp"
#include "profiler.hpp"
#include "server.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_shutdown_requested{false};

BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        g_shutdown_requested.store(true);
        return TRUE;
    }
    return FALSE;
}

netprof::ProfilerConfig parse_cli(int argc, char* argv[]) {
    netprof::ProfilerConfig cfg;
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg == "--no-window") {
            cfg.open_app_window = false;
        } else if (arg == "--port" && i + 1 < argc) {
            cfg.http_port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (arg == "--duration" && i + 1 < argc) {
            cfg.run_duration_sec = static_cast<uint32_t>(std::atoi(argv[++i]));
        } else if (arg == "--log-dir" && i + 1 < argc) {
            cfg.log_dir = argv[++i];
        } else if (arg == "--ip" && i + 1 < argc) {
            in_addr addr{};
            if (inet_pton(AF_INET, argv[++i], &addr) == 1) {
                cfg.bind_ipv4_host_order = ntohl(addr.s_addr);
            }
        }
    }
    return cfg;
}

void launch_app_window(uint16_t port) {
    const std::string url = "http://127.0.0.1:" + std::to_string(port);
    const char* edge_paths[] = {
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"
    };

    for (const char* edge : edge_paths) {
        if (std::filesystem::exists(edge)) {
            std::string cmd = "\"" + std::string(edge) + "\" --app=" + url + " --window-size=1420,900";
            STARTUPINFOA si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                netprof::logger::info("UI", "Opened frameless desktop app window at " + url);
                return;
            }
        }
    }
    ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    netprof::logger::info("UI", "Opened default browser at " + url);
}

void emit_summary_jsonl(const netprof::ProfileTick& tick) {
    char line[512];
    std::snprintf(line, sizeof(line),
                  "{\"ts\":%llu,\"event\":\"summary\",\"mode\":\"%s\","
                  "\"inBps\":%llu,\"outBps\":%llu,\"inPps\":%u,\"outPps\":%u,"
                  "\"flows\":%u,\"clusters\":%u,\"processes\":%u}",
                  static_cast<unsigned long long>(tick.timestamp_epoch_ms),
                  netprof::capture_mode_to_string(tick.capture_mode),
                  static_cast<unsigned long long>(tick.total_bytes_in_per_sec),
                  static_cast<unsigned long long>(tick.total_bytes_out_per_sec),
                  tick.total_packets_in_per_sec, tick.total_packets_out_per_sec,
                  tick.active_flows, tick.active_clusters, tick.active_processes);
    netprof::logger::write_jsonl(line);
}

} // namespace

int main(int argc, char* argv[]) {
    const netprof::ProfilerConfig cfg = parse_cli(argc, argv);

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    if (!netprof::logger::init(cfg)) {
        std::fprintf(stderr, "Failed to initialize spdlog directory: %s\n", cfg.log_dir.c_str());
        WSACleanup();
        return 1;
    }

    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    netprof::geoip_start();

    netprof::HttpSseServer server;
    if (!server.start(cfg.http_port)) {
        netprof::logger::shutdown();
        WSACleanup();
        return 1;
    }

    netprof::ProcessMapper proc_mapper;
    netprof::FlowProfiler profiler(cfg);
    netprof::PacketCapturer capturer;

    std::atomic<uint32_t> active_ip{cfg.bind_ipv4_host_order != 0
                                        ? cfg.bind_ipv4_host_order
                                        : netprof::detect_primary_ipv4()};
    std::atomic<bool> raw_active{false};
    std::mutex capture_switch_mutex;

    auto start_capture_on = [&](uint32_t ip) -> bool {
        std::lock_guard<std::mutex> lock(capture_switch_mutex);
        active_ip.store(ip);
        server.set_active_ip(ip);
        const bool ok = capturer.start(
            ip,
            [&profiler](const netprof::PacketSample& pkt) { profiler.ingest_packet(pkt); },
            [&profiler](const netprof::DnsAnswerBinding& ans) { profiler.ingest_dns_answer(ans); });
        raw_active.store(ok);
        netprof::logger::info("APP", "Active adapter set to " + netprof::format_ipv4_host(ip) +
                                     (ok ? " (RAW_PACKET)" : " (IPHLPAPI_FALLBACK)"));
        return true;
    };

    start_capture_on(active_ip.load());
    server.set_control_handlers(
        [&](uint32_t new_ip) { return start_capture_on(new_ip); },
        []() { g_shutdown_requested.store(true); });
    proc_mapper.refresh(raw_active.load());

    if (cfg.open_app_window) {
        launch_app_window(server.bound_port());
    }

    const uint64_t start_ms = GetTickCount64();
    uint64_t last_proc_refresh_ms = start_ms;
    uint32_t tick_counter = 0;

    while (!g_shutdown_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(cfg.tick_interval_ms));
        const uint64_t now_ms = GetTickCount64();

        if (cfg.run_duration_sec > 0 && (now_ms - start_ms) >= static_cast<uint64_t>(cfg.run_duration_sec) * 1000ULL) {
            netprof::logger::info("APP", "Reached configured run duration; stopping cleanly");
            break;
        }

        const bool is_raw = raw_active.load();
        if (now_ms - last_proc_refresh_ms >= cfg.proc_refresh_ms) {
            proc_mapper.refresh(is_raw);
            last_proc_refresh_ms = now_ms;
        }

        const auto mode = is_raw ? netprof::CaptureMode::RawPacket : netprof::CaptureMode::IpHelperFallback;
        const netprof::ProfileTick tick = profiler.build_tick(mode, active_ip.load(), proc_mapper);
        const std::string payload = netprof::serialize_tick_json(tick);
        server.broadcast_tick(payload);

        if (++tick_counter % 8 == 0) {
            emit_summary_jsonl(tick);
        }
    }

    capturer.stop();
    server.stop();
    netprof::geoip_stop();
    netprof::logger::info("APP", "Shutdown complete");
    netprof::logger::shutdown();
    WSACleanup();
    return 0;
}
