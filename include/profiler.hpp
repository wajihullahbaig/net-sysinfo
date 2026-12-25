#pragma once

#include "contracts.hpp"
#include "process_map.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace netprof {

class FlowProfiler {
public:
    explicit FlowProfiler(const ProfilerConfig& cfg);
    ~FlowProfiler();

    FlowProfiler(const FlowProfiler&) = delete;
    FlowProfiler& operator=(const FlowProfiler&) = delete;

    void ingest_packet(const PacketSample& pkt);
    void ingest_dns_answer(const DnsAnswerBinding& ans);
    ProfileTick build_tick(CaptureMode mode, uint32_t local_ip, const ProcessMapper& proc_mapper);

private:
    struct FlowEntry {
        FlowKey key{};
        uint64_t last_seen_ms = 0;
        uint64_t window_bytes_in = 0;
        uint64_t window_bytes_out = 0;
        uint64_t total_bytes = 0;
        uint32_t window_packets = 0;
        double smooth_bps_in = 0.0;
        double smooth_bps_out = 0.0;
        double smooth_pps = 0.0;
        uint16_t mean_packet_bytes = 0;
        uint8_t ttl = 0;
        uint8_t tcp_flags_seen = 0;
        uint64_t prev_kernel_in = 0;
        uint64_t prev_kernel_out = 0;
        bool has_prev_kernel = false;
        bool domain_from_wire = false;
        std::string remote_ip_str;
        std::string domain;
        std::string http_path;
    };

    struct EndpointHistory {
        std::string remote_ip;
        std::string url;
        std::string top_process;
        TrafficSegment dominant_segment = TrafficSegment::ControlSignaling;
        uint64_t session_bytes = 0;
        uint64_t peak_bps = 0;
        uint64_t last_seen_ms = 0;
    };

    void enqueue_reverse_dns(uint32_t ipv4_host_order);
    void reverse_dns_loop();
    void update_fallback_flows(double dt_sec, uint32_t local_ip, const ProcessMapper& proc_mapper,
                               uint64_t& nic_bps_in, uint64_t& nic_bps_out,
                               uint32_t& nic_pps_in, uint32_t& nic_pps_out);
    std::vector<EndpointSummary> rollup_top_endpoints(const std::vector<FlowSnapshot>& flows,
                                                      double dt_sec, uint64_t now_ms);
    void evaluate_alerts(const std::vector<FlowSnapshot>& flows, uint64_t now_ms);
    void push_alert(uint64_t now_ms, std::string_view kind, std::string_view severity,
                    std::string_view proc, std::string_view endpoint, std::string_view detail);

    ProfilerConfig cfg_;
    uint64_t start_tick_ms_ = 0;
    uint64_t last_tick_ms_ = 0;

    std::mutex mutex_;
    std::unordered_map<FlowKey, FlowEntry, FlowKeyHash> flows_;
    std::unordered_map<uint32_t, std::string> ip_domains_;
    std::unordered_set<uint32_t> wire_named_ips_;
    std::array<uint32_t, 4> window_size_bins_{};
    uint32_t window_pkts_in_ = 0;
    uint32_t window_pkts_out_ = 0;

    InterfaceCounters prev_nic_{};
    bool has_prev_nic_ = false;

    std::unordered_map<std::string, EndpointHistory> endpoint_history_;
    std::unordered_map<std::string, uint64_t> alert_cooldowns_;
    std::deque<TrafficAlert> recent_alerts_;
    uint64_t next_alert_seq_ = 0;

    std::mutex dns_mutex_;
    std::condition_variable dns_cv_;
    std::deque<uint32_t> dns_queue_;
    std::unordered_set<uint32_t> dns_attempted_;
    std::atomic<bool> stop_dns_{false};
    std::thread dns_worker_;
};

} // namespace netprof
