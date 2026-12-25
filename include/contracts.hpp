#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace netprof {

constexpr uint8_t kTcpFlagFin = 0x01;
constexpr uint8_t kTcpFlagSyn = 0x02;
constexpr uint8_t kTcpFlagRst = 0x04;
constexpr uint8_t kTcpFlagPsh = 0x08;
constexpr uint8_t kTcpFlagAck = 0x10;

enum class CaptureMode : uint8_t {
    RawPacket = 0,
    IpHelperFallback = 1
};

enum class TrafficSegment : uint8_t {
    ControlSignaling = 0,
    InteractiveRealtime = 1,
    WebApiBurst = 2,
    StreamingBulk = 3
};

struct ProfilerConfig {
    uint16_t http_port = 7890;
    uint32_t tick_interval_ms = 250;
    uint32_t proc_refresh_ms = 1000;
    uint32_t flow_idle_timeout_ms = 15000;
    uint32_t bind_ipv4_host_order = 0;
    std::string log_dir = "logs";
    size_t log_max_bytes = 5 * 1024 * 1024;
    size_t log_max_files = 2;
    bool enable_jsonl = true;
    bool open_app_window = true;
    uint32_t run_duration_sec = 0;
    uint64_t egress_alert_bps = 512 * 1024;
    uint32_t high_rtt_alert_ms = 150;
};

struct FlowKey {
    uint32_t local_ip = 0;
    uint32_t remote_ip = 0;
    uint16_t local_port = 0;
    uint16_t remote_port = 0;
    uint8_t protocol = 0;

    bool operator==(const FlowKey& other) const = default;
};

struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept {
        uint64_t h = 14695981039346656037ULL;
        auto mix = [&h](uint64_t v) {
            h ^= v;
            h *= 1099511628211ULL;
        };
        mix(k.local_ip);
        mix(k.remote_ip);
        mix((static_cast<uint64_t>(k.local_port) << 16) | k.remote_port);
        mix(k.protocol);
        return static_cast<size_t>(h);
    }
};

struct PacketSample {
    uint64_t timestamp_ms = 0;
    FlowKey key{};
    uint16_t packet_bytes = 0;
    uint8_t tcp_flags = 0;
    uint8_t ttl = 0;
    bool is_outbound = false;
    bool is_ipv6 = false;
    char remote_ip_str[64]{};
    char hostname[128]{};
    char http_path[192]{};
};

struct DnsAnswerBinding {
    uint32_t ip_key = 0;
    bool is_ipv6 = false;
    char ip_str[64]{};
    char domain[128]{};
};

struct ProcessSocketRecord {
    FlowKey key{};
    uint32_t pid = 0;
    std::string process_name;
    std::string ipv6_label;
    uint32_t rtt_ms = 0;
    uint64_t kernel_bytes_in = 0;
    uint64_t kernel_bytes_out = 0;
    bool has_estats = false;
    bool is_established = false;
};

struct FlowSnapshot {
    FlowKey key{};
    uint32_t pid = 0;
    std::string process_name;
    std::string remote_ip_str;
    std::string domain;
    std::string target_group;
    std::string url;
    TrafficSegment segment = TrafficSegment::ControlSignaling;
    uint64_t bytes_in_per_sec = 0;
    uint64_t bytes_out_per_sec = 0;
    uint64_t total_bytes = 0;
    uint32_t packets_per_sec = 0;
    uint16_t mean_packet_bytes = 0;
    uint32_t rtt_ms = 0;
    uint8_t ttl = 0;
    uint8_t tcp_flags_seen = 0;
    bool has_geo = false;
    double geo_lat = 0.0;
    double geo_lon = 0.0;
    std::string geo_city;
    std::string geo_country;
    std::string geo_isp;
};

struct ClusterNode {
    std::string id;
    std::string process_name;
    uint32_t pid = 0;
    std::string target_group;
    TrafficSegment dominant_segment = TrafficSegment::ControlSignaling;
    uint64_t bytes_in_per_sec = 0;
    uint64_t bytes_out_per_sec = 0;
    uint32_t packets_per_sec = 0;
    uint32_t flow_count = 0;
    uint32_t avg_rtt_ms = 0;
};

struct LogRecord {
    uint64_t seq = 0;
    uint64_t timestamp_ms = 0;
    std::string level;
    std::string tag;
    std::string message;
};

struct EndpointSummary {
    std::string host;
    std::string remote_ip;
    std::string url;
    std::string top_process;
    TrafficSegment dominant_segment = TrafficSegment::ControlSignaling;
    uint64_t bytes_in_per_sec = 0;
    uint64_t bytes_out_per_sec = 0;
    uint64_t peak_bps = 0;
    uint64_t total_bytes = 0;
    uint32_t packets_per_sec = 0;
    uint32_t flow_count = 0;
    uint32_t process_count = 0;
};

struct TrafficAlert {
    uint64_t seq = 0;
    uint64_t timestamp_ms = 0;
    std::string kind;
    std::string severity;
    std::string process_name;
    std::string endpoint;
    std::string detail;
};

struct ProfileTick {
    uint64_t timestamp_epoch_ms = 0;
    uint64_t uptime_sec = 0;
    CaptureMode capture_mode = CaptureMode::RawPacket;
    uint32_t local_ip_host_order = 0;
    bool has_origin_geo = false;
    double origin_lat = 0.0;
    double origin_lon = 0.0;
    std::string origin_city;
    std::string origin_country;
    uint64_t total_bytes_in_per_sec = 0;
    uint64_t total_bytes_out_per_sec = 0;
    uint32_t total_packets_in_per_sec = 0;
    uint32_t total_packets_out_per_sec = 0;
    uint32_t active_flows = 0;
    uint32_t active_clusters = 0;
    uint32_t active_processes = 0;
    std::array<uint32_t, 4> packet_size_bins{};
    std::array<uint64_t, 4> segment_bytes_per_sec{};
    std::vector<ClusterNode> clusters;
    std::vector<FlowSnapshot> flows;
    std::vector<EndpointSummary> top_endpoints;
    std::vector<TrafficAlert> alerts;
    std::vector<LogRecord> recent_logs;
};

inline const char* capture_mode_to_string(CaptureMode mode) noexcept {
    return mode == CaptureMode::RawPacket ? "RAW_PACKET" : "IPHLPAPI_FALLBACK";
}

inline const char* segment_to_string(TrafficSegment seg) noexcept {
    switch (seg) {
        case TrafficSegment::ControlSignaling:    return "CONTROL_SIGNALING";
        case TrafficSegment::InteractiveRealtime: return "INTERACTIVE_REALTIME";
        case TrafficSegment::WebApiBurst:         return "WEB_API_BURST";
        case TrafficSegment::StreamingBulk:       return "STREAMING_BULK";
    }
    return "CONTROL_SIGNALING";
}

inline const char* protocol_to_string(uint8_t proto) noexcept {
    switch (proto) {
        case 6:  return "TCP";
        case 17: return "UDP";
        case 1:  return "ICMP";
        default: return "OTHER";
    }
}

inline uint32_t hash_ipv6_key(const uint8_t bytes[16]) noexcept {
    uint32_t h = 2166136261U;
    for (int i = 0; i < 16; ++i) {
        h = (h ^ bytes[i]) * 16777619U;
    }
    return (h == 0 || h == 0x7F000001U) ? 0xFE000001U : h;
}

inline std::string format_ipv4_host(uint32_t ip) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
             (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU);
    return std::string(buf);
}

inline std::string format_ipv4_subnet24(uint32_t ip) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u.%u.%u.0/24",
             (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU);
    return std::string(buf);
}

inline std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c >= 0x20) {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

} // namespace netprof
