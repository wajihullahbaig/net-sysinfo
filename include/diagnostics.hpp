#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace netprof {

struct ResolvedTarget {
    bool ok = false;
    bool is_ipv6 = false;
    std::string input;
    std::string resolved_ip;
    std::string canonical_host;
    std::string error;
};

struct TraceHopDetail {
    uint8_t ttl = 0;
    bool reached = false;
    bool timed_out = false;
    uint8_t sent = 3;
    uint8_t received = 0;
    uint8_t loss_pct = 100;
    uint8_t reply_ttl = 0;
    std::array<double, 3> probes_ms{-1.0, -1.0, -1.0};
    double min_ms = 0.0;
    double avg_ms = 0.0;
    double max_ms = 0.0;
    double jitter_ms = 0.0;
    bool has_geo = false;
    double lat = 0.0;
    double lon = 0.0;
    std::string city;
    std::string country;
    std::string isp;
    std::string address;
    std::string hostname;
    std::string zone;
    std::string icmp_status;
};

struct UrlProbeResult {
    bool ok = false;
    uint16_t status_code = 0;
    double dns_ms = 0.0;
    double connect_ms = 0.0;
    double tls_ms = 0.0;
    double ttfb_ms = 0.0;
    double total_ms = 0.0;
    std::string normalized_url;
    std::string resolved_ip;
    std::string status_text;
    std::string server_header;
    std::string error;
};

ResolvedTarget resolve_trace_target(std::string_view raw_target);
TraceHopDetail probe_trace_hop(std::string_view resolved_ip, uint8_t ttl, uint32_t timeout_ms = 500);
UrlProbeResult run_url_probe(std::string_view raw_url, uint32_t timeout_ms = 7000);

std::string serialize_resolved_target_json(const ResolvedTarget& rt);
std::string serialize_trace_hop_json(const TraceHopDetail& hop);
std::string serialize_probe_json(const UrlProbeResult& res);

} // namespace netprof
