#include "clustering.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <unordered_map>

namespace netprof {
namespace {

bool is_control_port(uint16_t port) noexcept {
    return port == 53 || port == 5353 || port == 1900 || port == 123 || port == 67 || port == 68;
}

bool looks_ephemeral_cdn_shard(std::string_view label) noexcept {
    if (label.size() < 10) {
        return false;
    }
    size_t digits_or_hyphens = 0;
    for (char c : label) {
        if (std::isdigit(static_cast<unsigned char>(c)) != 0 || c == '-') {
            ++digits_or_hyphens;
        }
    }
    return digits_or_hyphens * 3 >= label.size();
}

std::string format_tcp_flags(uint8_t flags) {
    std::string out;
    if (flags & kTcpFlagSyn) out.push_back('S');
    if (flags & kTcpFlagPsh) out.push_back('P');
    if (flags & kTcpFlagAck) out.push_back('A');
    if (flags & kTcpFlagFin) out.push_back('F');
    if (flags & kTcpFlagRst) out.push_back('R');
    return out;
}

struct ClusterAccumulator {
    ClusterNode node;
    std::array<uint64_t, 4> seg_bytes{};
    std::array<uint32_t, 4> seg_flows{};
    uint64_t rtt_sum = 0;
    uint32_t rtt_count = 0;
};

} // namespace

TrafficSegment classify_flow_segment(const FlowSnapshot& flow) noexcept {
    if (flow.key.protocol == 1 ||
        is_control_port(flow.key.remote_port) ||
        is_control_port(flow.key.local_port)) {
        return TrafficSegment::ControlSignaling;
    }

    const uint64_t total_bps = flow.bytes_in_per_sec + flow.bytes_out_per_sec;
    if (flow.packets_per_sec <= 4 && flow.mean_packet_bytes <= 160 && total_bps < 2048) {
        return TrafficSegment::ControlSignaling;
    }
    if (total_bps >= 131072 && flow.mean_packet_bytes >= 900) {
        return TrafficSegment::StreamingBulk;
    }
    if (flow.packets_per_sec >= 15 && flow.mean_packet_bytes > 0 && flow.mean_packet_bytes < 450) {
        return TrafficSegment::InteractiveRealtime;
    }
    return TrafficSegment::WebApiBurst;
}

// Collapses noisy numeric CDN edge prefixes (e.g. rr3---sn-4g5e.googlevideo.com -> *.googlevideo.com)
// so related media/API streams group into a single visual cluster node.
std::string compute_target_group(std::string_view domain, uint32_t remote_ip) {
    if (domain.empty()) {
        return format_ipv4_subnet24(remote_ip);
    }

    const size_t first_dot = domain.find('.');
    if (first_dot != std::string_view::npos) {
        const std::string_view rest = domain.substr(first_dot + 1);
        if (rest.find('.') != std::string_view::npos &&
            looks_ephemeral_cdn_shard(domain.substr(0, first_dot))) {
            return "*." + std::string(rest);
        }
    }
    return std::string(domain);
}

// wire_host must come from TLS SNI or an HTTP Host header; PTR names are router/CDN labels, not site URLs.
std::string compute_flow_url(const FlowKey& key, std::string_view wire_host, std::string_view http_path) {
    const bool is_tcp = key.protocol == 6;
    const bool is_quic = key.protocol == 17 && key.remote_port == 443;
    if (!is_tcp && !is_quic) {
        return {};
    }

    if (is_tcp && !http_path.empty()) {
        const std::string host = wire_host.empty() ? format_ipv4_host(key.remote_ip) : std::string(wire_host);
        const std::string port = key.remote_port == 80 ? "" : ":" + std::to_string(key.remote_port);
        return "http://" + host + port + std::string(http_path);
    }
    if (wire_host.empty()) {
        return {};
    }

    const std::string host(wire_host);
    switch (key.remote_port) {
        case 443:  return "https://" + host;
        case 80:   return "http://" + host;
        case 8443: return "https://" + host + ":8443";
        case 8080: return "http://" + host + ":8080";
        default:   return {};
    }
}

std::vector<ClusterNode> build_activity_clusters(const std::vector<FlowSnapshot>& flows) {
    std::unordered_map<std::string, ClusterAccumulator> groups;
    groups.reserve(flows.size());

    for (const auto& f : flows) {
        const std::string proc = f.process_name.empty() ? "system" : f.process_name;
        const std::string cid = proc + "|" + f.target_group;
        auto& acc = groups[cid];
        if (acc.node.id.empty()) {
            acc.node.id = cid;
            acc.node.process_name = proc;
            acc.node.pid = f.pid;
            acc.node.target_group = f.target_group;
        }
        acc.node.bytes_in_per_sec += f.bytes_in_per_sec;
        acc.node.bytes_out_per_sec += f.bytes_out_per_sec;
        acc.node.packets_per_sec += f.packets_per_sec;
        acc.node.flow_count += 1;

        const auto seg_idx = static_cast<size_t>(f.segment);
        acc.seg_bytes[seg_idx] += f.bytes_in_per_sec + f.bytes_out_per_sec;
        acc.seg_flows[seg_idx] += 1;
        if (f.rtt_ms > 0) {
            acc.rtt_sum += f.rtt_ms;
            acc.rtt_count += 1;
        }
    }

    std::vector<ClusterNode> out;
    out.reserve(groups.size());
    for (auto& [_, acc] : groups) {
        size_t best_seg = 0;
        for (size_t i = 1; i < 4; ++i) {
            const bool higher_bytes = acc.seg_bytes[i] > acc.seg_bytes[best_seg];
            const bool tied_bytes_more_flows =
                acc.seg_bytes[i] == acc.seg_bytes[best_seg] && acc.seg_flows[i] > acc.seg_flows[best_seg];
            if (higher_bytes || tied_bytes_more_flows) {
                best_seg = i;
            }
        }
        acc.node.dominant_segment = static_cast<TrafficSegment>(best_seg);
        if (acc.rtt_count > 0) {
            acc.node.avg_rtt_ms = static_cast<uint32_t>(acc.rtt_sum / acc.rtt_count);
        }
        out.push_back(std::move(acc.node));
    }

    std::sort(out.begin(), out.end(), [](const ClusterNode& a, const ClusterNode& b) {
        const uint64_t ta = a.bytes_in_per_sec + a.bytes_out_per_sec;
        const uint64_t tb = b.bytes_in_per_sec + b.bytes_out_per_sec;
        if (ta != tb) return ta > tb;
        if (a.packets_per_sec != b.packets_per_sec) return a.packets_per_sec > b.packets_per_sec;
        return a.flow_count > b.flow_count;
    });

    if (out.size() > 64) {
        out.resize(64);
    }
    return out;
}

std::vector<TrafficAlert> detect_flow_alerts(const std::vector<FlowSnapshot>& flows,
                                             uint64_t egress_bps_threshold, uint32_t high_rtt_ms) {
    std::vector<TrafficAlert> out;
    for (const auto& f : flows) {
        const std::string ep = !f.domain.empty() ? f.domain : format_ipv4_host(f.key.remote_ip);
        if (f.bytes_out_per_sec >= egress_bps_threshold) {
            out.push_back(TrafficAlert{0, 0, "EGRESS_SPIKE", "WARN", f.process_name, ep,
                                       "Upload " + std::to_string(f.bytes_out_per_sec / 1024) + " KB/s"});
        }
        if (f.rtt_ms >= high_rtt_ms) {
            out.push_back(TrafficAlert{0, 0, "HIGH_RTT", "WARN", f.process_name, ep,
                                       "Kernel RTT " + std::to_string(f.rtt_ms) + " ms"});
        }
        if ((f.tcp_flags_seen & kTcpFlagRst) != 0) {
            out.push_back(TrafficAlert{0, 0, "TCP_RST", "INFO", f.process_name, ep,
                                       "TCP Reset flag observed"});
        }
    }
    return out;
}

std::string serialize_tick_json(const ProfileTick& tick) {
    std::string j;
    j.reserve(16384);
    char num[512];

    std::snprintf(num, sizeof(num),
                  "{\"timestampMs\":%llu,\"uptimeSec\":%llu,\"captureMode\":\"%s\",\"localIp\":\"%s\","
                  "\"originGeo\":{\"valid\":%s,\"lat\":%.4f,\"lon\":%.4f,\"city\":\"%s\",\"country\":\"%s\"},",
                  static_cast<unsigned long long>(tick.timestamp_epoch_ms),
                  static_cast<unsigned long long>(tick.uptime_sec),
                  capture_mode_to_string(tick.capture_mode),
                  format_ipv4_host(tick.local_ip_host_order).c_str(),
                  tick.has_origin_geo ? "true" : "false", tick.origin_lat, tick.origin_lon,
                  json_escape(tick.origin_city).c_str(), json_escape(tick.origin_country).c_str());
    j += num;

    std::snprintf(num, sizeof(num),
                  "\"totals\":{\"bytesInPerSec\":%llu,\"bytesOutPerSec\":%llu,"
                  "\"packetsInPerSec\":%u,\"packetsOutPerSec\":%u,"
                  "\"activeFlows\":%u,\"activeClusters\":%u,\"activeProcesses\":%u},",
                  static_cast<unsigned long long>(tick.total_bytes_in_per_sec),
                  static_cast<unsigned long long>(tick.total_bytes_out_per_sec),
                  tick.total_packets_in_per_sec, tick.total_packets_out_per_sec,
                  tick.active_flows, tick.active_clusters, tick.active_processes);
    j += num;

    std::snprintf(num, sizeof(num),
                  "\"packetSizeBins\":[%u,%u,%u,%u],"
                  "\"segmentBytesPerSec\":{\"CONTROL_SIGNALING\":%llu,\"INTERACTIVE_REALTIME\":%llu,"
                  "\"WEB_API_BURST\":%llu,\"STREAMING_BULK\":%llu},",
                  tick.packet_size_bins[0], tick.packet_size_bins[1],
                  tick.packet_size_bins[2], tick.packet_size_bins[3],
                  static_cast<unsigned long long>(tick.segment_bytes_per_sec[0]),
                  static_cast<unsigned long long>(tick.segment_bytes_per_sec[1]),
                  static_cast<unsigned long long>(tick.segment_bytes_per_sec[2]),
                  static_cast<unsigned long long>(tick.segment_bytes_per_sec[3]));
    j += num;

    j += "\"clusters\":[";
    for (size_t i = 0; i < tick.clusters.size(); ++i) {
        if (i > 0) j.push_back(',');
        const auto& c = tick.clusters[i];
        j += "{\"id\":\"" + json_escape(c.id) +
             "\",\"processName\":\"" + json_escape(c.process_name) +
             "\",\"targetGroup\":\"" + json_escape(c.target_group) +
             "\",\"dominantSegment\":\"" + segment_to_string(c.dominant_segment) + "\",";
        std::snprintf(num, sizeof(num),
                      "\"pid\":%u,\"bytesInPerSec\":%llu,\"bytesOutPerSec\":%llu,"
                      "\"packetsPerSec\":%u,\"flowCount\":%u,\"avgRttMs\":%u}",
                      c.pid,
                      static_cast<unsigned long long>(c.bytes_in_per_sec),
                      static_cast<unsigned long long>(c.bytes_out_per_sec),
                      c.packets_per_sec, c.flow_count, c.avg_rtt_ms);
        j += num;
    }

    j += "],\"flows\":[";
    const size_t max_flows = tick.flows.size() < 80 ? tick.flows.size() : 80;
    for (size_t i = 0; i < max_flows; ++i) {
        if (i > 0) j.push_back(',');
        const auto& f = tick.flows[i];
        const std::string lip = format_ipv4_host(f.key.local_ip);
        const std::string rip = f.remote_ip_str.empty() ? format_ipv4_host(f.key.remote_ip) : f.remote_ip_str;
        const std::string fid = std::to_string(f.key.protocol) + ":" + lip + ":" +
                                std::to_string(f.key.local_port) + "-" + rip + ":" +
                                std::to_string(f.key.remote_port);
        j += "{\"id\":\"" + fid +
             "\",\"protocol\":\"" + protocol_to_string(f.key.protocol) +
             "\",\"localIp\":\"" + lip +
             "\",\"remoteIp\":\"" + rip +
             "\",\"domain\":\"" + json_escape(f.domain.empty() ? f.target_group : f.domain) +
             "\",\"processName\":\"" + json_escape(f.process_name) +
             "\",\"segment\":\"" + segment_to_string(f.segment) +
             "\",\"url\":\"" + json_escape(f.url) +
             "\",\"tcpFlags\":\"" + format_tcp_flags(f.tcp_flags_seen) + "\",";
        std::snprintf(num, sizeof(num),
                      "\"localPort\":%u,\"remotePort\":%u,\"pid\":%u,"
                      "\"bytesInPerSec\":%llu,\"bytesOutPerSec\":%llu,\"totalBytes\":%llu,"
                      "\"packetsPerSec\":%u,\"meanPacketBytes\":%u,\"rttMs\":%u,\"ttl\":%u,"
                      "\"hasGeo\":%s,\"geoLat\":%.4f,\"geoLon\":%.4f,",
                      f.key.local_port, f.key.remote_port, f.pid,
                      static_cast<unsigned long long>(f.bytes_in_per_sec),
                      static_cast<unsigned long long>(f.bytes_out_per_sec),
                      static_cast<unsigned long long>(f.total_bytes),
                      f.packets_per_sec, f.mean_packet_bytes, f.rtt_ms, f.ttl,
                      f.has_geo ? "true" : "false", f.geo_lat, f.geo_lon);
        j += num;
        j += "\"geoCity\":\"" + json_escape(f.geo_city) +
             "\",\"geoCountry\":\"" + json_escape(f.geo_country) +
             "\",\"geoIsp\":\"" + json_escape(f.geo_isp) + "\"}";
    }

    j += "],\"topEndpoints\":[";
    for (size_t i = 0; i < tick.top_endpoints.size(); ++i) {
        if (i > 0) j.push_back(',');
        const auto& e = tick.top_endpoints[i];
        j += "{\"host\":\"" + json_escape(e.host) +
             "\",\"remoteIp\":\"" + json_escape(e.remote_ip) +
             "\",\"url\":\"" + json_escape(e.url) +
             "\",\"topProcess\":\"" + json_escape(e.top_process) +
             "\",\"dominantSegment\":\"" + segment_to_string(e.dominant_segment) + "\",";
        std::snprintf(num, sizeof(num),
                      "\"bytesInPerSec\":%llu,\"bytesOutPerSec\":%llu,\"peakBps\":%llu,"
                      "\"totalBytes\":%llu,\"packetsPerSec\":%u,\"flowCount\":%u,\"processCount\":%u}",
                      static_cast<unsigned long long>(e.bytes_in_per_sec),
                      static_cast<unsigned long long>(e.bytes_out_per_sec),
                      static_cast<unsigned long long>(e.peak_bps),
                      static_cast<unsigned long long>(e.total_bytes),
                      e.packets_per_sec, e.flow_count, e.process_count);
        j += num;
    }

    j += "],\"alerts\":[";
    for (size_t i = 0; i < tick.alerts.size(); ++i) {
        if (i > 0) j.push_back(',');
        const auto& a = tick.alerts[i];
        std::snprintf(num, sizeof(num), "{\"seq\":%llu,\"timestampMs\":%llu,",
                      static_cast<unsigned long long>(a.seq),
                      static_cast<unsigned long long>(a.timestamp_ms));
        j += num;
        j += "\"kind\":\"" + json_escape(a.kind) +
             "\",\"severity\":\"" + json_escape(a.severity) +
             "\",\"processName\":\"" + json_escape(a.process_name) +
             "\",\"endpoint\":\"" + json_escape(a.endpoint) +
             "\",\"detail\":\"" + json_escape(a.detail) + "\"}";
    }

    j += "],\"recentLogs\":[";
    for (size_t i = 0; i < tick.recent_logs.size(); ++i) {
        if (i > 0) j.push_back(',');
        const auto& lg = tick.recent_logs[i];
        std::snprintf(num, sizeof(num), "{\"seq\":%llu,\"timestampMs\":%llu,",
                      static_cast<unsigned long long>(lg.seq),
                      static_cast<unsigned long long>(lg.timestamp_ms));
        j += num;
        j += "\"level\":\"" + json_escape(lg.level) +
             "\",\"tag\":\"" + json_escape(lg.tag) +
             "\",\"message\":\"" + json_escape(lg.message) + "\"}";
    }
    j += "]}";
    return j;
}

} // namespace netprof
