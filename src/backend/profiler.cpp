#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "profiler.hpp"
#include "clustering.hpp"
#include "geoip.hpp"
#include "logger.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>

#include <algorithm>
#include <cmath>
#include <unordered_set>

namespace netprof {
namespace {

size_t packet_size_bin(uint16_t bytes) noexcept {
    if (bytes < 128) return 0;
    if (bytes < 512) return 1;
    if (bytes < 1200) return 2;
    return 3;
}

bool is_private_or_multicast(uint32_t ip) noexcept {
    if ((ip >> 24) == 127 || (ip >> 24) == 0 || (ip >> 28) == 0xE) return true;
    return false;
}

} // namespace

FlowProfiler::FlowProfiler(const ProfilerConfig& cfg)
    : cfg_(cfg), start_tick_ms_(GetTickCount64()), last_tick_ms_(start_tick_ms_) {
    dns_worker_ = std::thread(&FlowProfiler::reverse_dns_loop, this);
}

FlowProfiler::~FlowProfiler() {
    stop_dns_.store(true);
    dns_cv_.notify_all();
    if (dns_worker_.joinable()) {
        dns_worker_.join();
    }
}

void FlowProfiler::enqueue_reverse_dns(uint32_t ipv4_host_order) {
    if (is_private_or_multicast(ipv4_host_order)) {
        return;
    }
    std::lock_guard<std::mutex> lock(dns_mutex_);
    if (dns_attempted_.size() > 1024) {
        dns_attempted_.clear();
    }
    if (dns_attempted_.insert(ipv4_host_order).second && dns_queue_.size() < 128) {
        dns_queue_.push_back(ipv4_host_order);
        dns_cv_.notify_one();
    }
}

void FlowProfiler::reverse_dns_loop() {
    while (!stop_dns_.load()) {
        uint32_t target_ip = 0;
        {
            std::unique_lock<std::mutex> lock(dns_mutex_);
            dns_cv_.wait(lock, [this] { return stop_dns_.load() || !dns_queue_.empty(); });
            if (stop_dns_.load()) {
                break;
            }
            target_ip = dns_queue_.front();
            dns_queue_.pop_front();
        }

        char ptr_query[64]{};
        std::snprintf(ptr_query, sizeof(ptr_query), "%u.%u.%u.%u.in-addr.arpa",
                      target_ip & 0xFFU, (target_ip >> 8) & 0xFFU,
                      (target_ip >> 16) & 0xFFU, (target_ip >> 24) & 0xFFU);

        // Disable NetBIOS/LLMNR fallback so missing PTR records fail in ~15ms instead of 4.5s.
        PDNS_RECORDA rec = nullptr;
        const DWORD flags = DNS_QUERY_STANDARD | DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST;
        if (DnsQuery_A(ptr_query, DNS_TYPE_PTR, flags, nullptr, &rec, nullptr) == 0 && rec != nullptr) {
            for (PDNS_RECORDA cur = rec; cur != nullptr; cur = cur->pNext) {
                if (cur->wType == DNS_TYPE_PTR && cur->Data.PTR.pNameHost && cur->Data.PTR.pNameHost[0] != '\0') {
                    std::string resolved(cur->Data.PTR.pNameHost);
                    std::lock_guard<std::mutex> lock(mutex_);
                    ip_domains_.try_emplace(target_ip, std::move(resolved));
                    break;
                }
            }
            DnsRecordListFree(rec, DnsFreeRecordList);
        }
    }
}

void FlowProfiler::ingest_packet(const PacketSample& pkt) {
    if (pkt.key.local_ip == 0x7F000001U &&
        (pkt.key.local_port == cfg_.http_port || pkt.key.remote_port == cfg_.http_port)) {
        return;
    }

    bool newly_named = false;
    std::string discovered_host;
    uint32_t needs_rdns_ip = 0;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        // DNS packets carry the queried name while remote_ip is the resolver, so they never name an endpoint.
        const bool is_dns_packet = pkt.key.remote_port == 53 || pkt.key.local_port == 53 ||
                                   pkt.key.remote_port == 5353;
        if (pkt.hostname[0] != '\0' && pkt.key.remote_ip != 0) {
            discovered_host.assign(pkt.hostname);
            auto [it, inserted] = ip_domains_.emplace(pkt.key.remote_ip, discovered_host);
            if (!inserted && it->second != discovered_host && !is_dns_packet) {
                it->second = discovered_host;
                newly_named = true;
            } else {
                newly_named = inserted;
            }
            if (!is_dns_packet) {
                if (wire_named_ips_.size() > 4096) {
                    wire_named_ips_.clear();
                }
                wire_named_ips_.insert(pkt.key.remote_ip);
            }
        } else if (ip_domains_.find(pkt.key.remote_ip) == ip_domains_.end()) {
            needs_rdns_ip = pkt.key.remote_ip;
        }

        auto& entry = flows_[pkt.key];
        entry.key = pkt.key;
        entry.last_seen_ms = pkt.timestamp_ms;
        if (pkt.remote_ip_str[0] != '\0') {
            entry.remote_ip_str.assign(pkt.remote_ip_str);
        }
        if (pkt.is_outbound) {
            entry.window_bytes_out += pkt.packet_bytes;
            ++window_pkts_out_;
        } else {
            entry.window_bytes_in += pkt.packet_bytes;
            ++window_pkts_in_;
        }
        entry.total_bytes += pkt.packet_bytes;
        entry.window_packets += 1;
        entry.ttl = pkt.ttl;
        entry.tcp_flags_seen |= pkt.tcp_flags;
        if (!discovered_host.empty()) {
            entry.domain = discovered_host;
            entry.domain_from_wire = !is_dns_packet;
        }
        if (pkt.http_path[0] != '\0') {
            entry.http_path.assign(pkt.http_path);
        }
        window_size_bins_[packet_size_bin(pkt.packet_bytes)] += 1;
    }

    if (needs_rdns_ip != 0) {
        enqueue_reverse_dns(needs_rdns_ip);
    }
    if (newly_named && pkt.key.remote_port == 443) {
        logger::info("SNI", "Observed TLS host " + discovered_host + " (" + format_ipv4_host(pkt.key.remote_ip) + ")");
    }
}

void FlowProfiler::ingest_dns_answer(const DnsAnswerBinding& ans) {
    if (ans.ip_key == 0 || ans.domain[0] == '\0') return;
    std::lock_guard<std::mutex> lock(mutex_);
    if (ip_domains_.size() > 4096) ip_domains_.clear();
    if (wire_named_ips_.size() > 4096) wire_named_ips_.clear();
    ip_domains_[ans.ip_key] = ans.domain;
    wire_named_ips_.insert(ans.ip_key);
}

void FlowProfiler::update_fallback_flows(double dt_sec, uint32_t local_ip, const ProcessMapper& proc_mapper,
                                         uint64_t& nic_bps_in, uint64_t& nic_bps_out,
                                         uint32_t& nic_pps_in, uint32_t& nic_pps_out) {
    const InterfaceCounters cur_nic = proc_mapper.read_interface_counters(local_ip);
    if (has_prev_nic_ && cur_nic.bytes_in >= prev_nic_.bytes_in && cur_nic.bytes_out >= prev_nic_.bytes_out) {
        nic_bps_in = static_cast<uint64_t>((cur_nic.bytes_in - prev_nic_.bytes_in) / dt_sec);
        nic_bps_out = static_cast<uint64_t>((cur_nic.bytes_out - prev_nic_.bytes_out) / dt_sec);
        nic_pps_in = static_cast<uint32_t>((cur_nic.packets_in - prev_nic_.packets_in) / dt_sec);
        nic_pps_out = static_cast<uint32_t>((cur_nic.packets_out - prev_nic_.packets_out) / dt_sec);
    }
    prev_nic_ = cur_nic;
    has_prev_nic_ = true;

    const auto sockets = proc_mapper.active_sockets();
    const uint64_t now_ms = GetTickCount64();
    std::vector<uint32_t> rdns_candidates;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        size_t estab_count = 0;
        for (const auto& s : sockets) {
            if (s.is_established) ++estab_count;
        }
        const size_t share_denom = estab_count == 0 ? 1 : estab_count;
        for (const auto& s : sockets) {
            auto& entry = flows_[s.key];
            entry.key = s.key;
            entry.last_seen_ms = now_ms;
            if (s.has_estats && entry.has_prev_kernel &&
                s.kernel_bytes_in >= entry.prev_kernel_in && s.kernel_bytes_out >= entry.prev_kernel_out) {
                entry.window_bytes_in += (s.kernel_bytes_in - entry.prev_kernel_in);
                entry.window_bytes_out += (s.kernel_bytes_out - entry.prev_kernel_out);
                entry.total_bytes = s.kernel_bytes_in + s.kernel_bytes_out;
            } else if (!s.has_estats && s.is_established) {
                entry.window_bytes_in += static_cast<uint64_t>((nic_bps_in * dt_sec) / share_denom);
                entry.window_bytes_out += static_cast<uint64_t>((nic_bps_out * dt_sec) / share_denom);
                entry.total_bytes += entry.window_bytes_in + entry.window_bytes_out;
            }
            entry.prev_kernel_in = s.kernel_bytes_in;
            entry.prev_kernel_out = s.kernel_bytes_out;
            entry.has_prev_kernel = s.has_estats;

            const uint64_t win_bytes = entry.window_bytes_in + entry.window_bytes_out;
            entry.window_packets = win_bytes > 0 ? static_cast<uint32_t>(std::max<uint64_t>(1, win_bytes / 900)) : 0;

            if (!s.ipv6_label.empty()) {
                entry.remote_ip_str = s.ipv6_label;
                if (entry.domain.empty()) entry.domain = s.ipv6_label;
            } else if (ip_domains_.find(s.key.remote_ip) == ip_domains_.end()) {
                rdns_candidates.push_back(s.key.remote_ip);
            }
        }
        window_pkts_in_ = static_cast<uint32_t>(nic_pps_in * dt_sec);
        window_pkts_out_ = static_cast<uint32_t>(nic_pps_out * dt_sec);
        window_size_bins_[1] = (window_pkts_in_ + window_pkts_out_) / 3;
        window_size_bins_[3] = (window_pkts_in_ + window_pkts_out_) - window_size_bins_[1];
    }

    for (uint32_t ip : rdns_candidates) {
        enqueue_reverse_dns(ip);
    }
}

ProfileTick FlowProfiler::build_tick(CaptureMode mode, uint32_t local_ip, const ProcessMapper& proc_mapper) {
    const uint64_t now_ms = GetTickCount64();
    const double dt_sec = std::max(0.05, static_cast<double>(now_ms - last_tick_ms_) / 1000.0);
    last_tick_ms_ = now_ms;

    uint64_t fallback_bps_in = 0;
    uint64_t fallback_bps_out = 0;
    uint32_t fallback_pps_in = 0;
    uint32_t fallback_pps_out = 0;
    if (mode == CaptureMode::IpHelperFallback) {
        update_fallback_flows(dt_sec, local_ip, proc_mapper,
                              fallback_bps_in, fallback_bps_out, fallback_pps_in, fallback_pps_out);
    }

    ProfileTick tick;
    tick.timestamp_epoch_ms = logger::now_epoch_ms();
    tick.uptime_sec = (now_ms - start_tick_ms_) / 1000;
    tick.capture_mode = mode;
    tick.local_ip_host_order = local_ip;
    if (const GeoLocation self = geoip_self_location(); self.valid) {
        tick.has_origin_geo = true; tick.origin_lat = self.lat; tick.origin_lon = self.lon;
        tick.origin_city = self.city; tick.origin_country = self.country;
    }

    std::unordered_set<uint32_t> unique_pids;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (size_t i = 0; i < 4; ++i) {
            tick.packet_size_bins[i] = static_cast<uint32_t>(window_size_bins_[i] / dt_sec);
            window_size_bins_[i] = 0;
        }
        tick.total_packets_in_per_sec = static_cast<uint32_t>(window_pkts_in_ / dt_sec);
        tick.total_packets_out_per_sec = static_cast<uint32_t>(window_pkts_out_ / dt_sec);
        window_pkts_in_ = 0;
        window_pkts_out_ = 0;

        for (auto it = flows_.begin(); it != flows_.end();) {
            auto& entry = it->second;
            if (now_ms > entry.last_seen_ms && (now_ms - entry.last_seen_ms) > cfg_.flow_idle_timeout_ms) {
                it = flows_.erase(it);
                continue;
            }

            const double inst_in = static_cast<double>(entry.window_bytes_in) / dt_sec;
            const double inst_out = static_cast<double>(entry.window_bytes_out) / dt_sec;
            const double inst_pps = static_cast<double>(entry.window_packets) / dt_sec;

            entry.smooth_bps_in = 0.65 * inst_in + 0.35 * entry.smooth_bps_in;
            entry.smooth_bps_out = 0.65 * inst_out + 0.35 * entry.smooth_bps_out;
            entry.smooth_pps = 0.65 * inst_pps + 0.35 * entry.smooth_pps;
            if (entry.smooth_bps_in < 8.0) entry.smooth_bps_in = 0.0;
            if (entry.smooth_bps_out < 8.0) entry.smooth_bps_out = 0.0;
            if (entry.smooth_pps < 0.4) entry.smooth_pps = 0.0;

            if (entry.window_packets > 0) {
                const uint64_t win_total = entry.window_bytes_in + entry.window_bytes_out;
                entry.mean_packet_bytes = static_cast<uint16_t>(
                    std::min<uint64_t>(65535, win_total / entry.window_packets));
            }
            entry.window_bytes_in = 0;
            entry.window_bytes_out = 0;
            entry.window_packets = 0;

            if (entry.domain.empty() || entry.domain.front() == '[') {
                const auto dit = ip_domains_.find(entry.key.remote_ip);
                if (dit != ip_domains_.end()) {
                    entry.domain = dit->second;
                }
            }

            FlowSnapshot snap;
            snap.key = entry.key;
            snap.remote_ip_str = entry.remote_ip_str.empty()
                                     ? format_ipv4_host(entry.key.remote_ip)
                                     : entry.remote_ip_str;
            snap.domain = entry.domain;
            snap.target_group = compute_target_group(entry.domain, entry.key.remote_ip);

            std::string_view url_host;
            if (entry.domain_from_wire) {
                url_host = entry.domain;
            } else if (wire_named_ips_.count(entry.key.remote_ip) > 0) {
                const auto wit = ip_domains_.find(entry.key.remote_ip);
                if (wit != ip_domains_.end()) {
                    url_host = wit->second;
                }
            }
            snap.url = compute_flow_url(entry.key, url_host, entry.http_path);
            snap.bytes_in_per_sec = static_cast<uint64_t>(entry.smooth_bps_in);
            snap.bytes_out_per_sec = static_cast<uint64_t>(entry.smooth_bps_out);
            snap.total_bytes = entry.total_bytes;
            snap.packets_per_sec = static_cast<uint32_t>(std::lround(entry.smooth_pps));
            snap.mean_packet_bytes = entry.mean_packet_bytes;
            snap.ttl = entry.ttl;
            snap.tcp_flags_seen = entry.tcp_flags_seen;

            if (!proc_mapper.resolve(entry.key, snap.pid, snap.process_name, snap.rtt_ms)) {
                snap.process_name = entry.key.protocol == 1 ? "icmp-kernel" : "system";
            }
            if (snap.pid != 0) {
                unique_pids.insert(snap.pid);
            }

            snap.segment = classify_flow_segment(snap);
            if (const GeoLocation g = geoip_lookup_cached(snap.remote_ip_str, entry.domain); g.valid) {
                snap.has_geo = true; snap.geo_lat = g.lat; snap.geo_lon = g.lon;
                snap.geo_city = g.city; snap.geo_country = g.country; snap.geo_isp = g.isp;
            } else {
                geoip_enqueue_async(snap.remote_ip_str);
            }
            tick.total_bytes_in_per_sec += snap.bytes_in_per_sec;
            tick.total_bytes_out_per_sec += snap.bytes_out_per_sec;
            tick.segment_bytes_per_sec[static_cast<size_t>(snap.segment)] +=
                snap.bytes_in_per_sec + snap.bytes_out_per_sec;

            tick.flows.push_back(std::move(snap));
            ++it;
        }
    }

    if (mode == CaptureMode::IpHelperFallback) {
        tick.total_bytes_in_per_sec = std::max(tick.total_bytes_in_per_sec, fallback_bps_in);
        tick.total_bytes_out_per_sec = std::max(tick.total_bytes_out_per_sec, fallback_bps_out);
    }

    std::sort(tick.flows.begin(), tick.flows.end(), [](const FlowSnapshot& a, const FlowSnapshot& b) {
        const uint64_t ta = a.bytes_in_per_sec + a.bytes_out_per_sec;
        const uint64_t tb = b.bytes_in_per_sec + b.bytes_out_per_sec;
        if (ta != tb) return ta > tb;
        return a.total_bytes > b.total_bytes;
    });

    tick.clusters = build_activity_clusters(tick.flows);
    tick.top_endpoints = rollup_top_endpoints(tick.flows, dt_sec, now_ms);
    evaluate_alerts(tick.flows, now_ms);
    tick.alerts.assign(recent_alerts_.begin(), recent_alerts_.end());
    tick.active_flows = static_cast<uint32_t>(tick.flows.size());
    tick.active_clusters = static_cast<uint32_t>(tick.clusters.size());
    tick.active_processes = static_cast<uint32_t>(unique_pids.size());
    tick.recent_logs = logger::snapshot_recent(40);
    return tick;
}

std::vector<EndpointSummary> FlowProfiler::rollup_top_endpoints(
    const std::vector<FlowSnapshot>& flows, double dt_sec, uint64_t now_ms) {
    struct LiveEp {
        std::string remote_ip;
        std::string url;
        std::string top_process;
        uint64_t top_proc_bps = 0;
        TrafficSegment segment = TrafficSegment::ControlSignaling;
        uint64_t bps_in = 0;
        uint64_t bps_out = 0;
        uint32_t pps = 0;
        uint32_t flow_count = 0;
        std::unordered_set<std::string> procs;
    };

    std::unordered_map<std::string, LiveEp> live;
    for (const auto& f : flows) {
        const std::string host = !f.domain.empty() ? f.domain : format_ipv4_host(f.key.remote_ip);
        auto& ep = live[host];
        if (ep.remote_ip.empty()) ep.remote_ip = format_ipv4_host(f.key.remote_ip);
        if (ep.url.empty() && !f.url.empty()) ep.url = f.url;
        ep.bps_in += f.bytes_in_per_sec;
        ep.bps_out += f.bytes_out_per_sec;
        ep.pps += f.packets_per_sec;
        ep.flow_count += 1;
        ep.procs.insert(f.process_name);

        const uint64_t f_bps = f.bytes_in_per_sec + f.bytes_out_per_sec;
        if (ep.top_process.empty() || f_bps >= ep.top_proc_bps) {
            ep.top_process = f.process_name;
            ep.top_proc_bps = f_bps;
            ep.segment = f.segment;
        }
    }

    if (endpoint_history_.size() > 512) {
        for (auto it = endpoint_history_.begin(); it != endpoint_history_.end();) {
            if (now_ms > it->second.last_seen_ms + 300000ULL && it->second.session_bytes < 65536) {
                it = endpoint_history_.erase(it);
            } else {
                ++it;
            }
        }
    }

    for (const auto& [host, ep] : live) {
        auto& hist = endpoint_history_[host];
        hist.remote_ip = ep.remote_ip;
        if (!ep.url.empty()) hist.url = ep.url;
        hist.top_process = ep.top_process;
        hist.dominant_segment = ep.segment;
        hist.last_seen_ms = now_ms;
        const uint64_t live_bps = ep.bps_in + ep.bps_out;
        hist.peak_bps = std::max(hist.peak_bps, live_bps);
        hist.session_bytes += static_cast<uint64_t>(live_bps * dt_sec);
    }

    std::vector<EndpointSummary> out;
    out.reserve(endpoint_history_.size());
    for (const auto& [host, hist] : endpoint_history_) {
        EndpointSummary s;
        s.host = host;
        s.remote_ip = hist.remote_ip;
        s.url = hist.url;
        s.top_process = hist.top_process;
        s.dominant_segment = hist.dominant_segment;
        s.peak_bps = hist.peak_bps;
        s.total_bytes = hist.session_bytes;
        const auto lit = live.find(host);
        if (lit != live.end()) {
            s.bytes_in_per_sec = lit->second.bps_in;
            s.bytes_out_per_sec = lit->second.bps_out;
            s.packets_per_sec = lit->second.pps;
            s.flow_count = lit->second.flow_count;
            s.process_count = static_cast<uint32_t>(lit->second.procs.size());
        }
        out.push_back(std::move(s));
    }

    std::sort(out.begin(), out.end(), [](const EndpointSummary& a, const EndpointSummary& b) {
        const uint64_t la = a.bytes_in_per_sec + a.bytes_out_per_sec;
        const uint64_t lb = b.bytes_in_per_sec + b.bytes_out_per_sec;
        if (la != lb) return la > lb;
        if (a.total_bytes != b.total_bytes) return a.total_bytes > b.total_bytes;
        return a.peak_bps > b.peak_bps;
    });
    if (out.size() > 45) out.resize(45);
    return out;
}

void FlowProfiler::push_alert(uint64_t now_ms, std::string_view kind, std::string_view severity,
                              std::string_view proc, std::string_view endpoint, std::string_view detail) {
    const std::string cool_key = std::string(kind) + "|" + std::string(endpoint);
    const auto it = alert_cooldowns_.find(cool_key);
    if (it != alert_cooldowns_.end() && now_ms - it->second < 15000ULL) {
        return;
    }
    alert_cooldowns_[cool_key] = now_ms;

    TrafficAlert a{
        .seq = ++next_alert_seq_,
        .timestamp_ms = logger::now_epoch_ms(),
        .kind = std::string(kind),
        .severity = std::string(severity),
        .process_name = std::string(proc),
        .endpoint = std::string(endpoint),
        .detail = std::string(detail)
    };
    recent_alerts_.push_back(a);
    if (recent_alerts_.size() > 30) recent_alerts_.pop_front();

    logger::warn("ALERT", a.kind + " · " + a.process_name + " -> " + a.endpoint + " (" + a.detail + ")");
    const std::string jsonl =
        "{\"ts\":" + std::to_string(a.timestamp_ms) +
        ",\"event\":\"alert\",\"kind\":\"" + json_escape(a.kind) +
        "\",\"process\":\"" + json_escape(a.process_name) +
        "\",\"endpoint\":\"" + json_escape(a.endpoint) +
        "\",\"detail\":\"" + json_escape(a.detail) + "\"}";
    logger::write_jsonl(jsonl);
}

void FlowProfiler::evaluate_alerts(const std::vector<FlowSnapshot>& flows, uint64_t now_ms) {
    for (const auto& a : detect_flow_alerts(flows, cfg_.egress_alert_bps, cfg_.high_rtt_alert_ms)) {
        push_alert(now_ms, a.kind, a.severity, a.process_name, a.endpoint, a.detail);
    }
}

} // namespace netprof
