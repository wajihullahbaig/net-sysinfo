#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "profiler.hpp"
#include "clustering.hpp"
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
                entry.domain = s.ipv6_label;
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

            if (entry.domain.empty()) {
                const auto dit = ip_domains_.find(entry.key.remote_ip);
                if (dit != ip_domains_.end()) {
                    entry.domain = dit->second;
                }
            }

            FlowSnapshot snap;
            snap.key = entry.key;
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
    tick.active_flows = static_cast<uint32_t>(tick.flows.size());
    tick.active_clusters = static_cast<uint32_t>(tick.clusters.size());
    tick.active_processes = static_cast<uint32_t>(unique_pids.size());
    tick.recent_logs = logger::snapshot_recent(40);
    return tick;
}

} // namespace netprof
