#pragma once

#include "contracts.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace netprof {

TrafficSegment classify_flow_segment(const FlowSnapshot& flow) noexcept;
std::string compute_target_group(std::string_view domain, uint32_t remote_ip);
std::string compute_flow_url(const FlowKey& key, std::string_view wire_host, std::string_view http_path);
std::vector<ClusterNode> build_activity_clusters(const std::vector<FlowSnapshot>& flows);
std::vector<TrafficAlert> detect_flow_alerts(const std::vector<FlowSnapshot>& flows,
                                             uint64_t egress_bps_threshold, uint32_t high_rtt_ms);
std::string serialize_tick_json(const ProfileTick& tick);

} // namespace netprof
