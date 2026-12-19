#pragma once

#include "contracts.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace netprof {

TrafficSegment classify_flow_segment(const FlowSnapshot& flow) noexcept;
std::string compute_target_group(std::string_view domain, uint32_t remote_ip);
std::vector<ClusterNode> build_activity_clusters(const std::vector<FlowSnapshot>& flows);
std::string serialize_tick_json(const ProfileTick& tick);

} // namespace netprof
