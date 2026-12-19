#pragma once

#include "contracts.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace netprof {

struct InterfaceCounters {
    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    uint64_t packets_in = 0;
    uint64_t packets_out = 0;
};

class ProcessMapper {
public:
    void refresh(bool try_enable_estats);
    bool resolve(const FlowKey& key, uint32_t& out_pid, std::string& out_name, uint32_t& out_rtt_ms) const;
    std::vector<ProcessSocketRecord> active_sockets() const;
    InterfaceCounters read_interface_counters(uint32_t local_ipv4_host_order) const;

private:
    std::string lookup_process_name(uint32_t pid);

    mutable std::mutex mutex_;
    std::unordered_map<FlowKey, ProcessSocketRecord, FlowKeyHash> socket_map_;
    std::unordered_map<uint32_t, std::string> pid_name_cache_;
};

} // namespace netprof
