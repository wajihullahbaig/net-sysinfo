#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace netprof {

struct ListeningPort {
    std::string protocol;
    std::string bind_address;
    uint16_t port = 0;
    uint32_t pid = 0;
    std::string process_name;
    std::string exposure;
};

struct DnsCacheEntry {
    std::string domain;
    std::string record_type;
    std::string data;
};

struct NetworkAdapterInfo {
    std::string name;
    std::string description;
    std::string ipv4;
    uint32_t ipv4_host_order = 0;
    uint64_t speed_mbps = 0;
    bool is_current = false;
};

struct PingResult {
    bool ok = false;
    std::string target;
    std::string resolved_ip;
    double rtt_ms = 0.0;
    uint8_t reply_ttl = 0;
    std::string status;
    std::string error;
};

std::vector<ListeningPort> collect_listening_ports();
std::vector<DnsCacheEntry> collect_dns_cache();
std::vector<NetworkAdapterInfo> list_ipv4_adapters(uint32_t active_ipv4_host_order);
PingResult run_ping_once(std::string_view raw_target, uint32_t timeout_ms = 900);
bool relaunch_elevated(uint16_t port);

std::string serialize_ports_json(const std::vector<ListeningPort>& ports);
std::string serialize_dns_cache_json(const std::vector<DnsCacheEntry>& entries);
std::string serialize_adapters_json(const std::vector<NetworkAdapterInfo>& adapters);
std::string serialize_ping_json(const PingResult& res);

} // namespace netprof
