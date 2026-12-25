#pragma once

#include "contracts.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace netprof {

bool parse_ipv4_packet(const uint8_t* buf, size_t len, uint32_t bound_ip,
                       PacketSample& out, std::vector<DnsAnswerBinding>& dns_answers) noexcept;

bool parse_ipv6_packet(const uint8_t* buf, size_t len, const uint8_t bound_ip6[16],
                       PacketSample& out, std::vector<DnsAnswerBinding>& dns_answers) noexcept;

} // namespace netprof
