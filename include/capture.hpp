#pragma once

#include "contracts.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <thread>

namespace netprof {

uint32_t detect_primary_ipv4() noexcept;
bool detect_primary_ipv6(uint8_t out_ip6[16]) noexcept;

class PacketCapturer {
public:
    using PacketCallback = std::function<void(const PacketSample&)>;
    using DnsCallback = std::function<void(const DnsAnswerBinding&)>;

    PacketCapturer() = default;
    ~PacketCapturer();

    PacketCapturer(const PacketCapturer&) = delete;
    PacketCapturer& operator=(const PacketCapturer&) = delete;

    bool start(uint32_t bind_ipv4_host_order, PacketCallback on_packet, DnsCallback on_dns = nullptr);
    void stop();

    bool is_running() const noexcept { return running_.load(); }
    uint32_t bound_ipv4() const noexcept { return bound_ip_; }

private:
    void capture_loop_v4();
    void capture_loop_v6();

    uintptr_t socket_v4_ = ~static_cast<uintptr_t>(0);
    uintptr_t socket_v6_ = ~static_cast<uintptr_t>(0);
    uint32_t bound_ip_ = 0;
    uint8_t bound_ip6_[16]{};
    PacketCallback packet_cb_;
    DnsCallback dns_cb_;
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> running_{false};
    std::thread worker_v4_;
    std::thread worker_v6_;
};

} // namespace netprof
