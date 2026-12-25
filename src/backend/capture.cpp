#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "capture.hpp"
#include "logger.hpp"
#include "packet_parse.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>

#include <cstring>
#include <string>
#include <vector>

namespace netprof {
namespace {

constexpr uintptr_t kInvalidSock = ~static_cast<uintptr_t>(0);

void configure_raw_socket(SOCKET sock) noexcept {
    const int rcv_buf = 4 * 1024 * 1024;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&rcv_buf), sizeof(rcv_buf));
    const DWORD timeout_ms = 250;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
}

} // namespace

// UDP connect() queries the Windows routing table without transmitting packets on the wire.
uint32_t detect_primary_ipv4() noexcept {
    SOCKET probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (probe == INVALID_SOCKET) return 0x7F000001U;

    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_port = htons(53);
    target.sin_addr.s_addr = htonl(0x01010101U);

    uint32_t result = 0x7F000001U;
    if (connect(probe, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) == 0) {
        sockaddr_in local{};
        int local_len = sizeof(local);
        if (getsockname(probe, reinterpret_cast<sockaddr*>(&local), &local_len) == 0) {
            result = ntohl(local.sin_addr.s_addr);
        }
    }
    closesocket(probe);
    return result;
}

bool detect_primary_ipv6(uint8_t out_ip6[16]) noexcept {
    SOCKET probe = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (probe == INVALID_SOCKET) return false;

    sockaddr_in6 target{};
    target.sin6_family = AF_INET6;
    target.sin6_port = htons(53);
    inet_pton(AF_INET6, "2606:4700:4700::1111", &target.sin6_addr);

    bool ok = false;
    if (connect(probe, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) == 0) {
        sockaddr_in6 local{};
        int local_len = sizeof(local);
        if (getsockname(probe, reinterpret_cast<sockaddr*>(&local), &local_len) == 0 &&
            !IN6_IS_ADDR_UNSPECIFIED(&local.sin6_addr) &&
            !IN6_IS_ADDR_LOOPBACK(&local.sin6_addr)) {
            std::memcpy(out_ip6, &local.sin6_addr, 16);
            ok = true;
        }
    }
    closesocket(probe);
    return ok;
}

PacketCapturer::~PacketCapturer() {
    stop();
}

bool PacketCapturer::start(uint32_t bind_ipv4_host_order, PacketCallback on_packet, DnsCallback on_dns) {
    stop();
    bound_ip_ = bind_ipv4_host_order != 0 ? bind_ipv4_host_order : detect_primary_ipv4();
    packet_cb_ = std::move(on_packet);
    dns_cb_ = std::move(on_dns);

    SOCKET sock4 = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (sock4 == INVALID_SOCKET) {
        const int err = WSAGetLastError();
        logger::warn("CAPTURE", "Raw socket unavailable (WSA error " + std::to_string(err) +
                                "); running in iphlpapi fallback mode");
        return false;
    }

    configure_raw_socket(sock4);
    sockaddr_in addr4{};
    addr4.sin_family = AF_INET;
    addr4.sin_addr.s_addr = htonl(bound_ip_);
    DWORD rcvall = RCVALL_ON;
    DWORD bytes_ret = 0;

    if (bind(sock4, reinterpret_cast<const sockaddr*>(&addr4), sizeof(addr4)) == SOCKET_ERROR ||
        WSAIoctl(sock4, SIO_RCVALL, &rcvall, sizeof(rcvall), nullptr, 0, &bytes_ret, nullptr, nullptr) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        closesocket(sock4);
        logger::warn("CAPTURE", "IPv4 SIO_RCVALL denied on " + format_ipv4_host(bound_ip_) +
                                " (WSA error " + std::to_string(err) + "); falling back to iphlpapi");
        return false;
    }

    socket_v4_ = static_cast<uintptr_t>(sock4);
    stop_requested_.store(false);
    running_.store(true);
    worker_v4_ = std::thread(&PacketCapturer::capture_loop_v4, this);
    logger::info("CAPTURE", "Active IPv4 raw capture (SIO_RCVALL) on " + format_ipv4_host(bound_ip_));

    if (detect_primary_ipv6(bound_ip6_)) {
        SOCKET sock6 = socket(AF_INET6, SOCK_RAW, IPPROTO_IPV6);
        if (sock6 != INVALID_SOCKET) {
            configure_raw_socket(sock6);
            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            std::memcpy(&addr6.sin6_addr, bound_ip6_, 16);
            DWORD rcvall6 = RCVALL_ON;
            DWORD bytes6 = 0;
            if (bind(sock6, reinterpret_cast<const sockaddr*>(&addr6), sizeof(addr6)) == 0 &&
                WSAIoctl(sock6, SIO_RCVALL, &rcvall6, sizeof(rcvall6), nullptr, 0, &bytes6, nullptr, nullptr) == 0) {
                socket_v6_ = static_cast<uintptr_t>(sock6);
                worker_v6_ = std::thread(&PacketCapturer::capture_loop_v6, this);
                char ip6_txt[INET6_ADDRSTRLEN]{};
                inet_ntop(AF_INET6, bound_ip6_, ip6_txt, sizeof(ip6_txt));
                logger::info("CAPTURE", std::string("Active IPv6 raw capture (SIO_RCVALL) on [") + ip6_txt + "]");
            } else {
                closesocket(sock6);
            }
        }
    }
    return true;
}

void PacketCapturer::stop() {
    stop_requested_.store(true);
    if (socket_v4_ != kInvalidSock) {
        closesocket(static_cast<SOCKET>(socket_v4_));
        socket_v4_ = kInvalidSock;
    }
    if (socket_v6_ != kInvalidSock) {
        closesocket(static_cast<SOCKET>(socket_v6_));
        socket_v6_ = kInvalidSock;
    }
    if (worker_v4_.joinable()) worker_v4_.join();
    if (worker_v6_.joinable()) worker_v6_.join();
    running_.store(false);
}

void PacketCapturer::capture_loop_v4() {
    std::vector<uint8_t> buffer(65536);
    std::vector<DnsAnswerBinding> dns_answers;
    dns_answers.reserve(8);
    const SOCKET sock = static_cast<SOCKET>(socket_v4_);

    while (!stop_requested_.load()) {
        const int n = recv(sock, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
        if (n <= 0) {
            const int err = WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEINTR) continue;
            break;
        }
        dns_answers.clear();
        PacketSample sample;
        if (parse_ipv4_packet(buffer.data(), static_cast<size_t>(n), bound_ip_, sample, dns_answers)) {
            if (dns_cb_) {
                for (const auto& a : dns_answers) dns_cb_(a);
            }
            if (packet_cb_) packet_cb_(sample);
        }
    }
    running_.store(false);
}

void PacketCapturer::capture_loop_v6() {
    std::vector<uint8_t> buffer(65536);
    std::vector<DnsAnswerBinding> dns_answers;
    dns_answers.reserve(8);
    const SOCKET sock = static_cast<SOCKET>(socket_v6_);

    while (!stop_requested_.load()) {
        const int n = recv(sock, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
        if (n <= 0) {
            const int err = WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEINTR) continue;
            break;
        }
        dns_answers.clear();
        PacketSample sample;
        if (parse_ipv6_packet(buffer.data(), static_cast<size_t>(n), bound_ip6_, sample, dns_answers)) {
            if (dns_cb_) {
                for (const auto& a : dns_answers) dns_cb_(a);
            }
            if (packet_cb_) packet_cb_(sample);
        }
    }
}

} // namespace netprof
