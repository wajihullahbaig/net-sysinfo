#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "capture.hpp"
#include "logger.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace netprof {
namespace {

uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t read_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

bool is_valid_host_char(uint8_t c) noexcept {
    return std::isalnum(c) != 0 || c == '-' || c == '.' || c == '_';
}

void extract_dns_qname(const uint8_t* dns, size_t dns_len, char* out, size_t out_cap) noexcept {
    if (dns_len <= 16 || out_cap < 4) {
        return;
    }
    const uint16_t qd_count = read_be16(dns + 4);
    if (qd_count == 0 || qd_count > 16) {
        return;
    }

    size_t pos = 12;
    size_t w = 0;
    while (pos < dns_len) {
        const uint8_t label_len = dns[pos++];
        if (label_len == 0) {
            break;
        }
        if ((label_len & 0xC0U) != 0 || label_len > 63 || pos + label_len > dns_len) {
            return;
        }
        if (w > 0 && w + 1 < out_cap) {
            out[w++] = '.';
        }
        for (uint8_t i = 0; i < label_len; ++i) {
            const uint8_t ch = dns[pos++];
            if (!is_valid_host_char(ch) || w + 1 >= out_cap) {
                out[0] = '\0';
                return;
            }
            out[w++] = static_cast<char>(std::tolower(ch));
        }
    }
    out[w] = '\0';
}

// Walks a TLS ClientHello record without dynamic allocation to read extension 0x0000 (server_name).
void extract_tls_sni(const uint8_t* app, size_t app_len, char* out, size_t out_cap) noexcept {
    if (app_len < 44 || app[0] != 0x16 || app[1] != 0x03 || app[5] != 0x01) {
        return;
    }

    size_t pos = 43;
    if (pos >= app_len) return;
    const uint8_t session_id_len = app[pos++];
    pos += session_id_len;

    if (pos + 2 > app_len) return;
    const uint16_t cipher_len = read_be16(app + pos);
    pos += 2 + cipher_len;

    if (pos + 1 > app_len) return;
    const uint8_t comp_len = app[pos++];
    pos += comp_len;

    if (pos + 2 > app_len) return;
    const uint16_t ext_total = read_be16(app + pos);
    pos += 2;
    const size_t ext_end = pos + ext_total < app_len ? pos + ext_total : app_len;

    while (pos + 4 <= ext_end) {
        const uint16_t ext_type = read_be16(app + pos);
        const uint16_t ext_len = read_be16(app + pos + 2);
        pos += 4;
        if (pos + ext_len > ext_end) {
            return;
        }
        if (ext_type == 0x0000 && ext_len >= 5) {
            const uint8_t name_type = app[pos + 2];
            const uint16_t name_len = read_be16(app + pos + 3);
            if (name_type == 0x00 && name_len > 0 && name_len < out_cap && 5U + name_len <= ext_len) {
                for (uint16_t i = 0; i < name_len; ++i) {
                    const uint8_t ch = app[pos + 5 + i];
                    if (!is_valid_host_char(ch)) {
                        return;
                    }
                    out[i] = static_cast<char>(std::tolower(ch));
                }
                out[name_len] = '\0';
            }
            return;
        }
        pos += ext_len;
    }
}

// Only plaintext HTTP exposes a request path; HTTPS paths stay encrypted inside TLS.
void extract_http_request(const uint8_t* app, size_t app_len, PacketSample& out) noexcept {
    static constexpr std::string_view kMethods[] = {
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS "};
    const std::string_view text(reinterpret_cast<const char*>(app), app_len);

    size_t path_start = std::string_view::npos;
    for (const auto method : kMethods) {
        if (text.starts_with(method)) {
            path_start = method.size();
            break;
        }
    }
    if (path_start == std::string_view::npos || path_start >= text.size() || text[path_start] != '/') {
        return;
    }
    const size_t path_end = text.find_first_of(" \r\n", path_start);
    if (path_end == std::string_view::npos) {
        return;
    }

    const size_t path_len = std::min(path_end - path_start, sizeof(out.http_path) - 1);
    for (size_t i = 0; i < path_len; ++i) {
        const auto ch = static_cast<unsigned char>(text[path_start + i]);
        if (ch < 0x21 || ch > 0x7E) {
            out.http_path[0] = '\0';
            return;
        }
        out.http_path[i] = static_cast<char>(ch);
    }
    out.http_path[path_len] = '\0';

    size_t host_pos = text.find("\r\nHost:", path_end);
    if (host_pos == std::string_view::npos) {
        host_pos = text.find("\r\nhost:", path_end);
    }
    if (host_pos == std::string_view::npos) {
        return;
    }
    size_t h = host_pos + 7;
    while (h < text.size() && text[h] == ' ') ++h;
    size_t w = 0;
    while (h < text.size() && w + 1 < sizeof(out.hostname)) {
        const auto ch = static_cast<uint8_t>(text[h]);
        if (ch == '\r' || ch == ':') break;
        if (!is_valid_host_char(ch)) {
            out.hostname[0] = '\0';
            return;
        }
        out.hostname[w++] = static_cast<char>(std::tolower(ch));
        ++h;
    }
    out.hostname[w] = '\0';
}

bool parse_ipv4_packet(const uint8_t* buf, size_t len, uint32_t bound_ip, PacketSample& out) noexcept {
    if (len < 20 || (buf[0] >> 4) != 4) {
        return false;
    }
    const size_t ihl = static_cast<size_t>(buf[0] & 0x0FU) * 4U;
    if (ihl < 20 || ihl > len) {
        return false;
    }

    const uint16_t wire_total = read_be16(buf + 2);
    const uint32_t src_ip = read_be32(buf + 12);
    const uint32_t dst_ip = read_be32(buf + 16);
    const bool outbound = (dst_ip != bound_ip);

    out = PacketSample{};
    out.timestamp_ms = GetTickCount64();
    out.packet_bytes = wire_total >= 20 ? wire_total : static_cast<uint16_t>(len);
    out.ttl = buf[8];
    out.is_outbound = outbound;
    out.key.protocol = buf[9];
    out.key.local_ip = outbound ? src_ip : dst_ip;
    out.key.remote_ip = outbound ? dst_ip : src_ip;

    const uint8_t* l4 = buf + ihl;
    const size_t l4_len = len - ihl;

    if (out.key.protocol == IPPROTO_TCP && l4_len >= 20) {
        const uint16_t src_port = read_be16(l4);
        const uint16_t dst_port = read_be16(l4 + 2);
        out.key.local_port = outbound ? src_port : dst_port;
        out.key.remote_port = outbound ? dst_port : src_port;
        out.tcp_flags = l4[13] & 0x1FU;

        const size_t tcp_hdr_len = static_cast<size_t>((l4[12] >> 4) & 0x0FU) * 4U;
        if (tcp_hdr_len >= 20 && tcp_hdr_len < l4_len) {
            const uint8_t* app = l4 + tcp_hdr_len;
            const size_t app_len = l4_len - tcp_hdr_len;
            extract_tls_sni(app, app_len, out.hostname, sizeof(out.hostname));
            if (out.hostname[0] == '\0' && outbound) {
                extract_http_request(app, app_len, out);
            }
        }
    } else if (out.key.protocol == IPPROTO_UDP && l4_len >= 8) {
        const uint16_t src_port = read_be16(l4);
        const uint16_t dst_port = read_be16(l4 + 2);
        out.key.local_port = outbound ? src_port : dst_port;
        out.key.remote_port = outbound ? dst_port : src_port;

        if ((src_port == 53 || dst_port == 53 || dst_port == 5353) && l4_len > 20) {
            extract_dns_qname(l4 + 8, l4_len - 8, out.hostname, sizeof(out.hostname));
        }
    }
    return true;
}

} // namespace

// UDP connect() queries the Windows routing table without transmitting packets on the wire.
uint32_t detect_primary_ipv4() noexcept {
    SOCKET probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (probe == INVALID_SOCKET) {
        return 0x7F000001U;
    }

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

PacketCapturer::~PacketCapturer() {
    stop();
}

bool PacketCapturer::start(uint32_t bind_ipv4_host_order, PacketCallback on_packet) {
    stop();
    bound_ip_ = bind_ipv4_host_order != 0 ? bind_ipv4_host_order : detect_primary_ipv4();
    callback_ = std::move(on_packet);

    SOCKET sock = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (sock == INVALID_SOCKET) {
        const int err = WSAGetLastError();
        logger::warn("CAPTURE", "Raw socket unavailable (WSA error " + std::to_string(err) +
                                "); running in iphlpapi fallback mode");
        return false;
    }

    const int rcv_buf = 4 * 1024 * 1024;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&rcv_buf), sizeof(rcv_buf));
    const DWORD rcv_timeout_ms = 250;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcv_timeout_ms), sizeof(rcv_timeout_ms));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = htonl(bound_ip_);
    if (bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        closesocket(sock);
        logger::warn("CAPTURE", "Failed to bind raw socket on " + format_ipv4_host(bound_ip_) +
                                " (WSA error " + std::to_string(err) + ")");
        return false;
    }

    DWORD rcvall_mode = RCVALL_ON;
    DWORD bytes_returned = 0;
    if (WSAIoctl(sock, SIO_RCVALL, &rcvall_mode, sizeof(rcvall_mode),
                 nullptr, 0, &bytes_returned, nullptr, nullptr) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        closesocket(sock);
        logger::warn("CAPTURE", "SIO_RCVALL denied on " + format_ipv4_host(bound_ip_) +
                                " (WSA error " + std::to_string(err) + "); falling back to iphlpapi");
        return false;
    }

    socket_handle_ = static_cast<uintptr_t>(sock);
    stop_requested_.store(false);
    running_.store(true);
    worker_ = std::thread(&PacketCapturer::capture_loop, this);
    logger::info("CAPTURE", "Active raw packet capture (SIO_RCVALL) on " + format_ipv4_host(bound_ip_));
    return true;
}

void PacketCapturer::stop() {
    stop_requested_.store(true);
    if (socket_handle_ != ~static_cast<uintptr_t>(0)) {
        closesocket(static_cast<SOCKET>(socket_handle_));
        socket_handle_ = ~static_cast<uintptr_t>(0);
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    running_.store(false);
}

void PacketCapturer::capture_loop() {
    std::vector<uint8_t> buffer(65536);
    const SOCKET sock = static_cast<SOCKET>(socket_handle_);

    while (!stop_requested_.load()) {
        const int received = recv(sock, reinterpret_cast<char*>(buffer.data()),
                                  static_cast<int>(buffer.size()), 0);
        if (received <= 0) {
            const int err = WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEINTR) {
                continue;
            }
            if (!stop_requested_.load()) {
                logger::warn("CAPTURE", "Raw capture recv stopped (WSA error " + std::to_string(err) + ")");
            }
            break;
        }

        PacketSample sample;
        if (parse_ipv4_packet(buffer.data(), static_cast<size_t>(received), bound_ip_, sample) && callback_) {
            callback_(sample);
        }
    }
    running_.store(false);
}

} // namespace netprof
