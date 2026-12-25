#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "packet_parse.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string_view>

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

// Decodes a DNS wire name with bounded compression-pointer jumps; advances cursor past the name field.
bool read_dns_name(const uint8_t* dns, size_t dns_len, size_t& cursor, char* out, size_t out_cap) noexcept {
    size_t pos = cursor;
    size_t w = 0;
    bool jumped = false;
    int jumps = 0;

    while (pos < dns_len) {
        const uint8_t len = dns[pos];
        if (len == 0) {
            if (!jumped) cursor = pos + 1;
            if (out && out_cap > 0) out[w] = '\0';
            return w > 0;
        }
        if ((len & 0xC0U) == 0xC0U) {
            if (pos + 1 >= dns_len || ++jumps > 8) return false;
            const size_t ptr = (static_cast<size_t>(len & 0x3FU) << 8) | dns[pos + 1];
            if (ptr >= dns_len) return false;
            if (!jumped) cursor = pos + 2;
            jumped = true;
            pos = ptr;
            continue;
        }
        if (len > 63 || pos + 1 + len > dns_len) return false;
        ++pos;
        if (out && w > 0 && w + 1 < out_cap) out[w++] = '.';
        for (uint8_t i = 0; i < len; ++i) {
            const uint8_t ch = dns[pos++];
            if (out) {
                if (!is_valid_host_char(ch) || w + 1 >= out_cap) return false;
                out[w++] = static_cast<char>(std::tolower(ch));
            }
        }
    }
    return false;
}

void parse_dns_payload(const uint8_t* dns, size_t dns_len, char* out_qname, size_t qcap,
                       std::vector<DnsAnswerBinding>& answers) noexcept {
    if (dns_len <= 16) return;
    const uint16_t flags = read_be16(dns + 2);
    const uint16_t qd_count = read_be16(dns + 4);
    const uint16_t an_count = read_be16(dns + 6);
    if (qd_count == 0 || qd_count > 8) return;

    size_t cursor = 12;
    char primary_qname[128]{};
    for (uint16_t q = 0; q < qd_count; ++q) {
        char* dest = (q == 0) ? primary_qname : nullptr;
        if (!read_dns_name(dns, dns_len, cursor, dest, sizeof(primary_qname)) || cursor + 4 > dns_len) {
            return;
        }
        cursor += 4;
    }

    if (primary_qname[0] != '\0' && out_qname && qcap > 1) {
        std::strncpy(out_qname, primary_qname, qcap - 1);
        out_qname[qcap - 1] = '\0';
    }

    const bool is_response = (flags & 0x8000U) != 0;
    if (!is_response || an_count == 0 || primary_qname[0] == '\0') return;

    const uint16_t max_an = std::min<uint16_t>(an_count, 24);
    for (uint16_t i = 0; i < max_an && cursor < dns_len; ++i) {
        if (!read_dns_name(dns, dns_len, cursor, nullptr, 0) || cursor + 10 > dns_len) break;
        const uint16_t rr_type = read_be16(dns + cursor);
        const uint16_t rd_len = read_be16(dns + cursor + 8);
        cursor += 10;
        if (cursor + rd_len > dns_len) break;

        if (rr_type == 1 && rd_len == 4) {
            DnsAnswerBinding b{};
            b.ip_key = read_be32(dns + cursor);
            b.is_ipv6 = false;
            const std::string ip_s = format_ipv4_host(b.ip_key);
            std::strncpy(b.ip_str, ip_s.c_str(), sizeof(b.ip_str) - 1);
            std::strncpy(b.domain, primary_qname, sizeof(b.domain) - 1);
            answers.push_back(b);
        } else if (rr_type == 28 && rd_len == 16) {
            DnsAnswerBinding b{};
            b.ip_key = hash_ipv6_key(dns + cursor);
            b.is_ipv6 = true;
            char ip6_buf[INET6_ADDRSTRLEN]{};
            inet_ntop(AF_INET6, dns + cursor, ip6_buf, sizeof(ip6_buf));
            std::snprintf(b.ip_str, sizeof(b.ip_str), "[%s]", ip6_buf);
            std::strncpy(b.domain, primary_qname, sizeof(b.domain) - 1);
            answers.push_back(b);
        }
        cursor += rd_len;
    }
}

void extract_tls_sni(const uint8_t* app, size_t app_len, char* out, size_t out_cap) noexcept {
    if (app_len < 44 || app[0] != 0x16 || app[1] != 0x03 || app[5] != 0x01) return;

    size_t pos = 43;
    if (pos >= app_len) return;
    pos += 1 + app[pos];
    if (pos + 2 > app_len) return;
    pos += 2 + read_be16(app + pos);
    if (pos + 1 > app_len) return;
    pos += 1 + app[pos];
    if (pos + 2 > app_len) return;

    const uint16_t ext_total = read_be16(app + pos);
    pos += 2;
    const size_t ext_end = std::min(pos + ext_total, app_len);

    while (pos + 4 <= ext_end) {
        const uint16_t ext_type = read_be16(app + pos);
        const uint16_t ext_len = read_be16(app + pos + 2);
        pos += 4;
        if (pos + ext_len > ext_end) return;
        if (ext_type == 0x0000 && ext_len >= 5) {
            const uint8_t name_type = app[pos + 2];
            const uint16_t name_len = read_be16(app + pos + 3);
            if (name_type == 0x00 && name_len > 0 && name_len < out_cap && 5U + name_len <= ext_len) {
                for (uint16_t i = 0; i < name_len; ++i) {
                    const uint8_t ch = app[pos + 5 + i];
                    if (!is_valid_host_char(ch)) return;
                    out[i] = static_cast<char>(std::tolower(ch));
                }
                out[name_len] = '\0';
            }
            return;
        }
        pos += ext_len;
    }
}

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
    if (path_start == std::string_view::npos || path_start >= text.size() || text[path_start] != '/') return;
    const size_t path_end = text.find_first_of(" \r\n", path_start);
    if (path_end == std::string_view::npos) return;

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
    if (host_pos == std::string_view::npos) host_pos = text.find("\r\nhost:", path_end);
    if (host_pos == std::string_view::npos) return;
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

void parse_l4_payload(uint8_t proto, const uint8_t* l4, size_t l4_len, bool outbound,
                      PacketSample& out, std::vector<DnsAnswerBinding>& dns_answers) noexcept {
    if (proto == IPPROTO_TCP && l4_len >= 20) {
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
    } else if (proto == IPPROTO_UDP && l4_len >= 8) {
        const uint16_t src_port = read_be16(l4);
        const uint16_t dst_port = read_be16(l4 + 2);
        out.key.local_port = outbound ? src_port : dst_port;
        out.key.remote_port = outbound ? dst_port : src_port;

        if ((src_port == 53 || dst_port == 53 || dst_port == 5353) && l4_len > 20) {
            parse_dns_payload(l4 + 8, l4_len - 8, out.hostname, sizeof(out.hostname), dns_answers);
        }
    }
}

} // namespace

bool parse_ipv4_packet(const uint8_t* buf, size_t len, uint32_t bound_ip,
                       PacketSample& out, std::vector<DnsAnswerBinding>& dns_answers) noexcept {
    if (len < 20 || (buf[0] >> 4) != 4) return false;
    const size_t ihl = static_cast<size_t>(buf[0] & 0x0FU) * 4U;
    if (ihl < 20 || ihl > len) return false;

    const uint16_t wire_total = read_be16(buf + 2);
    const uint32_t src_ip = read_be32(buf + 12);
    const uint32_t dst_ip = read_be32(buf + 16);
    const bool outbound = (dst_ip != bound_ip);

    out = PacketSample{};
    out.timestamp_ms = GetTickCount64();
    out.packet_bytes = wire_total >= 20 ? wire_total : static_cast<uint16_t>(len);
    out.ttl = buf[8];
    out.is_outbound = outbound;
    out.is_ipv6 = false;
    out.key.protocol = buf[9];
    out.key.local_ip = outbound ? src_ip : dst_ip;
    out.key.remote_ip = outbound ? dst_ip : src_ip;

    parse_l4_payload(out.key.protocol, buf + ihl, len - ihl, outbound, out, dns_answers);
    return true;
}

bool parse_ipv6_packet(const uint8_t* buf, size_t len, const uint8_t bound_ip6[16],
                       PacketSample& out, std::vector<DnsAnswerBinding>& dns_answers) noexcept {
    if (len < 40 || (buf[0] >> 4) != 6) return false;
    const uint16_t payload_len = read_be16(buf + 4);
    const uint8_t next_hdr = buf[6];
    const uint8_t* src6 = buf + 8;
    const uint8_t* dst6 = buf + 24;
    const bool outbound = (std::memcmp(dst6, bound_ip6, 16) != 0);
    const uint8_t* remote6 = outbound ? dst6 : src6;

    out = PacketSample{};
    out.timestamp_ms = GetTickCount64();
    out.packet_bytes = static_cast<uint16_t>(std::min<size_t>(65535, 40U + payload_len));
    out.ttl = buf[7];
    out.is_outbound = outbound;
    out.is_ipv6 = true;
    out.key.protocol = next_hdr;
    out.key.local_ip = 0xFE000000U;
    out.key.remote_ip = hash_ipv6_key(remote6);

    char ip6_buf[INET6_ADDRSTRLEN]{};
    inet_ntop(AF_INET6, remote6, ip6_buf, sizeof(ip6_buf));
    std::snprintf(out.remote_ip_str, sizeof(out.remote_ip_str), "[%s]", ip6_buf);

    parse_l4_payload(next_hdr, buf + 40, len - 40, outbound, out, dns_answers);
    return true;
}

} // namespace netprof
