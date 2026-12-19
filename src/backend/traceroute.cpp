#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "diagnostics.hpp"
#include "contracts.hpp"
#include "logger.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ipexport.h>
#include <icmpapi.h>
#include <windns.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace netprof {
namespace {

struct GeoRecord {
    bool valid = false;
    double lat = 0.0;
    double lon = 0.0;
    std::string city;
    std::string country;
    std::string isp;
};

std::mutex g_geo_mutex;
std::unordered_map<std::string, GeoRecord> g_geo_cache;

double qpc_now_ms() noexcept {
    static LARGE_INTEGER freq = [] {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER counter{};
    QueryPerformanceCounter(&counter);
    return (static_cast<double>(counter.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);
}

std::string clean_target_input(std::string_view raw) {
    std::string s(raw);
    while (!s.empty() && (s.front() == ' ' || s.front() == '[')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == ']')) s.pop_back();
    if (s.starts_with("*.")) s.erase(0, 2);
    const size_t slash = s.find('/');
    if (slash != std::string::npos) {
        s.resize(slash);
        if (s.ends_with(".0")) s.back() = '1';
    }
    return s;
}

std::wstring utf8_to_wide(std::string_view str) {
    if (str.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), out.data(), n);
    return out;
}

std::string json_extract_str(std::string_view json, std::string_view key_prefix) {
    const size_t pos = json.find(key_prefix);
    if (pos == std::string_view::npos) return {};
    const size_t start = pos + key_prefix.size();
    const size_t end = json.find('"', start);
    return end == std::string_view::npos ? std::string{} : std::string(json.substr(start, end - start));
}

bool json_extract_num(std::string_view json, std::string_view key_prefix, double& out_val) {
    const size_t pos = json.find(key_prefix);
    if (pos == std::string_view::npos) return false;
    const char* begin = json.data() + pos + key_prefix.size();
    char* end_ptr = nullptr;
    out_val = std::strtod(begin, &end_ptr);
    return end_ptr != begin;
}

GeoRecord infer_geo_from_ptr(std::string_view hostname) {
    struct IxpCity { const char* code; const char* city; const char* cc; double lat; double lon; };
    static constexpr IxpCity kHubs[] = {
        {"iad", "Ashburn", "US", 39.04, -77.49}, {"ewr", "Newark", "US", 40.74, -74.17},
        {"nyc", "New York", "US", 40.71, -74.01}, {"lax", "Los Angeles", "US", 34.05, -118.24},
        {"sjc", "San Jose", "US", 37.34, -121.89}, {"sfo", "San Francisco", "US", 37.77, -122.42},
        {"ord", "Chicago", "US", 41.88, -87.63}, {"dfw", "Dallas", "US", 32.78, -96.80},
        {"sea", "Seattle", "US", 47.61, -122.33}, {"mia", "Miami", "US", 25.76, -80.19},
        {"lhr", "London", "GB", 51.51, -0.13}, {"lon", "London", "GB", 51.51, -0.13},
        {"fra", "Frankfurt", "DE", 50.11, 8.68}, {"ams", "Amsterdam", "NL", 52.37, 4.90},
        {"cdg", "Paris", "FR", 48.86, 2.35}, {"par", "Paris", "FR", 48.86, 2.35},
        {"mrs", "Marseille", "FR", 43.30, 5.37}, {"dxb", "Dubai", "AE", 25.20, 55.27},
        {"bom", "Mumbai", "IN", 19.08, 72.88}, {"sin", "Singapore", "SG", 1.35, 103.82},
        {"hkg", "Hong Kong", "HK", 22.32, 114.17}, {"nrt", "Tokyo", "JP", 35.68, 139.69},
        {"tyo", "Tokyo", "JP", 35.68, 139.69}, {"syd", "Sydney", "AU", -33.87, 151.21}
    };
    std::string lower(hostname);
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (const auto& h : kHubs) {
        if (lower.find(h.code) != std::string::npos) {
            return GeoRecord{true, h.lat, h.lon, h.city, h.cc, "IXP Transit"};
        }
    }
    return {};
}

GeoRecord query_geo_winhttp(std::string_view ip_or_empty) {
    HINTERNET session = WinHttpOpen(L"net-sysinfo-geo/2.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return {};
    WinHttpSetTimeouts(session, 750, 750, 750, 750);

    const std::wstring path = utf8_to_wide(
        "/json/" + std::string(ip_or_empty) + "?fields=status,countryCode,city,lat,lon,isp");
    HINTERNET conn = WinHttpConnect(session, L"ip-api.com", INTERNET_DEFAULT_HTTP_PORT, 0);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", path.c_str(), nullptr,
                                              WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0)
                         : nullptr;
    std::string body;
    if (req && WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                  WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, nullptr)) {
        char buf[1024];
        DWORD read_bytes = 0;
        while (WinHttpReadData(req, buf, sizeof(buf), &read_bytes) && read_bytes > 0 && body.size() < 4096) {
            body.append(buf, read_bytes);
        }
    }
    if (req) WinHttpCloseHandle(req);
    if (conn) WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);

    GeoRecord rec;
    if (json_extract_str(body, "\"status\":\"") == "success" &&
        json_extract_num(body, "\"lat\":", rec.lat) &&
        json_extract_num(body, "\"lon\":", rec.lon)) {
        rec.valid = true;
        rec.city = json_extract_str(body, "\"city\":\"");
        rec.country = json_extract_str(body, "\"countryCode\":\"");
        rec.isp = json_extract_str(body, "\"isp\":\"");
    }
    return rec;
}

void populate_hop_geo(TraceHopDetail& hop) {
    if (hop.timed_out || hop.address.empty()) return;
    const bool is_local = (hop.zone == "LAN_GATEWAY" || hop.zone == "ISP_CGNAT");
    const std::string cache_key = is_local ? "__SELF__" : hop.address;

    {
        std::lock_guard<std::mutex> lock(g_geo_mutex);
        const auto it = g_geo_cache.find(cache_key);
        if (it != g_geo_cache.end()) {
            if (it->second.valid) {
                hop.has_geo = true;
                hop.lat = it->second.lat;
                hop.lon = it->second.lon;
                hop.city = it->second.city;
                hop.country = it->second.country;
                hop.isp = is_local ? "Local Gateway" : it->second.isp;
            }
            return;
        }
    }

    GeoRecord fetched = query_geo_winhttp(is_local ? "" : hop.address);
    if (!fetched.valid && !hop.hostname.empty()) {
        fetched = infer_geo_from_ptr(hop.hostname);
    }

    {
        std::lock_guard<std::mutex> lock(g_geo_mutex);
        g_geo_cache[cache_key] = fetched;
    }

    if (fetched.valid) {
        hop.has_geo = true;
        hop.lat = fetched.lat;
        hop.lon = fetched.lon;
        hop.city = fetched.city;
        hop.country = fetched.country;
        hop.isp = is_local ? "Local Gateway" : fetched.isp;
    }
}

std::string run_ptr_query(const char* arpa_name) {
    PDNS_RECORDA rec = nullptr;
    const DWORD flags = DNS_QUERY_STANDARD | DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST;
    std::string out;
    if (DnsQuery_A(arpa_name, DNS_TYPE_PTR, flags, nullptr, &rec, nullptr) == 0 && rec != nullptr) {
        for (PDNS_RECORDA cur = rec; cur != nullptr; cur = cur->pNext) {
            if (cur->wType == DNS_TYPE_PTR && cur->Data.PTR.pNameHost) {
                out = cur->Data.PTR.pNameHost;
                break;
            }
        }
        DnsRecordListFree(rec, DnsFreeRecordList);
    }
    return out;
}

std::string lookup_ptr_ipv4(uint32_t ip_host) {
    char q[64]{};
    std::snprintf(q, sizeof(q), "%u.%u.%u.%u.in-addr.arpa",
                  ip_host & 0xFFU, (ip_host >> 8) & 0xFFU,
                  (ip_host >> 16) & 0xFFU, (ip_host >> 24) & 0xFFU);
    return run_ptr_query(q);
}

std::string lookup_ptr_ipv6(const uint8_t bytes[16]) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string q;
    q.reserve(76);
    for (int i = 15; i >= 0; --i) {
        q.push_back(kHex[bytes[i] & 0x0FU]);
        q.push_back('.');
        q.push_back(kHex[(bytes[i] >> 4) & 0x0FU]);
        q.push_back('.');
    }
    q += "ip6.arpa";
    return run_ptr_query(q.c_str());
}

std::string classify_ipv4_zone(uint32_t ip, bool reached, uint8_t ttl) {
    if (reached) return "DESTINATION";
    const uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFFU);
    const uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFFU);
    if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || a == 127) return "LAN_GATEWAY";
    if (a == 100 && b >= 64 && b <= 127) return "ISP_CGNAT";
    return ttl <= 3 ? "ISP_EDGE" : "BACKBONE";
}

std::string classify_ipv6_zone(const uint8_t b[16], bool reached, uint8_t ttl) {
    if (reached) return "DESTINATION";
    if (b[0] == 0xFE || (b[0] & 0xFEU) == 0xFCU) return "LAN_GATEWAY";
    return ttl <= 3 ? "ISP_EDGE" : "BACKBONE";
}

const char* icmp_status_name(ULONG status) noexcept {
    switch (status) {
        case IP_SUCCESS:               return "ECHO_REPLY";
        case IP_TTL_EXPIRED_TRANSIT:
        case IP_TTL_EXPIRED_REASSEM:   return "TTL_EXPIRED";
        case IP_DEST_NET_UNREACHABLE:  return "NET_UNREACHABLE";
        case IP_DEST_HOST_UNREACHABLE: return "HOST_UNREACHABLE";
        case IP_REQ_TIMED_OUT:         return "TIMED_OUT";
        default:                       return "ICMP_INFO";
    }
}

void finalize_hop_stats(TraceHopDetail& hop) {
    double sum = 0.0;
    double lo = 1e9;
    double hi = 0.0;
    uint8_t ok_count = 0;
    for (double p : hop.probes_ms) {
        if (p >= 0.0) {
            ++ok_count;
            sum += p;
            lo = std::min(lo, p);
            hi = std::max(hi, p);
        }
    }
    hop.received = ok_count;
    hop.timed_out = (ok_count == 0);
    hop.loss_pct = static_cast<uint8_t>(((hop.sent - ok_count) * 100U) / hop.sent);
    if (ok_count > 0) {
        hop.min_ms = lo;
        hop.max_ms = hi;
        hop.avg_ms = sum / ok_count;
        hop.jitter_ms = hi - lo;
        populate_hop_geo(hop);
    } else {
        hop.zone = "FILTERED";
        hop.icmp_status = "TIMED_OUT";
    }
}

} // namespace

ResolvedTarget resolve_trace_target(std::string_view raw_target) {
    ResolvedTarget out;
    out.input = clean_target_input(raw_target);
    if (out.input.empty()) {
        out.error = "Target host or IP is empty";
        return out;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_CANONNAME;
    addrinfo* res = nullptr;
    if (getaddrinfo(out.input.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        out.error = "Unable to resolve host: " + out.input;
        return out;
    }

    const addrinfo* chosen = res;
    for (const addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET) {
            chosen = cur;
            break;
        }
    }

    char ip_buf[INET6_ADDRSTRLEN]{};
    if (chosen->ai_family == AF_INET) {
        inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(chosen->ai_addr)->sin_addr, ip_buf, sizeof(ip_buf));
        out.is_ipv6 = false;
    } else if (chosen->ai_family == AF_INET6) {
        inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(chosen->ai_addr)->sin6_addr, ip_buf, sizeof(ip_buf));
        out.is_ipv6 = true;
    }

    out.ok = (ip_buf[0] != '\0');
    out.resolved_ip = ip_buf;
    if (res->ai_canonname && res->ai_canonname[0] != '\0') out.canonical_host = res->ai_canonname;
    freeaddrinfo(res);
    logger::info("DIAG", "Traceroute target " + out.input + " resolved to " + out.resolved_ip);
    return out;
}

TraceHopDetail probe_trace_hop(std::string_view resolved_ip, uint8_t ttl, uint32_t timeout_ms) {
    TraceHopDetail hop;
    hop.ttl = std::max<uint8_t>(1, ttl);
    const std::string ip_str = clean_target_input(resolved_ip);

    in_addr addr4{};
    if (inet_pton(AF_INET, ip_str.c_str(), &addr4) == 1) {
        HANDLE icmp = IcmpCreateFile();
        if (icmp == INVALID_HANDLE_VALUE) {
            finalize_hop_stats(hop);
            return hop;
        }
        char payload[32] = "net-sysinfo-hop";
        std::vector<uint8_t> reply_buf(sizeof(ICMP_ECHO_REPLY) + sizeof(payload) + 64);
        uint32_t responder_host_ip = 0;

        for (size_t p = 0; p < 3; ++p) {
            IP_OPTION_INFORMATION opts{};
            opts.Ttl = hop.ttl;
            const double t0 = qpc_now_ms();
            const DWORD cnt = IcmpSendEcho(icmp, addr4.s_addr, payload, sizeof(payload),
                                           &opts, reply_buf.data(),
                                           static_cast<DWORD>(reply_buf.size()), timeout_ms);
            const double dt = std::max(0.1, qpc_now_ms() - t0);
            const auto* rep = reinterpret_cast<const ICMP_ECHO_REPLY*>(reply_buf.data());
            if (cnt > 0 && (rep->Status == IP_SUCCESS ||
                            rep->Status == IP_TTL_EXPIRED_TRANSIT ||
                            rep->Status == IP_TTL_EXPIRED_REASSEM ||
                            rep->Status == IP_DEST_HOST_UNREACHABLE ||
                            rep->Status == IP_DEST_NET_UNREACHABLE)) {
                hop.probes_ms[p] = dt;
                responder_host_ip = ntohl(rep->Address);
                hop.reply_ttl = rep->Options.Ttl;
                hop.icmp_status = icmp_status_name(rep->Status);
                if (rep->Status == IP_SUCCESS || rep->Address == addr4.s_addr) hop.reached = true;
            } else if (p == 0 && cnt == 0) {
                timeout_ms = std::min<uint32_t>(timeout_ms, 260);
            }
        }
        IcmpCloseHandle(icmp);

        if (responder_host_ip != 0) {
            hop.address = format_ipv4_host(responder_host_ip);
            hop.hostname = lookup_ptr_ipv4(responder_host_ip);
            hop.zone = classify_ipv4_zone(responder_host_ip, hop.reached, hop.ttl);
        }
        finalize_hop_stats(hop);
        return hop;
    }

    in6_addr addr6{};
    if (inet_pton(AF_INET6, ip_str.c_str(), &addr6) == 1) {
        HANDLE icmp6 = Icmp6CreateFile();
        if (icmp6 == INVALID_HANDLE_VALUE) {
            finalize_hop_stats(hop);
            return hop;
        }
        sockaddr_in6 src6{};
        src6.sin6_family = AF_INET6;
        sockaddr_in6 dst6{};
        dst6.sin6_family = AF_INET6;
        dst6.sin6_addr = addr6;

        char payload[32] = "net-sysinfo-hop6";
        std::vector<uint8_t> reply_buf(sizeof(ICMPV6_ECHO_REPLY) + sizeof(payload) + 64);
        uint8_t responder6[16]{};
        bool got_addr6 = false;

        for (size_t p = 0; p < 3; ++p) {
            IP_OPTION_INFORMATION opts{};
            opts.Ttl = hop.ttl;
            const double t0 = qpc_now_ms();
            const DWORD cnt = Icmp6SendEcho2(icmp6, nullptr, nullptr, nullptr, &src6, &dst6,
                                             payload, sizeof(payload), &opts,
                                             reply_buf.data(), static_cast<DWORD>(reply_buf.size()), timeout_ms);
            const double dt = std::max(0.1, qpc_now_ms() - t0);
            const auto* rep = reinterpret_cast<const ICMPV6_ECHO_REPLY*>(reply_buf.data());
            if (cnt > 0 && (rep->Status == IP_SUCCESS ||
                            rep->Status == IP_TTL_EXPIRED_TRANSIT ||
                            rep->Status == IP_TTL_EXPIRED_REASSEM)) {
                hop.probes_ms[p] = dt;
                std::memcpy(responder6, rep->Address.sin6_addr, 16);
                got_addr6 = true;
                hop.icmp_status = icmp_status_name(rep->Status);
                if (rep->Status == IP_SUCCESS || std::memcmp(responder6, &addr6, 16) == 0) hop.reached = true;
            } else if (p == 0 && cnt == 0) {
                timeout_ms = std::min<uint32_t>(timeout_ms, 260);
            }
        }
        IcmpCloseHandle(icmp6);

        if (got_addr6) {
            char buf6[INET6_ADDRSTRLEN]{};
            inet_ntop(AF_INET6, responder6, buf6, sizeof(buf6));
            hop.address = buf6;
            hop.hostname = lookup_ptr_ipv6(responder6);
            hop.zone = classify_ipv6_zone(responder6, hop.reached, hop.ttl);
        }
        finalize_hop_stats(hop);
    }
    return hop;
}

std::string serialize_resolved_target_json(const ResolvedTarget& rt) {
    return std::string("{\"ok\":") + (rt.ok ? "true" : "false") +
           ",\"isIpv6\":" + (rt.is_ipv6 ? "true" : "false") +
           ",\"input\":\"" + json_escape(rt.input) +
           "\",\"resolvedIp\":\"" + json_escape(rt.resolved_ip) +
           "\",\"canonicalHost\":\"" + json_escape(rt.canonical_host) +
           "\",\"error\":\"" + json_escape(rt.error) + "\"}";
}

std::string serialize_trace_hop_json(const TraceHopDetail& h) {
    char buf[420];
    std::snprintf(buf, sizeof(buf),
                  "{\"ttl\":%u,\"reached\":%s,\"timedOut\":%s,\"sent\":%u,\"received\":%u,"
                  "\"lossPct\":%u,\"replyTtl\":%u,\"probesMs\":[%.1f,%.1f,%.1f],"
                  "\"minMs\":%.1f,\"avgMs\":%.1f,\"maxMs\":%.1f,\"jitterMs\":%.1f,"
                  "\"hasGeo\":%s,\"lat\":%.4f,\"lon\":%.4f,",
                  h.ttl, h.reached ? "true" : "false", h.timed_out ? "true" : "false",
                  h.sent, h.received, h.loss_pct, h.reply_ttl,
                  h.probes_ms[0], h.probes_ms[1], h.probes_ms[2],
                  h.min_ms, h.avg_ms, h.max_ms, h.jitter_ms,
                  h.has_geo ? "true" : "false", h.lat, h.lon);
    std::string j(buf);
    j += "\"city\":\"" + json_escape(h.city) +
         "\",\"country\":\"" + json_escape(h.country) +
         "\",\"isp\":\"" + json_escape(h.isp) +
         "\",\"address\":\"" + json_escape(h.address) +
         "\",\"hostname\":\"" + json_escape(h.hostname) +
         "\",\"zone\":\"" + json_escape(h.zone) +
         "\",\"icmpStatus\":\"" + json_escape(h.icmp_status) + "\"}";
    return j;
}

} // namespace netprof
