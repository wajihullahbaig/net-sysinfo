#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "sys_audit.hpp"
#include "contracts.hpp"
#include "logger.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ipexport.h>
#include <icmpapi.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace netprof {
namespace {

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

std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || wstr[0] == L'\0') return {};
    const int len = static_cast<int>(std::wcslen(wstr));
    const int n = WideCharToMultiByte(CP_UTF8, 0, wstr, len, nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, len, out.data(), n, nullptr, nullptr);
    return out;
}

std::string pid_to_process_name(uint32_t pid, std::unordered_map<uint32_t, std::string>& cache) {
    if (pid == 0) return "Idle";
    if (pid == 4) return "System";
    const auto it = cache.find(pid);
    if (it != cache.end()) return it->second;

    std::string name = "pid-" + std::to_string(pid);
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h != nullptr) {
        char path[MAX_PATH]{};
        DWORD sz = MAX_PATH;
        if (QueryFullProcessImageNameA(h, 0, path, &sz) != FALSE) {
            const char* sl = std::strrchr(path, '\\');
            name = sl ? std::string(sl + 1) : std::string(path);
        }
        CloseHandle(h);
    }
    cache.emplace(pid, name);
    return name;
}

std::string classify_bind_exposure_v4(uint32_t ip_host) {
    if (ip_host == 0x7F000001U || (ip_host >> 24) == 127) return "LOOPBACK";
    return "LAN_EXPOSED";
}

// DnsGetCacheDataTable is exported by dnsapi.dll (used by ipconfig /displaydns) with a stable ABI.
struct DnsCacheRecordRaw {
    DnsCacheRecordRaw* next;
    PWSTR name;
    WORD type;
    WORD data_length;
    DWORD flags;
};

using DnsGetCacheDataTableFn = BOOL(WINAPI*)(DnsCacheRecordRaw**);
using DnsFreeFn = VOID(WINAPI*)(PVOID, int);

const char* dns_type_label(WORD t) noexcept {
    switch (t) {
        case 1:  return "A";
        case 5:  return "CNAME";
        case 12: return "PTR";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 65: return "HTTPS";
        default: return "OTHER";
    }
}

std::string clean_ping_host(std::string_view raw) {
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

} // namespace

std::vector<ListeningPort> collect_listening_ports() {
    std::vector<ListeningPort> out;
    std::unordered_map<uint32_t, std::string> pid_cache;

    DWORD sz = 0;
    GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
    if (sz > 0) {
        sz += 4096;
        std::vector<uint8_t> buf(sz);
        if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                const uint32_t ip = ntohl(r.dwLocalAddr);
                out.push_back(ListeningPort{
                    .protocol = "TCP",
                    .bind_address = format_ipv4_host(ip),
                    .port = ntohs(static_cast<u_short>(r.dwLocalPort)),
                    .pid = r.dwOwningPid,
                    .process_name = pid_to_process_name(r.dwOwningPid, pid_cache),
                    .exposure = classify_bind_exposure_v4(ip)
                });
            }
        }
    }

    DWORD sz6 = 0;
    GetExtendedTcpTable(nullptr, &sz6, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0);
    if (sz6 > 0) {
        sz6 += 4096;
        std::vector<uint8_t> buf(sz6);
        if (GetExtendedTcpTable(buf.data(), &sz6, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                const auto* a6 = reinterpret_cast<const IN6_ADDR*>(r.ucLocalAddr);
                char ip6[INET6_ADDRSTRLEN]{};
                inet_ntop(AF_INET6, a6, ip6, sizeof(ip6));
                out.push_back(ListeningPort{
                    .protocol = "TCP6",
                    .bind_address = std::string("[") + ip6 + "]",
                    .port = ntohs(static_cast<u_short>(r.dwLocalPort)),
                    .pid = r.dwOwningPid,
                    .process_name = pid_to_process_name(r.dwOwningPid, pid_cache),
                    .exposure = IN6_IS_ADDR_LOOPBACK(a6) ? "LOOPBACK" : "LAN_EXPOSED"
                });
            }
        }
    }

    DWORD usz = 0;
    GetExtendedUdpTable(nullptr, &usz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (usz > 0) {
        usz += 4096;
        std::vector<uint8_t> buf(usz);
        if (GetExtendedUdpTable(buf.data(), &usz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                const uint32_t ip = ntohl(r.dwLocalAddr);
                out.push_back(ListeningPort{
                    .protocol = "UDP",
                    .bind_address = format_ipv4_host(ip),
                    .port = ntohs(static_cast<u_short>(r.dwLocalPort)),
                    .pid = r.dwOwningPid,
                    .process_name = pid_to_process_name(r.dwOwningPid, pid_cache),
                    .exposure = classify_bind_exposure_v4(ip)
                });
            }
        }
    }

    std::sort(out.begin(), out.end(), [](const ListeningPort& a, const ListeningPort& b) {
        if (a.port != b.port) return a.port < b.port;
        return a.protocol < b.protocol;
    });
    return out;
}

std::vector<DnsCacheEntry> collect_dns_cache() {
    std::vector<DnsCacheEntry> out;
    HMODULE dnsapi = GetModuleHandleA("dnsapi.dll");
    if (!dnsapi) dnsapi = LoadLibraryA("dnsapi.dll");
    if (!dnsapi) return out;

    const auto get_cache = reinterpret_cast<DnsGetCacheDataTableFn>(
        GetProcAddress(dnsapi, "DnsGetCacheDataTable"));
    const auto dns_free = reinterpret_cast<DnsFreeFn>(GetProcAddress(dnsapi, "DnsFree"));
    if (!get_cache) return out;

    DnsCacheRecordRaw* head = nullptr;
    if (!get_cache(&head) || !head) return out;

    std::unordered_set<std::string> seen;
    for (DnsCacheRecordRaw* cur = head; cur != nullptr; cur = cur->next) {
        const std::string dom = wide_to_utf8(cur->name);
        if (dom.empty()) continue;
        const std::string rtype = dns_type_label(cur->type);
        const std::string key = dom + "|" + rtype;
        if (seen.insert(key).second && out.size() < 300) {
            out.push_back(DnsCacheEntry{dom, rtype, "Windows DNS Resolver Cache"});
        }
    }

    // DnsFreeFlat = 0 frees each cache table node safely without leaking handles.
    if (dns_free) {
        DnsCacheRecordRaw* cur = head;
        while (cur != nullptr) {
            DnsCacheRecordRaw* next = cur->next;
            if (cur->name) dns_free(cur->name, 0);
            dns_free(cur, 0);
            cur = next;
        }
    }

    std::sort(out.begin(), out.end(), [](const DnsCacheEntry& a, const DnsCacheEntry& b) {
        return a.domain < b.domain;
    });
    return out;
}

std::vector<NetworkAdapterInfo> list_ipv4_adapters(uint32_t active_ipv4_host_order) {
    std::vector<NetworkAdapterInfo> out;
    ULONG len = 16384;
    std::vector<uint8_t> buf(len);
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_INET, flags, nullptr,
                             reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &len) == ERROR_BUFFER_OVERFLOW) {
        buf.resize(len);
    }
    if (GetAdaptersAddresses(AF_INET, flags, nullptr,
                             reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &len) != NO_ERROR) {
        return out;
    }

    for (auto* ad = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); ad != nullptr; ad = ad->Next) {
        if (ad->OperStatus != IfOperStatusUp || ad->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto* ua = ad->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
            const auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
            const uint32_t ip = ntohl(sin->sin_addr.s_addr);
            out.push_back(NetworkAdapterInfo{
                .name = wide_to_utf8(ad->FriendlyName),
                .description = wide_to_utf8(ad->Description),
                .ipv4 = format_ipv4_host(ip),
                .ipv4_host_order = ip,
                .speed_mbps = ad->ReceiveLinkSpeed / 1000000ULL,
                .is_current = (ip == active_ipv4_host_order)
            });
            break;
        }
    }
    return out;
}

PingResult run_ping_once(std::string_view raw_target, uint32_t timeout_ms) {
    PingResult out;
    out.target = clean_ping_host(raw_target);
    if (out.target.empty()) {
        out.error = "Empty ping target";
        return out;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(out.target.c_str(), nullptr, &hints, &res) != 0 || !res) {
        out.error = "DNS resolution failed";
        out.status = "DNS_FAIL";
        return out;
    }

    const addrinfo* chosen = res;
    for (const addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET) {
            chosen = cur;
            break;
        }
    }

    char ip_str[INET6_ADDRSTRLEN]{};
    char payload[32] = "net-sysinfo-ping";
    if (chosen->ai_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(chosen->ai_addr);
        inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str));
        out.resolved_ip = ip_str;

        HANDLE icmp = IcmpCreateFile();
        if (icmp != INVALID_HANDLE_VALUE) {
            std::vector<uint8_t> reply(sizeof(ICMP_ECHO_REPLY) + sizeof(payload) + 64);
            const double t0 = qpc_now_ms();
            const DWORD cnt = IcmpSendEcho(icmp, sin->sin_addr.s_addr, payload, sizeof(payload),
                                           nullptr, reply.data(), static_cast<DWORD>(reply.size()), timeout_ms);
            const double dt = std::max(0.1, qpc_now_ms() - t0);
            const auto* rep = reinterpret_cast<const ICMP_ECHO_REPLY*>(reply.data());
            if (cnt > 0 && rep->Status == IP_SUCCESS) {
                out.ok = true;
                out.rtt_ms = dt;
                out.reply_ttl = rep->Options.Ttl;
                out.status = "OK";
            } else {
                out.status = "TIMED_OUT";
                out.error = "Request timed out";
            }
            IcmpCloseHandle(icmp);
        }
    } else if (chosen->ai_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(chosen->ai_addr);
        inet_ntop(AF_INET6, &sin6->sin6_addr, ip_str, sizeof(ip_str));
        out.resolved_ip = ip_str;

        HANDLE icmp6 = Icmp6CreateFile();
        if (icmp6 != INVALID_HANDLE_VALUE) {
            sockaddr_in6 src6{};
            src6.sin6_family = AF_INET6;
            sockaddr_in6 dst6 = *sin6;
            std::vector<uint8_t> reply(sizeof(ICMPV6_ECHO_REPLY) + sizeof(payload) + 64);
            const double t0 = qpc_now_ms();
            const DWORD cnt = Icmp6SendEcho2(icmp6, nullptr, nullptr, nullptr, &src6, &dst6,
                                             payload, sizeof(payload), nullptr,
                                             reply.data(), static_cast<DWORD>(reply.size()), timeout_ms);
            const double dt = std::max(0.1, qpc_now_ms() - t0);
            const auto* rep = reinterpret_cast<const ICMPV6_ECHO_REPLY*>(reply.data());
            if (cnt > 0 && rep->Status == IP_SUCCESS) {
                out.ok = true;
                out.rtt_ms = dt;
                out.status = "OK";
            } else {
                out.status = "TIMED_OUT";
                out.error = "Request timed out";
            }
            IcmpCloseHandle(icmp6);
        }
    }

    freeaddrinfo(res);
    return out;
}

bool relaunch_elevated(uint16_t port) {
    char exe_path[MAX_PATH]{};
    if (GetModuleFileNameA(nullptr, exe_path, MAX_PATH) == 0) {
        return false;
    }
    const std::string params = "--port " + std::to_string(port);
    const HINSTANCE rc = ShellExecuteA(nullptr, "runas", exe_path, params.c_str(), nullptr, SW_SHOWNORMAL);
    const bool ok = reinterpret_cast<intptr_t>(rc) > 32;
    if (ok) {
        logger::info("APP", "Launched elevated net-profiler.exe via UAC");
    } else {
        logger::warn("APP", "UAC elevation canceled or denied");
    }
    return ok;
}

std::string serialize_ports_json(const std::vector<ListeningPort>& ports) {
    std::string j = "{\"ports\":[";
    char num[64];
    for (size_t i = 0; i < ports.size(); ++i) {
        if (i > 0) j.push_back(',');
        const auto& p = ports[i];
        j += "{\"protocol\":\"" + json_escape(p.protocol) +
             "\",\"bindAddress\":\"" + json_escape(p.bind_address) +
             "\",\"processName\":\"" + json_escape(p.process_name) +
             "\",\"exposure\":\"" + json_escape(p.exposure) + "\",";
        std::snprintf(num, sizeof(num), "\"port\":%u,\"pid\":%u}", p.port, p.pid);
        j += num;
    }
    j += "]}";
    return j;
}

std::string serialize_dns_cache_json(const std::vector<DnsCacheEntry>& entries) {
    std::string j = "{\"entries\":[";
    for (size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) j.push_back(',');
        const auto& e = entries[i];
        j += "{\"domain\":\"" + json_escape(e.domain) +
             "\",\"type\":\"" + json_escape(e.record_type) +
             "\",\"source\":\"" + json_escape(e.data) + "\"}";
    }
    j += "]}";
    return j;
}

std::string serialize_adapters_json(const std::vector<NetworkAdapterInfo>& adapters) {
    std::string j = "{\"adapters\":[";
    char num[96];
    for (size_t i = 0; i < adapters.size(); ++i) {
        if (i > 0) j.push_back(',');
        const auto& a = adapters[i];
        j += "{\"name\":\"" + json_escape(a.name) +
             "\",\"description\":\"" + json_escape(a.description) +
             "\",\"ipv4\":\"" + json_escape(a.ipv4) + "\",";
        std::snprintf(num, sizeof(num), "\"speedMbps\":%llu,\"isCurrent\":%s}",
                      static_cast<unsigned long long>(a.speed_mbps),
                      a.is_current ? "true" : "false");
        j += num;
    }
    j += "]}";
    return j;
}

std::string serialize_ping_json(const PingResult& r) {
    char num[128];
    std::snprintf(num, sizeof(num), "{\"ok\":%s,\"rttMs\":%.1f,\"replyTtl\":%u,",
                  r.ok ? "true" : "false", r.rtt_ms, r.reply_ttl);
    std::string j(num);
    j += "\"target\":\"" + json_escape(r.target) +
         "\",\"resolvedIp\":\"" + json_escape(r.resolved_ip) +
         "\",\"status\":\"" + json_escape(r.status) +
         "\",\"error\":\"" + json_escape(r.error) + "\"}";
    return j;
}

} // namespace netprof
