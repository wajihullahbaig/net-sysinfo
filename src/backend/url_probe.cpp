#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "diagnostics.hpp"
#include "contracts.hpp"
#include "logger.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <string>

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

std::wstring utf8_to_wide(std::string_view str) {
    if (str.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), out.data(), n);
    return out;
}

std::string wide_to_utf8(const wchar_t* wstr, size_t len) {
    if (len == 0) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(len), out.data(), n, nullptr, nullptr);
    return out;
}

struct WinHttpTimings {
    double connect_start = 0.0;
    double connected_at = 0.0;
    double send_at = 0.0;
};

void CALLBACK winhttp_timing_cb(HINTERNET, DWORD_PTR ctx, DWORD code, LPVOID, DWORD) {
    if (ctx == 0) return;
    auto* t = reinterpret_cast<WinHttpTimings*>(ctx);
    const double now = qpc_now_ms();
    if (code == WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER && t->connect_start == 0.0) t->connect_start = now;
    else if (code == WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER && t->connected_at == 0.0) t->connected_at = now;
    else if (code == WINHTTP_CALLBACK_STATUS_SENDING_REQUEST && t->send_at == 0.0) t->send_at = now;
}

} // namespace

UrlProbeResult run_url_probe(std::string_view raw_url, uint32_t timeout_ms) {
    UrlProbeResult out;
    std::string url(raw_url);
    while (!url.empty() && url.front() == ' ') url.erase(url.begin());
    while (!url.empty() && url.back() == ' ') url.pop_back();
    if (url.empty()) {
        out.error = "Empty URL";
        return out;
    }
    if (!url.starts_with("http://") && !url.starts_with("https://")) url = "https://" + url;
    out.normalized_url = url;

    const std::wstring wurl = utf8_to_wide(url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    wchar_t host_buf[256]{};
    wchar_t path_buf[1024]{};
    parts.lpszHostName = host_buf;
    parts.dwHostNameLength = 255;
    parts.lpszUrlPath = path_buf;
    parts.dwUrlPathLength = 1023;

    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &parts)) {
        out.error = "Invalid URL syntax";
        return out;
    }

    const std::string host_utf8 = wide_to_utf8(parts.lpszHostName, parts.dwHostNameLength);
    const std::wstring path_w = parts.dwUrlPathLength > 0
                                    ? std::wstring(parts.lpszUrlPath, parts.dwUrlPathLength)
                                    : L"/";
    const bool is_https = (parts.nScheme == INTERNET_SCHEME_HTTPS);

    const double t_dns0 = qpc_now_ms();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* dns_res = nullptr;
    if (getaddrinfo(host_utf8.c_str(), nullptr, &hints, &dns_res) != 0 || dns_res == nullptr) {
        out.error = "DNS lookup failed for " + host_utf8;
        logger::warn("DIAG", out.error);
        return out;
    }
    out.dns_ms = std::max(0.1, qpc_now_ms() - t_dns0);

    char ip_str[INET6_ADDRSTRLEN]{};
    if (dns_res->ai_family == AF_INET) {
        inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(dns_res->ai_addr)->sin_addr, ip_str, sizeof(ip_str));
    } else if (dns_res->ai_family == AF_INET6) {
        inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(dns_res->ai_addr)->sin6_addr, ip_str, sizeof(ip_str));
    }
    out.resolved_ip = ip_str;
    freeaddrinfo(dns_res);

    HINTERNET session = WinHttpOpen(L"net-sysinfo/2.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        out.error = "WinHttpOpen failed";
        return out;
    }

    const int to = static_cast<int>(timeout_ms);
    WinHttpSetTimeouts(session, to, to, to, to);
    WinHttpSetStatusCallback(session, winhttp_timing_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);

    HINTERNET conn = WinHttpConnect(session, std::wstring(parts.lpszHostName, parts.dwHostNameLength).c_str(),
                                    parts.nPort, 0);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", path_w.c_str(), nullptr,
                                              WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                              is_https ? WINHTTP_FLAG_SECURE : 0)
                         : nullptr;
    if (!req) {
        if (conn) WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        out.error = "Failed to open HTTP request";
        return out;
    }

    WinHttpTimings timings{};
    const double req_t0 = qpc_now_ms();
    const BOOL sent = WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                         WINHTTP_NO_REQUEST_DATA, 0, 0,
                                         reinterpret_cast<DWORD_PTR>(&timings));
    const BOOL recvd = sent ? WinHttpReceiveResponse(req, nullptr) : FALSE;
    const double req_end = qpc_now_ms();

    if (!sent || !recvd) {
        out.error = "Connection or TLS/HTTP failure (Win32 code " + std::to_string(GetLastError()) + ")";
        logger::warn("DIAG", "URL probe failed for " + url + ": " + out.error);
    } else {
        DWORD status_code = 0;
        DWORD sz = sizeof(status_code);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &sz, WINHTTP_NO_HEADER_INDEX);

        wchar_t status_buf[128]{};
        DWORD st_bytes = sizeof(status_buf);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_TEXT, WINHTTP_HEADER_NAME_BY_INDEX,
                                status_buf, &st_bytes, WINHTTP_NO_HEADER_INDEX)) {
            out.status_text = wide_to_utf8(status_buf, std::wcslen(status_buf));
        }

        wchar_t srv_buf[128]{};
        DWORD srv_bytes = sizeof(srv_buf);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_SERVER, WINHTTP_HEADER_NAME_BY_INDEX,
                                srv_buf, &srv_bytes, WINHTTP_NO_HEADER_INDEX)) {
            out.server_header = wide_to_utf8(srv_buf, std::wcslen(srv_buf));
        }

        out.ok = true;
        out.status_code = static_cast<uint16_t>(status_code);
        if (timings.connect_start > 0.0 && timings.connected_at >= timings.connect_start) {
            out.connect_ms = timings.connected_at - timings.connect_start;
        }
        if (is_https && timings.connected_at > 0.0 && timings.send_at >= timings.connected_at) {
            out.tls_ms = timings.send_at - timings.connected_at;
        }
        const double ttfb_anchor = timings.send_at > 0.0 ? timings.send_at : req_t0;
        out.ttfb_ms = std::max(0.1, req_end - ttfb_anchor);
        out.total_ms = out.dns_ms + (req_end - req_t0);
        logger::info("DIAG", "URL probe " + url + " -> HTTP " + std::to_string(out.status_code) +
                             " (" + std::to_string(static_cast<int>(out.total_ms)) + " ms)");
    }

    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    return out;
}

std::string serialize_probe_json(const UrlProbeResult& res) {
    char num[256];
    std::snprintf(num, sizeof(num),
                  "{\"ok\":%s,\"statusCode\":%u,\"dnsMs\":%.1f,\"connectMs\":%.1f,"
                  "\"tlsMs\":%.1f,\"ttfbMs\":%.1f,\"totalMs\":%.1f,",
                  res.ok ? "true" : "false", res.status_code,
                  res.dns_ms, res.connect_ms, res.tls_ms, res.ttfb_ms, res.total_ms);
    std::string j(num);
    j += "\"url\":\"" + json_escape(res.normalized_url) +
         "\",\"resolvedIp\":\"" + json_escape(res.resolved_ip) +
         "\",\"statusText\":\"" + json_escape(res.status_text) +
         "\",\"serverHeader\":\"" + json_escape(res.server_header) +
         "\",\"error\":\"" + json_escape(res.error) + "\"}";
    return j;
}

} // namespace netprof
