#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "geoip.hpp"
#include "contracts.hpp"
#include "logger.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace netprof {
namespace {

std::mutex g_mutex;
std::condition_variable g_cv;
std::unordered_map<std::string, GeoLocation> g_cache;
std::unordered_set<std::string> g_queued;
std::deque<std::string> g_queue;
std::atomic<bool> g_stop{false};
std::thread g_worker;

std::string strip_brackets(std::string_view raw) {
    std::string s(raw);
    while (!s.empty() && (s.front() == '[' || s.front() == ' ')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ']' || s.back() == ' ')) s.pop_back();
    return s;
}

bool is_non_public_ip(std::string_view ip) {
    if (ip.empty()) return true;
    in_addr a4{};
    if (inet_pton(AF_INET, std::string(ip).c_str(), &a4) == 1) {
        const uint32_t h = ntohl(a4.s_addr);
        const uint8_t a = static_cast<uint8_t>((h >> 24) & 0xFFU);
        const uint8_t b = static_cast<uint8_t>((h >> 16) & 0xFFU);
        if (a == 0 || a == 10 || a == 127 || a >= 224) return true;
        if (a == 192 && b == 168) return true;
        if (a == 172 && b >= 16 && b <= 31) return true;
        if (a == 100 && b >= 64 && b <= 127) return true;
        if (a == 169 && b == 254) return true;
        return false;
    }
    in6_addr a6{};
    if (inet_pton(AF_INET6, std::string(ip).c_str(), &a6) == 1) {
        if (IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_UNSPECIFIED(&a6)) return true;
        const uint8_t first = a6.u.Byte[0];
        if (first == 0xFE || (first & 0xFEU) == 0xFCU || first == 0xFF) return true;
        return false;
    }
    return true;
}

std::string cache_prefix_key(std::string_view ip) {
    in_addr a4{};
    if (inet_pton(AF_INET, std::string(ip).c_str(), &a4) == 1) {
        return format_ipv4_subnet24(ntohl(a4.s_addr));
    }
    return std::string(ip);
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

GeoLocation infer_geo_from_ptr(std::string_view hostname) {
    if (hostname.empty()) return {};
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
            return GeoLocation{true, h.lat, h.lon, h.city, h.cc, "IXP Transit"};
        }
    }
    return {};
}

GeoLocation parse_geo_object(std::string_view obj) {
    GeoLocation rec;
    if (json_extract_str(obj, "\"status\":\"") == "success" &&
        json_extract_num(obj, "\"lat\":", rec.lat) &&
        json_extract_num(obj, "\"lon\":", rec.lon)) {
        rec.valid = true;
        rec.city = json_extract_str(obj, "\"city\":\"");
        rec.country = json_extract_str(obj, "\"countryCode\":\"");
        rec.isp = json_extract_str(obj, "\"isp\":\"");
    }
    return rec;
}

std::string winhttp_request(const wchar_t* method, std::string_view path_utf8, std::string_view post_body) {
    HINTERNET session = WinHttpOpen(L"net-sysinfo-geo/2.1", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return {};
    WinHttpSetTimeouts(session, 1200, 1200, 1200, 1500);

    const std::wstring wpath = utf8_to_wide(path_utf8);
    HINTERNET conn = WinHttpConnect(session, L"ip-api.com", INTERNET_DEFAULT_HTTP_PORT, 0);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, method, wpath.c_str(), nullptr,
                                              WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0)
                         : nullptr;
    std::string body;
    if (req) {
        const wchar_t* hdr = post_body.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS
                                               : L"Content-Type: application/json\r\n";
        const DWORD hdr_len = post_body.empty() ? 0 : static_cast<DWORD>(-1L);
        LPVOID data_ptr = post_body.empty() ? WINHTTP_NO_REQUEST_DATA
                                            : const_cast<char*>(post_body.data());
        const DWORD data_len = static_cast<DWORD>(post_body.size());
        if (WinHttpSendRequest(req, hdr, hdr_len, data_ptr, data_len, data_len, 0) &&
            WinHttpReceiveResponse(req, nullptr)) {
            char buf[2048];
            DWORD read_bytes = 0;
            while (WinHttpReadData(req, buf, sizeof(buf), &read_bytes) && read_bytes > 0 && body.size() < 65536) {
                body.append(buf, read_bytes);
            }
        }
        WinHttpCloseHandle(req);
    }
    if (conn) WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    return body;
}

void fetch_batch(const std::vector<std::string>& ips) {
    if (ips.empty()) return;
    std::string req_json = "[";
    for (size_t i = 0; i < ips.size(); ++i) {
        if (i > 0) req_json.push_back(',');
        req_json += "\"" + json_escape(ips[i]) + "\"";
    }
    req_json.push_back(']');

    const std::string resp = winhttp_request(
        L"POST", "/batch?fields=status,query,countryCode,city,lat,lon,isp", req_json);
    if (resp.size() < 10) return;

    size_t pos = 0;
    size_t resolved_count = 0;
    std::lock_guard<std::mutex> lock(g_mutex);
    while (pos < resp.size()) {
        const size_t open = resp.find('{', pos);
        if (open == std::string::npos) break;
        const size_t close = resp.find('}', open);
        if (close == std::string::npos) break;

        const std::string_view obj(resp.data() + open, close - open + 1);
        const std::string query_ip = json_extract_str(obj, "\"query\":\"");
        if (!query_ip.empty()) {
            const GeoLocation loc = parse_geo_object(obj);
            g_cache[query_ip] = loc;
            if (loc.valid) {
                g_cache[cache_prefix_key(query_ip)] = loc;
                ++resolved_count;
            }
        }
        pos = close + 1;
    }
    if (resolved_count > 0) {
        logger::info("GEOIP", "Batch-geolocated " + std::to_string(resolved_count) + " active endpoints");
    }
}

void worker_loop() {
    const std::string self_resp = winhttp_request(
        L"GET", "/json/?fields=status,countryCode,city,lat,lon,isp", {});
    const GeoLocation self_loc = parse_geo_object(self_resp);
    if (self_loc.valid) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_cache["__SELF__"] = self_loc;
        logger::info("GEOIP", "Home origin geolocated: " + self_loc.city + ", " + self_loc.country);
    }

    while (!g_stop.load()) {
        std::vector<std::string> batch;
        {
            std::unique_lock<std::mutex> lock(g_mutex);
            g_cv.wait_for(lock, std::chrono::seconds(2), [] {
                return g_stop.load() || !g_queue.empty();
            });
            if (g_stop.load()) break;
            if (g_queue.empty()) continue;
        }

        // Coalesce newly discovered flows before firing one batch request.
        std::this_thread::sleep_for(std::chrono::milliseconds(350));
        if (g_stop.load()) break;

        {
            std::lock_guard<std::mutex> lock(g_mutex);
            while (!g_queue.empty() && batch.size() < 40) {
                batch.push_back(std::move(g_queue.front()));
                g_queue.pop_front();
            }
        }
        if (!batch.empty()) {
            fetch_batch(batch);
            for (int i = 0; i < 35 && !g_stop.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }
}

} // namespace

void geoip_start() {
    g_stop.store(false);
    if (!g_worker.joinable()) {
        g_worker = std::thread(worker_loop);
    }
}

void geoip_stop() {
    g_stop.store(true);
    g_cv.notify_all();
    if (g_worker.joinable()) {
        g_worker.join();
    }
}

GeoLocation geoip_self_location() {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_cache.find("__SELF__");
    return it != g_cache.end() ? it->second : GeoLocation{};
}

GeoLocation geoip_lookup_cached(std::string_view raw_ip, std::string_view ptr_hint) {
    const std::string ip = strip_brackets(raw_ip);
    if (is_non_public_ip(ip)) {
        GeoLocation self = geoip_self_location();
        if (self.valid) self.isp = "Local Network";
        return self;
    }

    {
        std::lock_guard<std::mutex> lock(g_mutex);
        const auto exact = g_cache.find(ip);
        if (exact != g_cache.end() && exact->second.valid) return exact->second;
        const auto pref = g_cache.find(cache_prefix_key(ip));
        if (pref != g_cache.end() && pref->second.valid) return pref->second;
    }
    return infer_geo_from_ptr(ptr_hint);
}

GeoLocation geoip_lookup_sync(std::string_view raw_ip, std::string_view ptr_hint) {
    const std::string ip = strip_brackets(raw_ip);
    if (is_non_public_ip(ip)) {
        GeoLocation self = geoip_self_location();
        if (!self.valid) {
            self = parse_geo_object(winhttp_request(
                L"GET", "/json/?fields=status,countryCode,city,lat,lon,isp", {}));
            if (self.valid) {
                std::lock_guard<std::mutex> lock(g_mutex);
                g_cache["__SELF__"] = self;
            }
        }
        if (self.valid) self.isp = "Local Gateway";
        return self;
    }

    const GeoLocation cached = geoip_lookup_cached(ip);
    if (cached.valid) return cached;

    GeoLocation fetched = parse_geo_object(winhttp_request(
        L"GET", "/json/" + ip + "?fields=status,countryCode,city,lat,lon,isp", {}));
    if (!fetched.valid) fetched = infer_geo_from_ptr(ptr_hint);

    std::lock_guard<std::mutex> lock(g_mutex);
    g_cache[ip] = fetched;
    if (fetched.valid) g_cache[cache_prefix_key(ip)] = fetched;
    return fetched;
}

void geoip_enqueue_async(std::string_view raw_ip) {
    const std::string ip = strip_brackets(raw_ip);
    if (is_non_public_ip(ip)) return;

    const std::string key = cache_prefix_key(ip);
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_cache.find(ip) != g_cache.end() || g_cache.find(key) != g_cache.end()) return;
    if (g_queued.size() > 1024) g_queued.clear();
    if (g_queued.insert(key).second && g_queue.size() < 160) {
        g_queue.push_back(ip);
        g_cv.notify_one();
    }
}

} // namespace netprof
