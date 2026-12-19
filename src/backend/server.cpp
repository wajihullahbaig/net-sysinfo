#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "server.hpp"
#include "diagnostics.hpp"
#include "embedded_ui.hpp"
#include "logger.hpp"
#include "sys_audit.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace netprof {
namespace {

bool send_all(SOCKET sock, const char* data, size_t len) noexcept {
    size_t sent_total = 0;
    while (sent_total < len) {
        const int chunk = send(sock, data + sent_total, static_cast<int>(len - sent_total), 0);
        if (chunk <= 0) {
            return false;
        }
        sent_total += static_cast<size_t>(chunk);
    }
    return true;
}

void send_json_response(SOCKET sock, std::string_view json_body) noexcept {
    char hdr[256];
    std::snprintf(hdr, sizeof(hdr),
                  "HTTP/1.1 200 OK\r\n"
                  "Content-Type: application/json; charset=utf-8\r\n"
                  "Cache-Control: no-store\r\n"
                  "Content-Length: %zu\r\n"
                  "Connection: close\r\n\r\n",
                  json_body.size());
    send_all(sock, hdr, std::strlen(hdr));
    send_all(sock, json_body.data(), json_body.size());
}

void split_request_target(std::string_view req, std::string& out_path, std::string& out_query) {
    out_path = "/";
    out_query.clear();
    const size_t sp1 = req.find(' ');
    if (sp1 == std::string_view::npos) return;
    const size_t sp2 = req.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos) return;
    const std::string_view target = req.substr(sp1 + 1, sp2 - sp1 - 1);
    const size_t q = target.find('?');
    if (q == std::string_view::npos) {
        out_path.assign(target);
    } else {
        out_path.assign(target.substr(0, q));
        out_query.assign(target.substr(q + 1));
    }
}

int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::string url_decode(std::string_view encoded) {
    std::string out;
    out.reserve(encoded.size());
    for (size_t i = 0; i < encoded.size(); ++i) {
        const char c = encoded[i];
        if (c == '+') {
            out.push_back(' ');
        } else if (c == '%' && i + 2 < encoded.size()) {
            const int hi = hex_val(encoded[i + 1]);
            const int lo = hex_val(encoded[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
            out.push_back(c);
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string query_param(std::string_view query, std::string_view key) {
    size_t pos = 0;
    while (pos < query.size()) {
        const size_t amp = query.find('&', pos);
        const std::string_view pair = amp == std::string_view::npos
                                          ? query.substr(pos)
                                          : query.substr(pos, amp - pos);
        const size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
            return url_decode(pair.substr(eq + 1));
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return {};
}

} // namespace

HttpSseServer::~HttpSseServer() {
    stop();
}

bool HttpSseServer::start(uint16_t preferred_port) {
    stop();
    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        logger::error("SERVER", "Failed to create loopback TCP socket");
        return false;
    }

    uint16_t chosen_port = 0;
    for (uint16_t offset = 0; offset <= 10; ++offset) {
        const uint16_t candidate = static_cast<uint16_t>(preferred_port + offset);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(candidate);
        if (bind(listen_sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
            chosen_port = candidate;
            break;
        }
    }

    if (chosen_port == 0 || listen(listen_sock, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(listen_sock);
        logger::error("SERVER", "Unable to bind loopback server near port " + std::to_string(preferred_port));
        return false;
    }

    listen_socket_ = static_cast<uintptr_t>(listen_sock);
    bound_port_ = chosen_port;
    stop_requested_.store(false);
    accept_thread_ = std::thread(&HttpSseServer::accept_loop, this);
    logger::info("SERVER", "Serving UI & SSE stream on http://127.0.0.1:" + std::to_string(bound_port_));
    return true;
}

void HttpSseServer::set_control_handlers(std::function<bool(uint32_t)> on_switch_adapter,
                                         std::function<void()> on_elevate_exit) {
    on_switch_adapter_ = std::move(on_switch_adapter);
    on_elevate_exit_ = std::move(on_elevate_exit);
}

void HttpSseServer::stop() {
    stop_requested_.store(true);
    if (listen_socket_ != ~static_cast<uintptr_t>(0)) {
        closesocket(static_cast<SOCKET>(listen_socket_));
        listen_socket_ = ~static_cast<uintptr_t>(0);
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }

    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        for (uintptr_t raw : sse_clients_) {
            closesocket(static_cast<SOCKET>(raw));
        }
        sse_clients_.clear();
    }

    for (int wait_step = 0; wait_step < 40 && active_diag_workers_.load() > 0; ++wait_step) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

void HttpSseServer::accept_loop() {
    const SOCKET listen_sock = static_cast<SOCKET>(listen_socket_);
    while (!stop_requested_.load()) {
        fd_set read_set;
        FD_ZERO(&read_set);
        FD_SET(listen_sock, &read_set);
        timeval tv{0, 200000};

        if (select(0, &read_set, nullptr, nullptr, &tv) <= 0) {
            continue;
        }
        SOCKET client = accept(listen_sock, nullptr, nullptr);
        if (client != INVALID_SOCKET) {
            handle_client(static_cast<uintptr_t>(client));
        }
    }
}

void HttpSseServer::spawn_diagnostic_response(uintptr_t client_raw, std::string path, std::string query) {
    if (active_diag_workers_.load() >= 6) {
        const SOCKET s = static_cast<SOCKET>(client_raw);
        send_json_response(s, "{\"ok\":false,\"error\":\"Diagnostic worker busy\"}");
        closesocket(s);
        return;
    }

    active_diag_workers_.fetch_add(1);
    std::thread([this, client_raw, p = std::move(path), q = std::move(query)]() {
        const SOCKET sock = static_cast<SOCKET>(client_raw);
        const DWORD send_to = 5000;
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&send_to), sizeof(send_to));

        std::string json = "{\"ok\":false}";
        if (p == "/api/tracert/resolve") {
            const auto rt = resolve_trace_target(query_param(q, "target"));
            json = serialize_resolved_target_json(rt);
        } else if (p == "/api/tracert/hop") {
            const std::string ip = query_param(q, "ip");
            const int ttl = std::clamp(std::atoi(query_param(q, "ttl").c_str()), 1, 32);
            const auto hop = probe_trace_hop(ip, static_cast<uint8_t>(ttl));
            json = serialize_trace_hop_json(hop);
        } else if (p == "/api/probe") {
            const auto res = run_url_probe(query_param(q, "url"));
            json = serialize_probe_json(res);
        } else if (p == "/api/ping") {
            const auto res = run_ping_once(query_param(q, "target"));
            json = serialize_ping_json(res);
        } else if (p == "/api/audit/ports") {
            json = serialize_ports_json(collect_listening_ports());
        } else if (p == "/api/audit/dns") {
            json = serialize_dns_cache_json(collect_dns_cache());
        } else if (p == "/api/adapters") {
            json = serialize_adapters_json(list_ipv4_adapters(active_ip_.load()));
        } else if (p == "/api/adapter") {
            const std::string ip_str = query_param(q, "ip");
            in_addr addr{};
            if (inet_pton(AF_INET, ip_str.c_str(), &addr) == 1 && on_switch_adapter_) {
                const uint32_t ip_host = ntohl(addr.s_addr);
                const bool switched = on_switch_adapter_(ip_host);
                json = std::string("{\"ok\":") + (switched ? "true" : "false") +
                       ",\"ipv4\":\"" + json_escape(ip_str) + "\"}";
            } else {
                json = "{\"ok\":false,\"error\":\"Invalid IPv4 address\"}";
            }
        } else if (p == "/api/elevate") {
            const bool launched = relaunch_elevated(bound_port_);
            json = std::string("{\"ok\":") + (launched ? "true" : "false") + "}";
            send_json_response(sock, json);
            closesocket(sock);
            active_diag_workers_.fetch_sub(1);
            if (launched && on_elevate_exit_) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
                on_elevate_exit_();
            }
            return;
        }

        send_json_response(sock, json);
        closesocket(sock);
        active_diag_workers_.fetch_sub(1);
    }).detach();
}

void HttpSseServer::handle_client(uintptr_t client_raw) {
    const SOCKET client = static_cast<SOCKET>(client_raw);
    const DWORD timeout_ms = 500;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
    const BOOL nodelay = TRUE;
    setsockopt(client, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    char req_buf[2048]{};
    const int n = recv(client, req_buf, sizeof(req_buf) - 1, 0);
    if (n <= 0) {
        closesocket(client);
        return;
    }

    std::string path;
    std::string query;
    split_request_target(std::string_view(req_buf, static_cast<size_t>(n)), path, query);

    if (path == "/api/tracert/resolve" || path == "/api/tracert/hop" || path == "/api/probe" ||
        path == "/api/ping" || path == "/api/audit/ports" || path == "/api/audit/dns" ||
        path == "/api/adapters" || path == "/api/adapter" || path == "/api/elevate") {
        spawn_diagnostic_response(client_raw, std::move(path), std::move(query));
        return;
    }

    if (path == "/api/stream") {
        const char* sse_hdr =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: keep-alive\r\n"
            "Access-Control-Allow-Origin: *\r\n\r\n";
        if (!send_all(client, sse_hdr, std::strlen(sse_hdr))) {
            closesocket(client);
            return;
        }

        std::lock_guard<std::mutex> lock(clients_mutex_);
        const std::string initial_msg = "event: tick\ndata: " + latest_json_ + "\n\n";
        if (send_all(client, initial_msg.data(), initial_msg.size())) {
            sse_clients_.push_back(client_raw);
            logger::info("SERVER", "SSE visualizer client connected (" +
                                   std::to_string(sse_clients_.size()) + " active)");
        } else {
            closesocket(client);
        }
        return;
    }

    if (path == "/api/snapshot") {
        std::string snap;
        {
            std::lock_guard<std::mutex> lock(clients_mutex_);
            snap = latest_json_;
        }
        send_json_response(client, snap);
        closesocket(client);
        return;
    }

    if (path == "/" || path == "/index.html") {
        char hdr[256];
        std::snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 200 OK\r\n"
                      "Content-Type: text/html; charset=utf-8\r\n"
                      "Cache-Control: no-store\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      kEmbeddedIndexHtmlSize);
        send_all(client, hdr, std::strlen(hdr));
        send_all(client, reinterpret_cast<const char*>(kEmbeddedIndexHtml), kEmbeddedIndexHtmlSize);
        closesocket(client);
        return;
    }

    const char* no_content = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
    send_all(client, no_content, std::strlen(no_content));
    closesocket(client);
}

void HttpSseServer::broadcast_tick(std::string_view json_payload) {
    const std::string frame = "event: tick\ndata: " + std::string(json_payload) + "\n\n";
    std::lock_guard<std::mutex> lock(clients_mutex_);
    latest_json_.assign(json_payload);

    for (auto it = sse_clients_.begin(); it != sse_clients_.end();) {
        const SOCKET sock = static_cast<SOCKET>(*it);
        if (!send_all(sock, frame.data(), frame.size())) {
            closesocket(sock);
            it = sse_clients_.erase(it);
        } else {
            ++it;
        }
    }
}

size_t HttpSseServer::client_count() const {
    std::lock_guard<std::mutex> lock(clients_mutex_);
    return sse_clients_.size();
}

} // namespace netprof
