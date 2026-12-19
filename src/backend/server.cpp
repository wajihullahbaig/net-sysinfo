#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "server.hpp"
#include "embedded_ui.hpp"
#include "logger.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdio>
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

std::string extract_request_path(std::string_view req) {
    const size_t sp1 = req.find(' ');
    if (sp1 == std::string_view::npos) return "/";
    const size_t sp2 = req.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos) return "/";
    std::string_view raw_path = req.substr(sp1 + 1, sp2 - sp1 - 1);
    const size_t q = raw_path.find('?');
    if (q != std::string_view::npos) {
        raw_path = raw_path.substr(0, q);
    }
    return std::string(raw_path);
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

void HttpSseServer::stop() {
    stop_requested_.store(true);
    if (listen_socket_ != ~static_cast<uintptr_t>(0)) {
        closesocket(static_cast<SOCKET>(listen_socket_));
        listen_socket_ = ~static_cast<uintptr_t>(0);
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }

    std::lock_guard<std::mutex> lock(clients_mutex_);
    for (uintptr_t raw : sse_clients_) {
        closesocket(static_cast<SOCKET>(raw));
    }
    sse_clients_.clear();
}

void HttpSseServer::accept_loop() {
    const SOCKET listen_sock = static_cast<SOCKET>(listen_socket_);
    while (!stop_requested_.load()) {
        fd_set read_set;
        FD_ZERO(&read_set);
        FD_SET(listen_sock, &read_set);
        timeval tv{0, 200000};

        const int ready = select(0, &read_set, nullptr, nullptr, &tv);
        if (ready <= 0) {
            continue;
        }

        SOCKET client = accept(listen_sock, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            continue;
        }
        handle_client(static_cast<uintptr_t>(client));
    }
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

    const std::string path = extract_request_path(std::string_view(req_buf, static_cast<size_t>(n)));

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
        char hdr[256];
        std::snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 200 OK\r\n"
                      "Content-Type: application/json; charset=utf-8\r\n"
                      "Cache-Control: no-store\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      snap.size());
        send_all(client, hdr, std::strlen(hdr));
        send_all(client, snap.data(), snap.size());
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
