#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace netprof {

class HttpSseServer {
public:
    HttpSseServer() = default;
    ~HttpSseServer();

    HttpSseServer(const HttpSseServer&) = delete;
    HttpSseServer& operator=(const HttpSseServer&) = delete;

    bool start(uint16_t preferred_port);
    void stop();
    void broadcast_tick(std::string_view json_payload);

    void set_active_ip(uint32_t ipv4_host_order) noexcept { active_ip_.store(ipv4_host_order); }
    void set_control_handlers(std::function<bool(uint32_t)> on_switch_adapter,
                              std::function<void()> on_elevate_exit);

    uint16_t bound_port() const noexcept { return bound_port_; }
    size_t client_count() const;

private:
    void accept_loop();
    void handle_client(uintptr_t client_sock);
    void spawn_diagnostic_response(uintptr_t client_sock, std::string path, std::string query);

    uintptr_t listen_socket_ = ~static_cast<uintptr_t>(0);
    uint16_t bound_port_ = 0;
    std::atomic<bool> stop_requested_{false};
    std::atomic<int> active_diag_workers_{0};
    std::atomic<uint32_t> active_ip_{0};
    std::function<bool(uint32_t)> on_switch_adapter_;
    std::function<void()> on_elevate_exit_;
    std::thread accept_thread_;

    mutable std::mutex clients_mutex_;
    std::vector<uintptr_t> sse_clients_;
    std::string latest_json_ = "{}";
};

} // namespace netprof
