#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "logger.hpp"

#include <chrono>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>

#include <spdlog/sinks/base_sink.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

namespace netprof::logger {
namespace {

constexpr size_t kMaxUiRingEntries = 120;

const char* level_label(spdlog::level::level_enum lvl) noexcept {
    switch (lvl) {
        case spdlog::level::trace:
        case spdlog::level::debug: return "DEBUG";
        case spdlog::level::info:  return "INFO";
        case spdlog::level::warn:  return "WARN";
        default:                   return "ERROR";
    }
}

class UiRingSink final : public spdlog::sinks::base_sink<std::mutex> {
public:
    std::vector<LogRecord> snapshot(size_t max_items) {
        std::lock_guard<std::mutex> lock(this->mutex_);
        std::vector<LogRecord> out;
        const size_t count = entries_.size() < max_items ? entries_.size() : max_items;
        out.reserve(count);
        const auto start = entries_.end() - static_cast<std::ptrdiff_t>(count);
        for (auto it = start; it != entries_.end(); ++it) {
            out.push_back(*it);
        }
        return out;
    }

protected:
    void sink_it_(const spdlog::details::log_msg& msg) override {
        const auto epoch_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                msg.time.time_since_epoch())
                .count());
        std::string_view payload(msg.payload.data(), msg.payload.size());
        std::string tag = "APP";
        std::string body(payload);

        if (payload.size() > 3 && payload.front() == '[') {
            const size_t close = payload.find(']');
            if (close != std::string_view::npos && close > 1) {
                tag.assign(payload.substr(1, close - 1));
                const size_t text_start =
                    (close + 1 < payload.size() && payload[close + 1] == ' ') ? close + 2 : close + 1;
                body.assign(payload.substr(text_start));
            }
        }

        if (entries_.size() >= kMaxUiRingEntries) {
            entries_.pop_front();
        }
        entries_.push_back(LogRecord{
            .seq = ++next_seq_,
            .timestamp_ms = epoch_ms,
            .level = level_label(msg.level),
            .tag = std::move(tag),
            .message = std::move(body)
        });
    }

    void flush_() override {}

private:
    std::deque<LogRecord> entries_;
    uint64_t next_seq_ = 0;
};

std::shared_ptr<spdlog::logger> g_app_logger;
std::shared_ptr<spdlog::logger> g_jsonl_logger;
std::shared_ptr<UiRingSink> g_ui_sink;

std::string format_tagged(std::string_view tag, std::string_view message) {
    std::string out;
    out.reserve(tag.size() + message.size() + 3);
    out.push_back('[');
    out.append(tag);
    out.append("] ");
    out.append(message);
    return out;
}

} // namespace

uint64_t now_epoch_ms() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

bool init(const ProfilerConfig& cfg) {
    std::error_code ec;
    std::filesystem::create_directories(cfg.log_dir, ec);
    if (ec) {
        return false;
    }

    g_ui_sink = std::make_shared<UiRingSink>();
    auto console_sink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
    auto file_sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
        cfg.log_dir + "/net-profiler.log", cfg.log_max_bytes, cfg.log_max_files);

    std::vector<spdlog::sink_ptr> sinks{console_sink, file_sink, g_ui_sink};
    g_app_logger = std::make_shared<spdlog::logger>("netprof", sinks.begin(), sinks.end());
    g_app_logger->set_pattern("%Y-%m-%d %H:%M:%S.%e [%^%l%$] %v");
    g_app_logger->set_level(spdlog::level::info);
    g_app_logger->flush_on(spdlog::level::info);

    if (cfg.enable_jsonl) {
        auto jsonl_sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
            cfg.log_dir + "/traffic-events.jsonl", cfg.log_max_bytes, cfg.log_max_files);
        g_jsonl_logger = std::make_shared<spdlog::logger>("netprof_jsonl", jsonl_sink);
        g_jsonl_logger->set_pattern("%v");
        g_jsonl_logger->set_level(spdlog::level::info);
        g_jsonl_logger->flush_on(spdlog::level::info);
    }

    info("LOGGER", "Initialized spdlog rotating app logger and UI log ring");
    return true;
}

void shutdown() {
    if (g_app_logger) {
        g_app_logger->flush();
        g_app_logger.reset();
    }
    if (g_jsonl_logger) {
        g_jsonl_logger->flush();
        g_jsonl_logger.reset();
    }
    g_ui_sink.reset();
    spdlog::shutdown();
}

void debug(std::string_view tag, std::string_view message) {
    if (g_app_logger) {
        g_app_logger->debug(format_tagged(tag, message));
    }
}

void info(std::string_view tag, std::string_view message) {
    if (g_app_logger) {
        g_app_logger->info(format_tagged(tag, message));
    }
}

void warn(std::string_view tag, std::string_view message) {
    if (g_app_logger) {
        g_app_logger->warn(format_tagged(tag, message));
    }
}

void error(std::string_view tag, std::string_view message) {
    if (g_app_logger) {
        g_app_logger->error(format_tagged(tag, message));
    }
}

void write_jsonl(std::string_view json_line) {
    if (g_jsonl_logger) {
        g_jsonl_logger->info(json_line);
    }
}

std::vector<LogRecord> snapshot_recent(size_t max_items) {
    if (!g_ui_sink) {
        return {};
    }
    return g_ui_sink->snapshot(max_items);
}

} // namespace netprof::logger
