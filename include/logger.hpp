#pragma once

#include "contracts.hpp"

#include <cstdint>
#include <string_view>
#include <vector>

namespace netprof::logger {

bool init(const ProfilerConfig& cfg);
void shutdown();

void debug(std::string_view tag, std::string_view message);
void info(std::string_view tag, std::string_view message);
void warn(std::string_view tag, std::string_view message);
void error(std::string_view tag, std::string_view message);

void write_jsonl(std::string_view json_line);

std::vector<LogRecord> snapshot_recent(size_t max_items = 40);
uint64_t now_epoch_ms() noexcept;

} // namespace netprof::logger
