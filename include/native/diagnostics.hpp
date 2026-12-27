#pragma once

#include <cstdint>
#include <string_view>

namespace native {

enum class LogLevel : std::uint8_t {
    trace,
    info,
    warning,
    error,
};

using LogCallback = void (*)(LogLevel level, std::string_view message) noexcept;

void set_log_callback(LogCallback callback) noexcept;
void log(LogLevel level, std::string_view message) noexcept;

struct CrashInfo {
    std::uint32_t code;
    void* address;
    void* exception_pointers;
};

using CrashCallback = void (*)(const CrashInfo& info) noexcept;

// Installs an opt-in vectored exception callback. The callback never handles the exception;
// Windows continues its normal exception dispatch afterward.
bool install_crash_handler(CrashCallback callback) noexcept;
void uninstall_crash_handler() noexcept;

} // namespace native
