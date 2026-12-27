#include <native/diagnostics.hpp>

#include <cstdio>

namespace {

void log_message(native::LogLevel level, std::string_view message) noexcept {
    const char* name = "trace";
    if (level == native::LogLevel::info) name = "info";
    if (level == native::LogLevel::warning) name = "warning";
    if (level == native::LogLevel::error) name = "error";
    std::printf("[%s] %.*s\n", name, static_cast<int>(message.size()), message.data());
}

void crash_report(const native::CrashInfo& info) noexcept {
    std::printf("exception 0x%08X at %p\n", info.code, info.address);
}

} // namespace

int main() {
    native::set_log_callback(log_message);
    native::log(native::LogLevel::info, "diagnostics callback is active");

    if (!native::install_crash_handler(crash_report)) {
        native::log(native::LogLevel::warning, "crash handler could not be installed");
    }

    native::log(native::LogLevel::info, "no exception is triggered by this example");
    native::uninstall_crash_handler();
    return 0;
}
