#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <atomic>

#include <native/diagnostics.hpp>

namespace {

std::atomic<native::LogCallback> g_log_callback{nullptr};
std::atomic<native::CrashCallback> g_crash_callback{nullptr};
std::atomic<void*> g_exception_handler{nullptr};

LONG CALLBACK on_exception(PEXCEPTION_POINTERS pointers) noexcept {
    const native::CrashCallback callback = g_crash_callback.load(std::memory_order_acquire);
    if (callback && pointers && pointers->ExceptionRecord) {
        const auto* record = pointers->ExceptionRecord;
        callback(native::CrashInfo{
            record->ExceptionCode,
            record->ExceptionAddress,
            pointers,
        });
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

} // namespace

namespace native {

void set_log_callback(LogCallback callback) noexcept {
    g_log_callback.store(callback, std::memory_order_release);
}

void log(LogLevel level, std::string_view message) noexcept {
    const LogCallback callback = g_log_callback.load(std::memory_order_acquire);
    if (callback) callback(level, message);
}

bool install_crash_handler(CrashCallback callback) noexcept {
    if (!callback || g_exception_handler.load(std::memory_order_acquire)) return false;

    g_crash_callback.store(callback, std::memory_order_release);
    void* handler = AddVectoredExceptionHandler(1, on_exception);
    if (!handler) {
        g_crash_callback.store(nullptr, std::memory_order_release);
        return false;
    }

    void* expected = nullptr;
    if (!g_exception_handler.compare_exchange_strong(expected, handler,
                                                     std::memory_order_release,
                                                     std::memory_order_relaxed)) {
        RemoveVectoredExceptionHandler(handler);
        g_crash_callback.store(nullptr, std::memory_order_release);
        return false;
    }
    return true;
}

void uninstall_crash_handler() noexcept {
    void* handler = g_exception_handler.exchange(nullptr, std::memory_order_acq_rel);
    g_crash_callback.store(nullptr, std::memory_order_release);
    if (handler) RemoveVectoredExceptionHandler(handler);
}

} // namespace native
