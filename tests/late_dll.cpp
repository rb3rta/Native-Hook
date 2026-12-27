// Loaded and unloaded by native_tests to try hooks on a DLL that is not there yet.
#include <windows.h>

static volatile int from_startup = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int late_value(int x) {
    volatile int result = x;
    result = result + 1;
    return result;
}

// What late_value(1) returned while this DLL was starting up.
extern "C" __declspec(dllexport) int late_startup_value() { return from_startup; }

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) from_startup = late_value(1);
    return TRUE;
}
