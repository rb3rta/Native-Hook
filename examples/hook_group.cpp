#include <native/native.hpp>
#include <windows.h>

#include <cstdio>
#include <utility>

namespace {
native::Hook<decltype(&MessageBoxW)> first;
native::Hook<decltype(&MessageBoxW)> second;

int WINAPI first_detour(HWND window, LPCWSTR /*text*/, LPCWSTR title, UINT type) {
    return first.original(window, L"[first hook]", title, type);
}

int WINAPI second_detour(HWND window, LPCWSTR /*text*/, LPCWSTR title, UINT type) {
    return second.original(window, L"[second hook]", title, type);
}
}

int wmain() {
    auto a = native::prepare(&MessageBoxW, first_detour);
    auto b = native::prepare(&MessageBoxW, second_detour);
    if (!a || !b) {
        std::puts("could not prepare hooks");
        return 1;
    }

    first = std::move(*a);
    second = std::move(*b);

    auto group = native::make_group(first, second);
    if (auto enabled = group.enable(); !enabled) {
        std::printf("group enable failed: %s\n", native::to_string(enabled.error()));
        return 1;
    }

    MessageBoxW(nullptr, L"HookGroup is active", L"Native Hook", MB_OK);
    if (auto disabled = group.disable(); !disabled) {
        std::printf("group disable failed: %s\\n", native::to_string(disabled.error()));
        return 1;
    }
    return 0;
}
