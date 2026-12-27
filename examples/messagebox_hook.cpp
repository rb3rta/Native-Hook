#include <native/native.hpp>
#include <windows.h>
#include <cstdio>
#include <utility>

namespace {
native::Hook<decltype(&MessageBoxW)> message_box;

int WINAPI hooked_message_box(HWND window, LPCWSTR text, LPCWSTR title, UINT type) {
    return message_box.original(window, L"[Native Hook] " , title, type);
}
}

int wmain() {
    auto prepared = native::prepare(&MessageBoxW, hooked_message_box);
    if (!prepared) {
        std::fprintf(stderr, "prepare failed: %s\n",
                     native::to_string(prepared.error()).c_str());
        return 1;
    }

    message_box = std::move(*prepared);
    if (!message_box.enable()) {
        std::fprintf(stderr, "enable failed\n");
        return 1;
    }

    MessageBoxW(nullptr, L"Native Hook example", L"Test", MB_OK);
    return 0;
}
