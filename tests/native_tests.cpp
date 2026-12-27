#include <native/native.hpp>

#include "decoder.hpp"

#define NOMINMAX
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <span>
#include <string>
#include <thread>
#include <typeinfo>
#include <crtdbg.h>
#include <utility>
#include <vector>

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::printf("FAILED %s:%d: %s\n", __FILE__, __LINE__, #condition); \
            std::fflush(stdout);                                            \
            std::_Exit(1);                                                  \
        }                                                                   \
    } while (0)

using native::Error;
using Fn = int(__cdecl*)(int);
constexpr bool kX64 = sizeof(void*) == 8;

native::Hook<Fn> g_hook;
int __cdecl plus_1000(int x) { return g_hook.original(x) + 1000; }

bool shadow_stack_on() {
#ifdef _WIN64
    return _rdsspq() != 0;
#else
    return false;
#endif
}

// Puts machine code in its own executable page, far from this program on x64.
unsigned char* emit(std::initializer_list<int> bytes) {
    auto* page = static_cast<unsigned char*>(
        VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    CHECK(page);
    std::memset(page, 0xCC, 4096);
    auto* out = page + 64;
    for (int b : bytes) *out++ = static_cast<unsigned char>(b);
    return page + 64;
}
Fn as_fn(void* p) { return reinterpret_cast<Fn>(p); }

// Hooks, checks hooked and original results, unhooks, checks the bytes came back.
void check_round_trip(unsigned char* code, int argument, int expected) {
    unsigned char before[32];
    std::memcpy(before, code, sizeof before);
    CHECK(as_fn(code)(argument) == expected);
    auto hook = native::prepare(as_fn(code), plus_1000);
    if (!hook) std::printf("%s\n", native::to_string(hook.error()));
    CHECK(hook);
    g_hook = std::move(*hook);
    CHECK(as_fn(code)(argument) == expected);  // prepared, not enabled
    CHECK(g_hook.enable());
    CHECK(as_fn(code)(argument) == expected + 1000);
    CHECK(g_hook.original(argument) == expected);
    g_hook = {};
    CHECK(as_fn(code)(argument) == expected);
    CHECK(std::memcmp(before, code, sizeof before) == 0);
}

void check_refused(std::initializer_list<int> bytes, Error error) {
    auto* code = emit(bytes);
    unsigned char before[32];
    std::memcpy(before, code, sizeof before);
    auto hook = native::prepare(as_fn(code), plus_1000);
    CHECK(!hook && hook.error() == error);
    CHECK(std::memcmp(before, code, sizeof before) == 0);
}

void test_decoder() {
    struct Case { std::initializer_list<int> bytes; int x86, x64; };  // expected length, 0 = invalid
    const Case cases[] = {
        {{0x90}, 1, 1},
        {{0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8}, 1, 10},          // mov rax, imm64
        {{0x66, 0xB8, 1, 2}, 4, 4},
        {{0xA1, 1, 2, 3, 4, 5, 6, 7, 8}, 5, 9},                 // mov eax, [moffs]
        {{0xF6, 0x05, 1, 2, 3, 4, 5}, 7, 7},                    // test byte [m], imm8
        {{0xF6, 0x15, 1, 2, 3, 4}, 6, 6},                       // not byte [m]
        {{0x8B, 0x84, 0x24, 1, 2, 3, 4}, 7, 7},                 // SIB + disp32
        {{0x67, 0x8B, 0x06, 1, 2}, 5, 3},                       // 16-bit addressing on x86
        {{0xC5, 0xF8, 0x77}, 3, 3},                             // vzeroupper
        {{0xC5, 0x00}, 2, 0},                                   // lds, or a cut-off VEX prefix
        {{0x62, 0xF1, 0x7C, 0x48, 0x10, 0x01}, 6, 6},           // vmovups zmm0, [rcx]
        {{0xC8, 1, 2, 3}, 4, 4},                                // enter
        {{0x06}, 1, 0},
        {{0xE8, 1, 2, 3}, 0, 0},                                // cut off
        {{0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x90}, 0, 0},
    };
    for (const Case& c : cases) {
        unsigned char bytes[16]{};
        std::size_t n = 0;
        for (int b : c.bytes) bytes[n++] = static_cast<unsigned char>(b);
        CHECK(native::detail::decode(bytes, n, false).length == c.x86);
        CHECK(native::detail::decode(bytes, n, true).length == c.x64);
    }
}

void test_relocation() {
    if (shadow_stack_on())
        return void(std::printf("  skipped: synthetic relocation is incompatible with CET shadow stacks\\n"));

    // Plain: mov eax, 5 / ret
    check_round_trip(emit({0xB8, 5, 0, 0, 0, 0xC3}), 0, 5);
    // Shorter than the patch, padded with int3: xor eax, eax / ret
    check_round_trip(emit({0x31, 0xC0, 0xC3}), 0, 0);
    // Short jmp, padded, widened: jmp +6 ... mov eax, 7 / ret
    check_round_trip(emit({0xEB, 6, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xB8, 7, 0, 0, 0, 0xC3}), 0, 7);
    // Long jmp first, like an incremental-link thunk
    check_round_trip(emit({0xE9, 3, 0, 0, 0, 0xCC, 0xCC, 0xCC, 0xB8, 8, 0, 0, 0, 0xC3}), 0, 8);
    // call rel32 first, then add eax, 1 / ret ... mov eax, 8 / ret
    check_round_trip(emit({0xE8, 11, 0, 0, 0, 0x83, 0xC0, 1, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
                           0xB8, 8, 0, 0, 0, 0xC3}), 0, 9);

    // Short jcc inside the patch, taken and not taken: test arg / je +6 / mov eax, 1 / ret / mov eax, 2 / ret
#ifdef _WIN64
    auto* branch = emit({0x85, 0xC9, 0x74, 6, 0xB8, 1, 0, 0, 0, 0xC3, 0xB8, 2, 0, 0, 0, 0xC3});
#else
    auto* branch = emit({0x31, 0xC0, 0x74, 6, 0xB8, 1, 0, 0, 0, 0xC3, 0xB8, 2, 0, 0, 0, 0xC3});
    // Taken needs ZF=1 (xor eax, eax). Not taken is covered by jne:
    check_round_trip(emit({0x31, 0xC0, 0x75, 6, 0xB8, 1, 0, 0, 0, 0xC3, 0xB8, 2, 0, 0, 0, 0xC3}), 0, 1);
#endif
    check_round_trip(branch, 0, 2);
    if (kX64) check_round_trip(branch, 1, 1);

#ifdef _WIN64
    // mov eax, [rip+2] / ret / pad / 1234
    check_round_trip(emit({0x8B, 0x05, 2, 0, 0, 0, 0xC3, 0xCC, 0xD2, 4, 0, 0}), 0, 1234);
#endif
}

void test_refusals() {
    check_refused({0xC3, 0x55, 0x55, 0x55, 0x55, 0x55}, Error::FunctionTooShort);        // ret, then other code
    check_refused({0xFF, 0xD0, 0x90, 0x90, 0x90, 0xC3}, Error::UnsafeBranch);            // call eax returns into patch
    check_refused({0xE3, 0x10, 0x90, 0x90, 0x90, 0xC3}, Error::CannotRelocate);          // jecxz
    check_refused({0xE8, 0, 0, 0, 0, 0x58, 0xC3}, Error::CannotRelocate);                // call next / pop eax
    check_refused({0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x75, 0xFA, 0xC3}, Error::UnsafeBranch);  // loop to offset 2
    check_refused({0x0F, 0x04, 0x90, 0x90, 0x90}, Error::UnknownInstruction);

    static int data = 0;
    CHECK(native::prepare(as_fn(&data), plus_1000).error() == Error::NotExecutable);
    CHECK(native::prepare(as_fn(nullptr), plus_1000).error() == Error::InvalidArgument);
    CHECK(native::prepare(plus_1000, plus_1000).error() == Error::InvalidArgument);
    CHECK(native::Hook<Fn>{}.enable().error() == Error::InvalidArgument);
}

void test_lifecycle() {
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    void* first_trampoline = nullptr;
    {
        auto hook = native::hook(as_fn(code), +[](int) { return 77; });
        CHECK(hook && hook->enabled());
        CHECK(as_fn(code)(0) == 77);
        first_trampoline = reinterpret_cast<void*>(hook->original);

        native::Hook<Fn> moved = std::move(*hook);
        CHECK(as_fn(code)(0) == 77 && moved.original(0) == 5 && !hook->original);
        CHECK(moved.disable() && as_fn(code)(0) == 5);
        CHECK(moved.disable());  // no-op
        CHECK(moved.enable() && as_fn(code)(0) == 77);
    }
    CHECK(as_fn(code)(0) == 5);
    {
        auto again = native::hook(as_fn(code), +[](int) { return 88; });
        CHECK(again && as_fn(code)(0) == 88);
        CHECK(reinterpret_cast<void*>(again->original) == first_trampoline);
    }

    // The code changed between hooks, so the old trampoline must not be reused.
    code[1] = 6;
    {
        auto changed = native::hook(as_fn(code), +[](int) { return 99; });
        CHECK(changed && as_fn(code)(0) == 99 && changed->original(0) == 6);

        // Another library patches over us and still chains to our jump.
        unsigned char ours[5];
        std::memcpy(ours, code, 5);
        code[0] = 0xCC;
        CHECK(changed->disable().error() == Error::TargetModified);
        changed = native::Hook<Fn>{};  // released while patched over
        std::memcpy(code, ours, 5);
        CHECK(as_fn(code)(0) == 6);  // our leftover jump passes straight through
    }
}

void test_system_functions() {
    static native::Hook<decltype(&lstrlenW)> length;
    auto a = native::prepare(&lstrlenW, [](LPCWSTR s) -> int { return length.original(s) + 100; });
    CHECK(a);
    length = std::move(*a);
    CHECK(length.enable());
    CHECK(lstrlenW(L"four") == 104);
    length = {};
    CHECK(lstrlenW(L"four") == 4);

    static native::Hook<decltype(&CreateFileW)> create;
    static int calls = 0;
    auto b = native::prepare(&CreateFileW, [](LPCWSTR n, DWORD ac, DWORD s, LPSECURITY_ATTRIBUTES sa, DWORD d, DWORD f, HANDLE t) -> HANDLE {
        ++calls;
        return create.original(n, ac, s, sa, d, f, t);
    });
    CHECK(b);
    create = std::move(*b);
    CHECK(create.enable());
    HANDLE nul = CreateFileW(L"NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(nul != INVALID_HANDLE_VALUE && calls == 1);
    CloseHandle(nul);
    create = {};
}

// Builds (but never enables) a hook on every export, to try real prologues.
void test_system_exports() {
    int ready = 0, refused = 0, counts[16]{};
    for (const wchar_t* name : {L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"ucrtbase.dll", L"user32.dll"}) {
        auto* base = reinterpret_cast<unsigned char*>(LoadLibraryW(name));
        CHECK(base);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
        const auto entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        auto* table = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + entry.VirtualAddress);
        auto* functions = reinterpret_cast<DWORD*>(base + table->AddressOfFunctions);
        for (DWORD i = 0; i < table->NumberOfFunctions; ++i) {
            const DWORD rva = functions[i];
            if (!rva || rva - entry.VirtualAddress < entry.Size) continue;  // unused or forwarded
            auto hook = native::prepare(as_fn(base + rva), plus_1000);
            if (hook) {
                ++ready;
            } else if (hook.error() != Error::NotExecutable) {  // exported data
                ++refused;
                ++counts[static_cast<int>(hook.error())];
            }
        }
    }
    std::printf("  %d exports can be hooked, %d refused\n", ready, refused);
    for (int i = 0; i < 16; ++i)
        if (counts[i]) std::printf("    %d: %s\n", counts[i], native::to_string(static_cast<Error>(i)));
    CHECK(ready > 20 * refused);
}

// A thread stopped partway through the overwritten bytes must continue in the trampoline.
void test_moves_paused_thread() {
    if (shadow_stack_on()) return void(std::printf("  skipped: Windows refuses to move threads under CET\n"));
    auto* code = emit({0x90, 0x90, 0x90, 0xB8, 5, 0, 0, 0, 0xC3});
    HANDLE thread = CreateThread(nullptr, 0, [](void*) -> DWORD { return 0; }, nullptr, CREATE_SUSPENDED, nullptr);
    CHECK(thread);
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(thread, &context));
#ifdef _WIN64
    auto& ip = context.Rip;
#else
    auto& ip = context.Eip;
#endif
    ip = reinterpret_cast<std::uintptr_t>(code + 2);
    CHECK(SetThreadContext(thread, &context));
    auto other = native::prepare(as_fn(emit({0xB8, 6, 0, 0, 0, 0xC3})), +[](int) { return 1; });
    auto hook = native::prepare(as_fn(code), +[](int) { return 1; });
    CHECK(other && hook && native::enable_all(*other, *hook));
    CHECK(GetThreadContext(thread, &context));
    CHECK(ip == reinterpret_cast<std::uintptr_t>(hook->original) + 2);
    TerminateThread(thread, 0);
    CloseHandle(thread);
}

void test_stress() {
    auto* code = emit({0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xB8, 5, 0, 0, 0, 0xC3});
    std::atomic<bool> stop = false;
    std::atomic<long long> hooked = 0, plain = 0;
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i)
        threads.emplace_back([&, i] {
            while (!stop) {
                const int result = as_fn(code)(0);
                CHECK(result == 5 || result == 6);
                (result == 6 ? hooked : plain)++;
                if (i < 2) std::free(std::malloc(64));  // contend for the heap lock
                if (i == 7) std::thread([] {}).join();  // threads coming and going
            }
        });
    // Timed, not counted: pausing threads takes far longer on an overloaded machine.
    int rounds = 0;
    const auto start = std::chrono::steady_clock::now();
    for (; std::chrono::steady_clock::now() - start < std::chrono::seconds(5); ++rounds) {
        auto hook = native::hook(as_fn(code), +[](int) { return 6; });
        if (!hook) std::printf("round %d: %s\n", rounds, native::to_string(hook.error()));
        CHECK(hook);
    }
    const std::chrono::duration<double, std::micro> time = std::chrono::steady_clock::now() - start;
    stop = true;
    for (auto& t : threads) t.join();
    CHECK(hooked > 0 && plain > 0);
    std::printf("  %d hook/unhook rounds with 8 busy threads: %.0f us each (%lld hooked, %lld plain calls)\n",
                rounds, time.count() / rounds, hooked.load(), plain.load());
}

// __stdcall methods take the object as a normal first parameter on both targets, like COM.
struct Counter {
    explicit Counter(int base) : base(base) {}
    virtual int __stdcall add(int x) { return base + x; }
    virtual int __stdcall subtract(int x) { return base - x; }
    virtual int method(int x) { return base * x; }
    int base;
};
native::PointerHook<int(__stdcall*)(Counter*, int)> g_add, g_add_outer;
int __stdcall add_hook(Counter* self, int x) { return g_add.original(self, x) + 1000; }
int __stdcall add_outer_hook(Counter* self, int x) { return g_add_outer.original(self, x) + 5000; }

#ifdef _WIN64
native::PointerHook<int (*)(Counter*, int)> g_method;
int method_hook(Counter* self, int x) { return g_method.original(self, x) + 1000; }
#else
native::PointerHook<int(__fastcall*)(Counter*, void*, int)> g_method;
int __fastcall method_hook(Counter* self, void* edx, int x) { return g_method.original(self, edx, x) + 1000; }
#endif

DWORD protection_of(void* p) {
    MEMORY_BASIC_INFORMATION info{};
    CHECK(VirtualQuery(p, &info, sizeof info));
    return info.Protect;
}

void test_vtable() {
    Counter first(10), second(20);
    Counter* volatile a = &first;  // volatile, so calls really go through the vtable
    Counter* volatile b = &second;
    void* vtable = *reinterpret_cast<void**>(&first);
    const DWORD protection = protection_of(vtable);

    g_add = std::move(*native::prepare_vtable(&first, 0, add_hook));
    CHECK(a->add(1) == 11);  // prepared, not enabled
    CHECK(g_add.enable() && g_add.enabled());
    CHECK(a->add(1) == 1011 && b->add(1) == 1021);  // same class, same vtable
    CHECK(a->subtract(1) == 9 && g_add.original(&first, 1) == 11);
    CHECK(protection_of(vtable) == protection);

    // A second hook stacks on the first and must come off first.
    g_add_outer = std::move(*native::prepare_vtable(&first, 0, add_outer_hook));
    CHECK(g_add_outer.enable() && a->add(1) == 6011);
    CHECK(g_add.disable().error() == Error::TargetModified && a->add(1) == 6011);
    g_add_outer = {};
    CHECK(a->add(1) == 1011);
    CHECK(g_add.disable() && a->add(1) == 11 && g_add.enable());
    g_add = {};
    CHECK(a->add(1) == 11);

    g_method = std::move(*native::prepare_vtable(&first, 2, method_hook));
    CHECK(g_method.enable() && a->method(3) == 1030);
    g_method = {};
    CHECK(a->method(3) == 30 && protection_of(vtable) == protection);

    static int data = 0;
    void* fake_vtable[] = {&data};
    void* fake_object = fake_vtable;
    CHECK(native::prepare_vtable(&fake_object, 0, add_hook).error() == Error::NotExecutable);
    CHECK(native::prepare_vtable(nullptr, 0, add_hook).error() == Error::InvalidArgument);
    CHECK(!native::PointerHook<Fn>{}.enable());
}

// Its own function, because optimized code may load an import's address once and reuse it.
__declspec(noinline) int imported_length(LPCWSTR s) { return lstrlenW(s); }

struct Special : Counter {
    using Counter::Counter;
    int __stdcall subtract(int x) override { return base - 2 * x; }
};

void test_object() {
    auto vtable_of = [](Counter& c) { return *reinterpret_cast<void**>(&c); };
    Special first(10), second(20);
    Counter* volatile a = &first;
    Counter* volatile b = &second;
    void* const original = vtable_of(first);

    g_add = std::move(*native::prepare_object(&first, 0, add_hook));
    CHECK(a->add(1) == 11 && a->subtract(1) == 8 && a->method(3) == 30);  // prepared, not enabled
    CHECK(g_add.enable());
    CHECK(a->add(1) == 1011 && b->add(1) == 21);  // only this object
    CHECK(a->subtract(1) == 8 && a->method(3) == 30 && g_add.original(&first, 1) == 11);
    CHECK(vtable_of(second) == original && vtable_of(first) != original);
    CHECK(typeid(*a) == typeid(Special) && dynamic_cast<Special*>(static_cast<Counter*>(a)) == &first);

    CHECK(native::prepare_object(&first, 0, add_hook).error() == Error::InvalidArgument);  // already there
    g_add = {};

    // Several hooks on one object, released in either order.
    for (bool add_first : {true, false}) {
        g_add = std::move(*native::prepare_object(&first, 0, add_hook));
        g_method = std::move(*native::prepare_object(&first, 2, method_hook));
        CHECK(g_add.enable() && g_method.enable());
        CHECK(a->add(1) == 1011 && a->method(3) == 1030 && b->method(3) == 60);
        if (add_first) g_add = {}; else g_method = {};
        CHECK(a->add(1) == (add_first ? 11 : 1011) && a->method(3) == (add_first ? 1030 : 30));
        g_add = {};
        g_method = {};
        CHECK(vtable_of(first) == original && a->add(1) == 11 && a->method(3) == 30);
    }

    // The next hook on the same object reuses its copy, but other objects never get it.
    void* tables[3];
    for (int i = 0; i < 3; ++i) {
        auto hook = native::prepare_object(i == 1 ? &second : &first, 0, add_hook);
        CHECK(hook);
        tables[i] = vtable_of(i == 1 ? second : first);
    }
    CHECK(tables[0] == tables[2] && tables[0] != tables[1] && vtable_of(second) == original);

    // A class-wide hook set through a hooked object goes to the class, not into the object's copy.
    g_add = std::move(*native::prepare_object(&first, 0, add_hook));
    g_add_outer = std::move(*native::prepare_vtable(&first, 0, add_outer_hook));
    CHECK(g_add.enable() && g_add_outer.enable());
    CHECK(a->add(1) == 1011 && b->add(1) == 5021);
    g_add = {};
    CHECK(a->add(1) == 5011);
    g_add_outer = {};
    CHECK(a->add(1) == 11 && b->add(1) == 21);

    // An object copied byte for byte from a hooked one is told apart from it.
    alignas(Special) unsigned char bytes[sizeof(Special)];
    g_add = std::move(*native::prepare_object(&first, 0, add_hook));
    CHECK(g_add.enable());
    std::memcpy(bytes, &first, sizeof bytes);
    auto* clone = reinterpret_cast<Special*>(bytes);
    {
        auto hook = native::prepare_object(clone, 0, add_hook);
        CHECK(hook && vtable_of(*clone) != vtable_of(first) && vtable_of(*clone) != original);
    }
    CHECK(vtable_of(*clone) == original && a->add(1) == 1011);
    g_add = {};

    // The object goes away before its hook: other data, then unmapped memory.
    auto* page = static_cast<unsigned char*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    CHECK(page);
    for (bool unmap : {false, true}) {
        auto* gone = new (page) Special(5);
        g_add = std::move(*native::prepare_object(gone, 0, add_hook));
        CHECK(g_add.enable() && g_add.disable());
        std::memset(page, 0x55, sizeof(Special));
        if (unmap) CHECK(VirtualFree(page, 0, MEM_RELEASE));
        CHECK(g_add.enable().error() == Error::TargetModified);
        g_add = {};
        if (!unmap) CHECK(page[0] == 0x55 && page[sizeof(void*) - 1] == 0x55);
    }

    auto* deleted = new Special(5);
    g_add = std::move(*native::prepare_object(deleted, 0, add_hook));
    CHECK(g_add.enable() && static_cast<Counter* volatile>(deleted)->add(1) == 1006);
    delete deleted;  // with its hook still enabled
    g_add = {};

    CHECK(native::prepare_object(&first, 500, add_hook).error() == Error::NotExecutable);
    CHECK(native::prepare_object(nullptr, 0, add_hook).error() == Error::InvalidArgument);
    CHECK(vtable_of(first) == original);
}

void test_iat() {
    static native::PointerHook<decltype(&lstrlenW)> length;
    HMODULE self = GetModuleHandleW(nullptr);
    const auto direct = reinterpret_cast<decltype(&lstrlenW)>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "lstrlenW")));
    auto hook = native::prepare_iat<decltype(&lstrlenW)>(self, "lstrlenW", [](LPCWSTR s) { return length.original(s) + 100; });
    CHECK(hook);
    length = std::move(*hook);
    CHECK(imported_length(L"four") == 4);
    CHECK(length.enable());
    CHECK(imported_length(L"four") == 104 && direct(L"four") == 4);  // only this module's calls
    length = {};
    CHECK(imported_length(L"four") == 4);

    CHECK(native::prepare_iat(self, "NoSuchFunction", plus_1000).error() == Error::ImportNotFound);
    CHECK(native::prepare_iat(nullptr, "lstrlenW", plus_1000).error() == Error::InvalidArgument);
    CHECK(native::prepare_iat(&length, "lstrlenW", plus_1000).error() == Error::InvalidArgument);
    CHECK(native::prepare_iat(self, nullptr, plus_1000).error() == Error::InvalidArgument);
    CHECK(native::prepare_iat(GetModuleHandleW(L"ntdll.dll"), "lstrlenW", plus_1000).error() == Error::ImportNotFound);

    // A hook that outlives its module must not touch the unloaded memory.
    HMODULE dll = LoadLibraryW(L"version.dll");
    CHECK(dll);
    auto outlives = native::prepare_iat(dll, "GetLastError", plus_1000);
    if (!outlives) std::printf("  version.dll: %s\n", native::to_string(outlives.error()));
    CHECK(outlives && outlives->enable());
    FreeLibrary(dll);
    if (!GetModuleHandleW(L"version.dll")) CHECK(outlives->disable().error() == Error::ProtectFailed);
    else std::printf("  version.dll stayed loaded, unload case not covered\n");
}

int g_mid_calls = 0;
std::uintptr_t g_seen_sp = 0, g_real_sp = 0;

#ifdef _WIN64
auto& result_of(native::Registers& r) { return r.rax; }
auto& flags_of(native::Registers& r) { return r.rflags; }
auto stack_of(native::Registers& r) { return r.rsp; }
#else
auto& result_of(native::Registers& r) { return r.eax; }
auto& flags_of(native::Registers& r) { return r.eflags; }
auto stack_of(native::Registers& r) { return r.esp; }
#endif

__declspec(noinline) int note_stack(int x) {
    g_real_sp = reinterpret_cast<std::uintptr_t>(_AddressOfReturnAddress());
    return x + 1;
}

// Hooks `code + offset` and returns what calling `code` gives with the callback active.
int run_mid(unsigned char* code, int offset, native::MidCallback callback) {
    const int before = as_fn(code)(0);
    auto hook = native::prepare_mid(code + offset, callback);
    if (!hook) std::printf("%s\n", native::to_string(hook.error()));
    CHECK(hook && as_fn(code)(0) == before);  // prepared, not enabled
    g_mid_calls = 0;
    CHECK(hook->enable());
    const int result = as_fn(code)(0);
    *hook = {};
    CHECK(as_fn(code)(0) == before);
    return result;
}

void test_mid() {
    // mov eax, 5 / five nops / ret. The hook sees and changes eax.
    auto* code = emit({0xB8, 5, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3});
    CHECK(run_mid(code, 5, [](native::Registers& r) { result_of(r) = result_of(r) * 10 + 1; }) == 51);
    CHECK(run_mid(code, 5, [](native::Registers& r) { result_of(r) += 2; }) == 7);  // same place, new callback
    // pxor xmm0, xmm0 / five nops / movd eax, xmm0 / ret. Zeroed registers may count as unused in XSAVE.
    auto* vector = emit({0x66, 0x0F, 0xEF, 0xC0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x66, 0x0F, 0x7E, 0xC0, 0xC3});
    CHECK(run_mid(vector, 4, [](native::Registers& r) { r.xmm[0].u32[0] = r.xmm[0].u32[0] + 1234; }) == 1234);
    // xor eax, eax / clc / five nops / setc al / ret
    auto* flags = emit({0x31, 0xC0, 0xF8, 0x90, 0x90, 0x90, 0x90, 0x90, 0x0F, 0x92, 0xC0, 0xC3});
    CHECK(run_mid(flags, 3, [](native::Registers& r) { flags_of(r) |= 1; }) == 1);
    // mov eax, 0 / loop: add eax, 1 / cmp eax, 10 / jne loop / ret. Runs on every pass.
    auto* loop = emit({0xB8, 0, 0, 0, 0, 0x83, 0xC0, 1, 0x83, 0xF8, 10, 0x75, 0xF8, 0xC3});
    CHECK(run_mid(loop, 5, [](native::Registers&) { ++g_mid_calls; }) == 10 && g_mid_calls == 10);
    CHECK(native::prepare(as_fn(loop + 5), plus_1000).error() == Error::UnsafeBranch);  // still wrong for a function

    // The stack pointer is the one the hooked code had.
    {
        auto hook = native::prepare_mid(reinterpret_cast<void*>(&note_stack), [](native::Registers& r) { g_seen_sp = stack_of(r); });
        CHECK(hook && hook->enable());
        Fn volatile call = note_stack;
        CHECK(call(1) == 2 && g_seen_sp == g_real_sp);
    }

    // Overlaps are refused, neighbours are fine, and both kinds can be batched together.
    auto* nops = emit({0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xB8, 7, 0, 0, 0, 0xC3});
    auto bump = [](native::Registers&) { ++g_mid_calls; };
    {
        g_hook = std::move(*native::prepare(as_fn(nops), plus_1000));
        CHECK(native::prepare_mid(nops + 4, bump).error() == Error::AlreadyHooked);
        auto mid = native::prepare_mid(nops + 5, bump);
        CHECK(mid && native::enable_all(g_hook, *mid));
        g_mid_calls = 0;
        CHECK(as_fn(nops)(0) == 1007 && g_mid_calls == 1);
        CHECK(native::disable_all(g_hook, *mid) && as_fn(nops)(0) == 7 && g_mid_calls == 1);
        g_hook = {};
    }
    {
        auto later = native::prepare_mid(nops + 3, bump);
        CHECK(later && native::prepare(as_fn(nops), plus_1000).error() == Error::AlreadyHooked);
    }
    CHECK(native::prepare_mid(nullptr, bump).error() == Error::InvalidArgument);
    CHECK(native::prepare_mid(nops, nullptr).error() == Error::InvalidArgument);

    // jne +3 / six nops / ret: it jumps into the middle of a hook at 2. Found by int3 padding here.
    auto* jumpy = emit({0x75, 3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3});
    CHECK(native::prepare_mid(jumpy + 2, bump).error() == Error::UnsafeBranch);
    CHECK(native::prepare_mid(jumpy + 1, bump).error() == Error::NotInstructionStart);
    // A hook earlier in the function must not confuse the check: mov ecx-style 7-byte start, then nops.
    auto* busy = emit({0x90, 0x90, 0x90, 0xB8, 5, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3});
    {
        auto entry = native::hook(as_fn(busy), +[](int) { return 1; });
        CHECK(entry && native::prepare_mid(busy + 8, bump));
        CHECK(native::prepare_mid(busy + 9, bump) && native::prepare(as_fn(busy), plus_1000));
    }
#ifdef _WIN64
    // The same with function bounds registered.
    static RUNTIME_FUNCTION bounds{};
    bounds.EndAddress = 9;
    CHECK(RtlAddFunctionTable(&bounds, 1, reinterpret_cast<DWORD64>(jumpy)));
    CHECK(native::prepare_mid(jumpy + 2, bump).error() == Error::UnsafeBranch);
    CHECK(native::prepare_mid(jumpy + 1, bump).error() == Error::NotInstructionStart);
    RtlDeleteFunctionTable(&bounds);
#endif
}

__declspec(noinline) int mix_integers(int seed) {
    unsigned a = seed, b = a * 31 + 7, c = b ^ 0x5bd1e995, d = c - a, e = 1;
    for (int i = 0; i < 9; ++i) {
        a += (b << 5) ^ (c >> 3);
        b = (b >> 7 | b << 25) + d * e;
        if (a & 4) c -= a; else c ^= i;
        d = d * 13 + c;
        e += a > d;
    }
    return static_cast<int>(a ^ b ^ c ^ d ^ e);
}

__declspec(noinline) int mix_doubles(int seed) {
    double a = seed + 0.5, b = 1.25, c = 3.75, d = 0.1;
    for (int i = 1; i < 9; ++i) {
        a = a * b - c / i;
        b += d * 0.75;
        c = c < a ? c + 1.5 : c - b;
        d = d * 1.1 + 0.01 * i;
    }
    return static_cast<int>((a + b * 3 + c * 5 + d * 7) * 1000);
}

__declspec(noinline) int mix_avx(int seed) {
    __m256 a = _mm256_set1_ps(static_cast<float>(seed)), b = _mm256_setr_ps(1, 2, 3, 4, 5, 6, 7, 8);
    __m256 c = _mm256_set1_ps(0.5f), d = _mm256_setr_ps(8, 7, 6, 5, 4, 3, 2, 1);
    for (int i = 0; i < 6; ++i) {
        a = _mm256_add_ps(_mm256_mul_ps(a, c), b);
        b = _mm256_sub_ps(d, _mm256_mul_ps(b, c));
        d = _mm256_max_ps(d, _mm256_add_ps(a, c));
    }
    alignas(32) float out[8];
    _mm256_store_ps(out, _mm256_add_ps(a, _mm256_add_ps(b, d)));
    float sum = 0;
    for (int i = 0; i < 8; ++i) sum += out[i] * (i + 1);
    return static_cast<int>(sum * 100);
}

bool g_has_avx = IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE);

// Hooks every instruction of a function in turn, with a callback that wipes the vector registers.
void check_every_instruction(const char* name, Fn function) {
    auto* code = reinterpret_cast<unsigned char*>(function);
    while (code[0] == 0xE9) {  // incremental-link thunk in Debug
        int rel;
        std::memcpy(&rel, code + 1, 4);
        code += 5 + rel;
    }
    Fn volatile call = function;
    const int expected = call(12);

    std::vector<std::ptrdiff_t> starts, targets;  // every instruction, and everywhere the function jumps to
    std::ptrdiff_t furthest = 0;
    for (std::ptrdiff_t at = 0;;) {
        const auto in = native::detail::decode(code + at, 15, kX64);
        CHECK(in.length);
        starts.push_back(at);
        at += in.length;
        if (in.rel_size && in.flow != native::detail::Flow::Call) {
            int rel = static_cast<signed char>(code[at - 1]);
            if (in.rel_size == 4) std::memcpy(&rel, code + at - 4, 4);
            targets.push_back(at + rel);
            furthest = std::max(furthest, at + rel);
        }
        if (in.flow == native::detail::Flow::Stop && at > furthest) break;
    }

    int hooked = 0, reached = 0, refused = 0, unsafe = 0;
    for (const std::ptrdiff_t at : starts) {
        const bool jumped_into = std::ranges::any_of(targets, [&](auto to) { return to > at && to < at + 5; });
        unsafe += jumped_into;
        auto hook = native::prepare_mid(code + at, [](native::Registers&) {
            ++g_mid_calls;
            if (g_has_avx) _mm256_zeroall();
        });
        CHECK(!(hook && jumped_into));
        if (!hook) {
            ++refused;
            continue;
        }
        ++hooked;
        g_mid_calls = 0;
        CHECK(hook->enable());
        const int result = call(12);
        CHECK(hook->disable());
        if (result != expected) std::printf("  %s+%d: %d, expected %d\n", name, static_cast<int>(at), result, expected);
        CHECK(result == expected);
        reached += g_mid_calls > 0;
    }
    std::printf("  %s: %d of %d instructions hooked (%d reached), %d refused, %d are jumped into\n", name, hooked,
                static_cast<int>(starts.size()), reached, refused, unsafe);
    CHECK(reached > 10 && hooked > refused);
}

void test_mid_everywhere() {
    check_every_instruction("integers", mix_integers);
    check_every_instruction("doubles", mix_doubles);
    if (g_has_avx) check_every_instruction("avx", mix_avx);
    else std::printf("  no AVX here, not covered\n");
}

std::span<unsigned char> first_code_section(HMODULE module) {
    auto* base = reinterpret_cast<unsigned char*>(module);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    auto* section = IMAGE_FIRST_SECTION(nt);
    while (!(section->Characteristics & IMAGE_SCN_MEM_EXECUTE)) ++section;
    return {base + section->VirtualAddress, section->Misc.VirtualSize};
}

// Pattern text for the bytes at `code`, with a wildcard wherever `wild` has that bit set.
std::string pattern_at(const unsigned char* code, int length, unsigned wild) {
    std::string text;
    for (int i = 0; i < length; ++i) {
        char hex[4];
        std::snprintf(hex, sizeof hex, "%02X ", code[i]);
        text += wild >> i & 1 ? "?? " : hex;
    }
    return text;
}

void test_pattern() {
    // Compare with a plain search. msvcrt.dll has a single code section, which the check relies on.
    HMODULE dll = LoadLibraryW(L"msvcrt.dll");
    CHECK(dll);
    const auto code = first_code_section(dll);
    int unique = 0, ambiguous = 0;
    unsigned random = 12345;
    for (int round = 0; round < 60; ++round) {
        random = random * 1103515245 + 12345;
        const int length = 1 + round % 24;
        const unsigned wild = (random >> 8 & random >> 3) & ~(1u << random % length);  // keeps one fixed byte
        std::size_t offset = random % (code.size() - length);
        if (round % 5 == 0) offset = round / 5;                             // around the start
        if (round % 5 == 1) offset = code.size() - length - round / 5;      // around the end
        const unsigned char* wanted = code.data() + offset;

        int matches = 0;
        for (const unsigned char* p = code.data(); p <= code.data() + code.size() - length && matches < 2; ++p) {
            int i = 0;
            while (i < length && (wild >> i & 1 || p[i] == wanted[i])) ++i;
            matches += i == length;
        }
        const auto found = native::find_pattern(dll, pattern_at(wanted, length, wild));
        if (matches == 1) CHECK(found && *found == wanted);
        else CHECK(!found && found.error() == Error::PatternAmbiguous);
        (matches == 1 ? unique : ambiguous)++;
    }
    std::printf("  matches a plain search: %d unique, %d ambiguous\n", unique, ambiguous);
    CHECK(unique > 10 && ambiguous > 10);

    for (const char* bad : {"", "  ", "?? ?", "4", "48 8", "488B", "GG", "48 ???", "48,8B", "0x48"})
        CHECK(native::find_pattern(dll, bad).error() == Error::InvalidArgument);
    CHECK(native::find_pattern(nullptr, "48").error() == Error::InvalidArgument);
    static int data = 0;
    CHECK(native::find_pattern(&data, "48").error() == Error::InvalidArgument);

    // Lower case, single ? and extra spaces mean the same thing.
    const unsigned char* target = code.data() + code.size() / 2;
    for (int length = 24;; ++length) {
        CHECK(length < 200);
        const std::string text = pattern_at(target, length, 4);
        const auto found = native::find_pattern(dll, text);
        if (!found) continue;  // not unique yet
        std::string loose = "  ";
        for (char c : text) loose += c == ' ' ? std::string("  ") : std::string(1, static_cast<char>(std::tolower(c)));
        loose.erase(loose.find("??"), 1);
        CHECK(*found == target && native::find_pattern(dll, loose) == found);

        // An unreadable page is skipped, and code after it is still searched.
        DWORD old;
        auto* page = const_cast<unsigned char*>(code.data());
        CHECK(VirtualProtect(page, 4096, PAGE_NOACCESS, &old));
        const auto after = native::find_pattern(dll, text);
        CHECK(VirtualProtect(page, 4096, old, &old));
        CHECK(after == found);
        page = const_cast<unsigned char*>(target);
        CHECK(VirtualProtect(page, length, PAGE_NOACCESS, &old));
        const auto hidden = native::find_pattern(dll, text);
        CHECK(VirtualProtect(page, length, old, &old));
        CHECK(!hidden && hidden.error() == Error::PatternNotFound);
        break;
    }
}

void test_patterns_together() {
    HMODULE dll = LoadLibraryW(L"msvcrt.dll");
    CHECK(dll);
    const auto code = first_code_section(dll);
    std::vector<std::string> texts = {"", "GG", "?? ??", "90 90 90 90 90 90 90 91 92 93 94 95 96"};
    unsigned random = 777;
    for (int i = 0; i < 300; ++i) {
        random = random * 1103515245 + 12345;
        const int length = 1 + i % 24;
        unsigned wild = (random >> 8 & random >> 3) & ~(1u << random % length);
        if (i % 7 == 0) wild = 0xAAAAAAAA;  // no two fixed bytes next to each other
        std::size_t offset = random % (code.size() - length);
        if (i % 5 == 0) offset = i / 5;
        if (i % 5 == 1) offset = code.size() - length - i / 5;
        texts.push_back(pattern_at(code.data() + offset, length, wild));
    }
    texts.push_back(texts[20]);  // the same one twice
    const std::vector<std::string_view> patterns(texts.begin(), texts.end());
    int unique = 0;
    for (std::size_t count : {std::size_t{0}, std::size_t{5}, patterns.size()}) {  // 5 takes the few-patterns path
        const auto results = native::find_patterns(dll, std::span(patterns).first(count));
        CHECK(results.size() == count);
        for (std::size_t i = 0; i < count; ++i) {
            CHECK(results[i] == native::find_pattern(dll, patterns[i]));
            unique += results[i].has_value();
        }
    }
    std::printf("  %d patterns agree with single searches, %d unique\n", static_cast<int>(patterns.size()), unique);
    CHECK(unique > 50);
    for (const auto& result : native::find_patterns(nullptr, patterns)) CHECK(result.error() == Error::InvalidArgument);
}

void test_follow() {
    static int global = 1;
    auto leads_to = [](std::initializer_list<int> bytes, std::ptrdiff_t expected, std::size_t offset = 0) {
        auto* code = emit(bytes);
        const auto found = native::follow(code, offset);
        return found && *found == code + expected;
    };
    CHECK(leads_to({0xE8, 16, 0, 0, 0}, 21));                       // call
    CHECK(leads_to({0x90, 0x90, 0xE8, 16, 0, 0, 0}, 23, 2));        // the same, 2 bytes into the match
    CHECK(leads_to({0xE9, 0xF0, 0xFF, 0xFF, 0xFF}, -11));           // jmp backwards
    CHECK(leads_to({0xEB, 6}, 8) && leads_to({0x74, 0xFE}, 0));     // short jmp, short je to itself
    CHECK(leads_to({0x0F, 0x84, 10, 0, 0, 0}, 16));                 // long je

    auto refers = [](std::initializer_list<int> opcode) {
        auto* code = emit(opcode);
        void* const pointer = &global;
        std::memcpy(code + opcode.size(), &pointer, sizeof pointer);
        return native::follow(code) == static_cast<void*>(&global);
    };
#ifdef _WIN64
    CHECK(leads_to({0x48, 0x8B, 0x05, 32, 0, 0, 0}, 39));           // mov rax, [rip+32]
    CHECK(leads_to({0x48, 0x8D, 0x0D, 32, 0, 0, 0}, 39));           // lea rcx, [rip+32]
    CHECK(leads_to({0xC7, 0x05, 32, 0, 0, 0, 1, 2, 3, 4}, 42));     // mov dword [rip+32], imm32
    CHECK(leads_to({0xFF, 0x15, 32, 0, 0, 0}, 38));                 // call [rip+32]: the pointer's own address
    CHECK(refers({0x48, 0xB9}));                                    // mov rcx, imm64
#else
    CHECK(refers({0xA1}) && refers({0x8B, 0x0D}));                  // mov eax, [m] / mov ecx, [m]
    CHECK(refers({0x8B, 0x04, 0x8D}));                              // mov eax, [ecx*4+m]
    CHECK(refers({0xB9}) && refers({0x68}));                        // mov ecx, address / push address
#endif
    CHECK(native::follow(emit({0x90})).error() == Error::NoReference);
    CHECK(native::follow(emit({0xFF, 0xD0})).error() == Error::NoReference);              // call rax
    CHECK(native::follow(emit({0xB8, 5, 0, 0, 0})).error() == Error::NoReference);        // just a number
    CHECK(native::follow(emit({0x0F, 0x04})).error() == Error::UnknownInstruction);
    CHECK(native::follow(nullptr).error() == Error::InvalidArgument);
    CHECK(native::follow(nullptr, 5).error() == Error::InvalidArgument);
}

void measure_pattern() {
    HMODULE dll = LoadLibraryW(L"shell32.dll");
    CHECK(dll);
    const auto code = first_code_section(dll);
    using Milli = std::chrono::duration<double, std::milli>;
    // Starts and ends with very common bytes, and matches nothing.
    const unsigned char bytes[] = {0x48, 0x8B, 0x13, 0x37, 0xC0, 0xDE, 0x13, 0x37, 0x8B};
    double simd = 1e9, plain = 1e9;
    for (int round = 0; round < 10; ++round) {
        auto start = std::chrono::steady_clock::now();
        CHECK(native::find_pattern(dll, pattern_at(bytes, 9, 0)).error() == Error::PatternNotFound);
        simd = std::min(simd, Milli(std::chrono::steady_clock::now() - start).count());
        start = std::chrono::steady_clock::now();
        int matches = 0;
        for (const unsigned char* p = code.data(); p <= code.data() + code.size() - 9; ++p) {
            int i = 0;
            while (i < 9 && p[i] == bytes[i]) ++i;
            matches += i == 9;
        }
        plain = std::min(plain, Milli(std::chrono::steady_clock::now() - start).count());
        CHECK(matches == 0);
    }
    std::printf("  %.1f MB of code: %.2f ms, plain loop %.2f ms\n", code.size() / 1e6, simd, plain);

    std::vector<std::string> texts;
    for (std::size_t i = 0; i < 100; ++i) texts.push_back(pattern_at(code.data() + code.size() / 100 * i, 16, 0x0660));
    const std::vector<std::string_view> patterns(texts.begin(), texts.end());
    for (std::size_t count : {8, 23, 24, 40, 100}) {
        double together = 1e9, separate = 1e9;
        for (int round = 0; round < 5; ++round) {
            auto start = std::chrono::steady_clock::now();
            native::find_patterns(dll, std::span(patterns).first(count));
            together = std::min(together, Milli(std::chrono::steady_clock::now() - start).count());
            start = std::chrono::steady_clock::now();
            for (std::size_t i = 0; i < count; ++i) static_cast<void>(native::find_pattern(dll, patterns[i]));
            separate = std::min(separate, Milli(std::chrono::steady_clock::now() - start).count());
        }
        std::printf("  %d patterns: %.2f ms together, %.2f ms one by one\n", static_cast<int>(count), together, separate);
    }
}

struct Cleanup {
    int& count;
    ~Cleanup() { count += 7; }
};
__declspec(noinline) int throw_above_3(int x) {
    if (x > 3) throw x;
    return x;
}
__declspec(noinline) int catch_inside(int x) {
    int total = 0;
    try {
        Cleanup cleanup{total};
        total += throw_above_3(x);
        total += throw_above_3(x + 1);
    } catch (int thrown) {
        total += thrown * 100;
    }
    return total + x;
}

// Hooks each call in a function, so the call itself moves, then throws through it.
void test_exceptions() {
    if (shadow_stack_on()) return void(std::printf("  skipped: not supported under CET\n"));
    auto* code = reinterpret_cast<unsigned char*>(&catch_inside);
    if (code[0] == 0xE9) {  // incremental-link thunk in Debug
        int rel;
        std::memcpy(&rel, code + 1, 4);
        code += 5 + rel;
    }
    Fn volatile call = catch_inside;
    int calls = 0;
    for (int at = 0; at < 400;) {
        const auto in = native::detail::decode(code + at, 15, kX64);
        CHECK(in.length);
        if (in.flow == native::detail::Flow::Stop) break;
        if (code[at] == 0xE8) {
            auto hook = native::prepare_mid(code + at, [](native::Registers&) { ++g_mid_calls; });
            CHECK(hook && hook->enable());
            g_mid_calls = 0;
            CHECK(call(1) == 1 + 2 + 7 + 1);     // nothing thrown
            CHECK(call(3) == 3 + 7 + 400 + 3);   // second call throws
            CHECK(call(9) == 7 + 900 + 9);       // first call throws
            calls += g_mid_calls > 0;
        }
        at += in.length;
    }
    std::printf("  threw through %d moved calls\n", calls);
    CHECK(calls >= 2);

#ifdef _WIN64
    // call [rip+10] / add eax, 1 / ret / pointer to: mov eax, 8 / ret
    auto* through_pointer = emit({0xFF, 0x15, 10, 0, 0, 0, 0x83, 0xC0, 1, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC});
    auto* eight = emit({0xB8, 8, 0, 0, 0, 0xC3});
    std::memcpy(through_pointer + 16, &eight, sizeof eight);
    check_round_trip(through_pointer, 0, 9);
    // lea rax, [mov eax, 8 / ret] / mov [rsp+8], rax / nop / call [rsp+8] / add eax, 1 / ret
    auto* through_stack = emit({0x48, 0x8D, 0x05, 14, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 8, 0x90, 0xFF, 0x54, 0x24, 8,
                                0x83, 0xC0, 1, 0xC3, 0xB8, 8, 0, 0, 0, 0xC3});
    CHECK(run_mid(through_stack, 12, [](native::Registers&) { ++g_mid_calls; }) == 9 && g_mid_calls == 1);
#endif
}

// 64 functions sharing one page. Number i returns i, after nops that threads can be stopped in.
constexpr int kMany = 64;
unsigned char* emit_many() {
    auto* code = emit({});
    for (int i = 0; i < kMany; ++i) {
        const unsigned char body[] = {0x90, 0x90, 0x90, 0x90, 0x90, 0xB8, static_cast<unsigned char>(i), 0, 0, 0, 0xC3};
        std::memcpy(code + i * 16, body, sizeof body);
    }
    DWORD old;
    CHECK(VirtualProtect(code, kMany * 16, PAGE_EXECUTE_READ, &old));
    return code;
}

std::vector<native::Hook<Fn>> prepare_many(unsigned char* code) {
    std::vector<native::Hook<Fn>> hooks;
    for (int i = 0; i < kMany; ++i) {
        auto hook = native::prepare(as_fn(code + i * 16), +[](int) { return 1000; });
        CHECK(hook);
        hooks.push_back(std::move(*hook));
    }
    return hooks;
}

void test_batch() {
    auto* code = emit_many();
    auto hooks = prepare_many(code);
    auto all = [&](bool hooked) {
        for (int i = 0; i < kMany; ++i)
            if (as_fn(code + i * 16)(0) != (hooked ? 1000 : i) || hooks[i].enabled() != hooked) return false;
        MEMORY_BASIC_INFORMATION info{};  // the shared page must get its own protection back
        return VirtualQuery(code, &info, sizeof info) && info.Protect == PAGE_EXECUTE_READ;
    };
    CHECK(all(false));
    CHECK(native::enable_all(hooks) && all(true));
    CHECK(native::enable_all(hooks) && all(true));  // no-op
    CHECK(native::disable_all(hooks) && all(false));
    CHECK(hooks[3].enable() && native::enable_all(hooks) && all(true));  // one was already on
    CHECK(native::disable_all(hooks) && all(false));

    // The same hook twice, and hooks of different types.
    CHECK(native::enable_all(hooks[0], hooks[1], hooks[0]));
    CHECK(as_fn(code)(0) == 1000 && as_fn(code + 16)(0) == 1000 && as_fn(code + 32)(0) == 2);
    CHECK(native::disable_all(hooks[0], hooks[1]) && all(false));
    static native::Hook<decltype(&lstrlenW)> length;
    length = std::move(*native::prepare(&lstrlenW, [](LPCWSTR s) { return length.original(s) + 100; }));
    CHECK(native::enable_all(hooks[0], length));
    CHECK(as_fn(code)(0) == 1000 && lstrlenW(L"four") == 104);
    CHECK(native::disable_all(length, hooks[0]) && lstrlenW(L"four") == 4 && all(false));
    length = {};

    // All or nothing, in both directions: one target was changed by someone else.
    auto change = [&](unsigned char byte) {
        DWORD old;
        CHECK(VirtualProtect(code, 4096 - 64, PAGE_EXECUTE_READWRITE, &old));
        const unsigned char before = std::exchange(code[40 * 16], byte);
        CHECK(VirtualProtect(code, 4096 - 64, old, &old));
        return before;
    };
    unsigned char before = change(0xCC);
    CHECK(native::enable_all(hooks).error() == Error::TargetModified);
    change(before);
    CHECK(all(false));
    CHECK(native::enable_all(hooks));
    before = change(0xCC);
    CHECK(native::disable_all(hooks).error() == Error::TargetModified);
    change(before);
    CHECK(all(true));

    // An empty hook in the list, and an empty list.
    CHECK(native::disable_all(hooks));
    native::Hook<Fn> empty;
    CHECK(native::enable_all(hooks[0], empty).error() == Error::InvalidArgument && all(false));
    std::vector<native::Hook<Fn>> none;
    CHECK(native::enable_all(none));

    CHECK(native::enable_all(hooks));
    hooks.clear();  // destroyed while on
    for (int i = 0; i < kMany; ++i) CHECK(as_fn(code + i * 16)(0) == i);
}

// Turning a mid-function hook on and off while other threads run through it.
void test_mid_in_use() {
    auto* code = emit({0xB8, 5, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3});
    std::atomic<bool> stop = false;
    std::atomic<long long> hooked = 0, plain = 0;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&] {
            while (!stop) {
                const int result = as_fn(code)(0);
                CHECK(result == 5 || result == 1005);
                (result == 5 ? plain : hooked)++;
            }
        });
    const auto start = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - start < std::chrono::seconds(2)) {
        auto hook = native::prepare_mid(code + 5, [](native::Registers& r) {
            result_of(r) += 1000;
            if (__rdtsc() & 1) r.jump_to = r.next_instruction;  // skips a nop, by way of the trampoline
        });
        CHECK(hook && hook->enable());
    }
    stop = true;
    for (auto& t : threads) t.join();
    CHECK(hooked > 0 && plain > 0);
}

native::LoadHook<Fn>* g_late = nullptr;
int __cdecl late_detour(int x) { return g_late->original(x) + 1000; }

struct LateDll {
    HMODULE module = LoadLibraryW(L"late_dll.dll");
    LateDll() { CHECK(module); }
    LateDll(const LateDll&) = delete;
    ~LateDll() { FreeLibrary(module); }
    int call(const char* name) { return as_fn(reinterpret_cast<void*>(GetProcAddress(module, name)))(1); }
};

void test_by_name() {
    static native::Hook<decltype(&lstrlenW)> length;
    for (const char* dll : {"kernel32.dll", "KERNEL32"}) {
        auto hook = native::prepare_export<decltype(&lstrlenW)>(dll, "lstrlenW", [](LPCWSTR s) { return length.original(s) + 100; });
        CHECK(hook);
        length = std::move(*hook);
        CHECK(length.enable() && lstrlenW(L"four") == 104);
        length = {};
        CHECK(lstrlenW(L"four") == 4);
    }
    CHECK(native::prepare_export("late_dll.dll", "late_value", plus_1000).error() == Error::ModuleNotLoaded);
    CHECK(native::prepare_export("kernel32.dll", "NoSuchFunction", plus_1000).error() == Error::ExportNotFound);
    CHECK(native::prepare_export(nullptr, "lstrlenW", plus_1000).error() == Error::InvalidArgument);

    CHECK(!GetModuleHandleW(L"late_dll.dll"));
    { LateDll dll; CHECK(dll.call("late_value") == 2 && dll.call("late_startup_value") == 2); }
    {
        native::LoadHook<Fn> late, missing;
        g_late = &late;
        CHECK(late.status().error() == Error::InvalidArgument);
        CHECK(late.install("LATE_DLL", "late_value", late_detour) && late.status().error() == Error::ModuleNotLoaded);
        CHECK(late.install("late_dll.dll", "late_value", late_detour).error() == Error::InvalidArgument);
        CHECK(missing.install("late_dll.dll", "no_such_export", late_detour));
        for (int round = 0; round < 3; ++round) {  // hooked on every load, before the DLL starts up
            LateDll dll;
            CHECK(late.status() && missing.status().error() == Error::ExportNotFound);
            CHECK(dll.call("late_value") == 1002 && dll.call("late_startup_value") == 1002);
            LateDll again;  // a second reference changes nothing
            CHECK(again.call("late_value") == 1002);
        }
        CHECK(!GetModuleHandleW(L"late_dll.dll") && late.status().error() == Error::ModuleNotLoaded);
    }
    {
        LateDll dll;  // already loaded
        CHECK(dll.call("late_value") == 2);
        {
            native::LoadHook<Fn> late;
            g_late = &late;
            CHECK(late.install("late_dll.dll", "no_such_export", late_detour).error() == Error::ExportNotFound);
            CHECK(late.install("late_dll.dll", "late_value", late_detour) && late.status());  // may retry after failing
            CHECK(dll.call("late_value") == 1002);
        }
        CHECK(dll.call("late_value") == 2);
    }
    native::LoadHook<Fn> bad;
    CHECK(bad.install("C:\\x\\late_dll.dll", "late_value", late_detour).error() == Error::InvalidArgument);
    CHECK(bad.install("", "late_value", late_detour).error() == Error::InvalidArgument);
}

// A DLL loading and unloading while hooks on it, and on other functions, come and go.
void test_by_name_in_use() {
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    std::atomic<bool> stop = false;
    std::atomic<int> loads = 0, installs = 0, hooks = 0, hooked = 0, plain = 0;
    std::vector<std::thread> threads;
    for (int t = 0; t < 2; ++t)
        threads.emplace_back([&] {
            for (; !stop; ++loads) {
                LateDll dll;
                for (int i = 0; i < 20; ++i) {
                    const int result = dll.call("late_value");
                    CHECK(result == 2 || result == 77);
                    (result == 2 ? plain : hooked)++;
                }
            }
        });
    for (int t = 0; t < 2; ++t)
        threads.emplace_back([&] {
            for (; !stop; ++installs) {
                {
                    native::LoadHook<Fn> late;
                    CHECK(late.install("late_dll.dll", "late_value", +[](int) { return 77; }));
                    Sleep(1);
                }
                Sleep(3);  // so that unhooked calls happen too
            }
        });
    threads.emplace_back([&] {
        for (; !stop; ++hooks) CHECK(native::hook(as_fn(code), +[](int) { return 6; }));
    });
    Sleep(3000);
    stop = true;
    for (auto& t : threads) t.join();
    std::printf("  %d loads, %d installs, %d other hooks, %d hooked and %d plain calls\n", loads.load(),
                installs.load(), hooks.load(), hooked.load(), plain.load());
    CHECK(loads > 20 && installs > 20 && hooks > 20 && hooked > 0 && plain > 0);
}

__declspec(noinline) int __stdcall add_stdcall(int a, int b) {
    volatile int sum = a;
    sum = sum + b;
    return sum;
}

void test_redirect() {
    using native::Registers;
    // mov eax, 5 / add eax, 7 / two nops / ret. Skipping the add lands inside the overwritten bytes.
    auto* add = emit({0xB8, 5, 0, 0, 0, 0x83, 0xC0, 7, 0x90, 0x90, 0xC3});
    CHECK(run_mid(add, 5, [](Registers&) {}) == 12);
    CHECK(run_mid(add, 5, [](Registers& r) { r.jump_to = r.next_instruction; }) == 5);
    // mov eax, 5 / mov eax, 9 / ret. Here the next instruction is just past them.
    auto* move = emit({0xB8, 5, 0, 0, 0, 0xB8, 9, 0, 0, 0, 0xC3});
    CHECK(run_mid(move, 5, [](Registers& r) { r.jump_to = r.next_instruction; }) == 5);
    // Somewhere else entirely, with changed registers and flags: setc cl / movzx ecx, cl / add eax, ecx / ret
    static unsigned char* elsewhere = emit({0x0F, 0x92, 0xC1, 0x0F, 0xB6, 0xC9, 0x01, 0xC8, 0xC3});
    CHECK(run_mid(move, 5, [](Registers& r) {
        result_of(r) = 40;
        flags_of(r) |= 1;
        r.jump_to = elsewhere;
    }) == 41);

    // Early return, only sometimes, and leaving the stack right for the caller.
    {
        auto hook = native::prepare_mid(reinterpret_cast<void*>(&note_stack), [](Registers& r) {
            if (++g_mid_calls % 2) return;
            result_of(r) = 99;
            r.return_now();
        });
        CHECK(hook && hook->enable());
        Fn volatile call = note_stack;
        g_mid_calls = 0;
        for (int i = 0; i < 1000; ++i) CHECK(call(i) == (i % 2 ? 99 : i + 1));
    }
    {
        auto hook = native::prepare_mid(reinterpret_cast<void*>(&add_stdcall), [](Registers& r) {
            result_of(r) = 77;
            r.return_now(8);
        });
        CHECK(hook && hook->enable());
        int(__stdcall* volatile call)(int, int) = add_stdcall;
        for (int i = 0; i < 1000; ++i) CHECK(call(i, i) == 77);
        CHECK(hook->disable() && call(2, 3) == 5);
    }

    // In a chain, whatever comes after the redirecting hook is skipped.
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    auto older = native::prepare_mid(code, [](Registers&) { ++g_mid_calls; });
    auto newer = native::prepare_mid(code, [](Registers& r) {
        result_of(r) = 8;
        r.return_now();
    });
    g_hook = std::move(*native::prepare(as_fn(code), plus_1000));
    CHECK(older && newer && native::enable_all(*older, *newer, g_hook));
    g_mid_calls = 0;
    CHECK(as_fn(code)(0) == 1008 && g_mid_calls == 0);
    CHECK(newer->disable() && as_fn(code)(0) == 1005 && g_mid_calls == 1);
    g_hook = {};
}

// Several hooks on one function. Each detour appends its digit, so results show who ran, in order.
native::Hook<Fn> g_chain[4];
template <int N>
int __cdecl chain_detour(int x) { return g_chain[N].original(x) * 10 + N; }
constexpr Fn kChainDetours[] = {chain_detour<0>, chain_detour<1>, chain_detour<2>, chain_detour<3>};

void test_chain() {
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    unsigned char before[16];
    std::memcpy(before, code, sizeof before);
    auto add = [&](int i) {
        auto hook = native::prepare(as_fn(code), kChainDetours[i]);
        CHECK(hook);
        g_chain[i] = std::move(*hook);
    };
    auto result = [&] { return as_fn(code)(0); };
    for (int i : {1, 2, 3}) add(i);
    CHECK(result() == 5);
    CHECK(g_chain[2].enable() && result() == 52);
    CHECK(g_chain[3].enable() && result() == 523);
    CHECK(g_chain[1].enable() && result() == 5123);  // order is by prepare(), not enable()
    CHECK(g_chain[2].disable() && result() == 513);
    CHECK(g_chain[2].enable() && result() == 5123);

    // Removed in any order, and a newcomer always goes on top.
    g_chain[1] = {};
    CHECK(result() == 523);
    add(1);
    CHECK(result() == 523 && g_chain[1].enable() && result() == 5231);
    g_chain[3] = {};
    CHECK(result() == 521);
    g_chain[1] = {};
    CHECK(result() == 52 && g_chain[2].enabled());
    g_chain[2] = {};
    CHECK(result() == 5 && std::memcmp(before, code, sizeof before) == 0);

    // Switched together, and repeat hooks reuse the same memory.
    void* used[3];
    for (int round = 0; round < 50; ++round) {
        for (int i : {1, 2, 3}) {
            add(i);
            void* original = reinterpret_cast<void*>(g_chain[i].original);
            if (round == 0) used[i - 1] = original;
            CHECK(std::ranges::find(used, original) != std::end(used));
        }
        CHECK(native::enable_all(g_chain[1], g_chain[2], g_chain[3]) && result() == 5123);
        CHECK(native::disable_all(g_chain[3], g_chain[1]) && result() == 52);
        for (int i : {2, 1, 3}) g_chain[i] = {};
        CHECK(result() == 5);
    }

    // Mid-function and function hooks on the same address, both ways round.
    for (bool mid_first : {true, false}) {
        if (!mid_first) add(1);
        auto mid = native::prepare_mid(code, [](native::Registers&) { ++g_mid_calls; });
        auto second = native::prepare_mid(code, [](native::Registers&) { g_mid_calls += 10; });
        if (mid_first) add(1);
        CHECK(mid && second && native::enable_all(*mid, *second, g_chain[1]));
        g_mid_calls = 0;
        CHECK(result() == 51 && g_mid_calls == 11);
        CHECK(mid->disable() && result() == 51 && g_mid_calls == 21);
        g_chain[1] = {};
        CHECK(result() == 5 && g_mid_calls == 31);
        *second = {};
        CHECK(result() == 5 && g_mid_calls == 31);
    }
    CHECK(std::memcmp(before, code, sizeof before) == 0);

    // All or nothing, when one target already has a hook and the other was changed by someone else.
    auto* other = emit({0xB8, 6, 0, 0, 0, 0xC3});
    add(1);
    add(2);
    auto broken = native::prepare(as_fn(other), +[](int) { return 0; });
    CHECK(broken && g_chain[1].enable());
    other[1] = 7;
    CHECK(native::enable_all(g_chain[2], *broken).error() == Error::TargetModified);
    CHECK(result() == 51 && !g_chain[2].enabled() && as_fn(other)(0) == 7);
    g_chain[1] = {};
    g_chain[2] = {};
}

// Hooks coming and going above and below one that stays, while other threads call the function.
void test_chain_in_use() {
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    auto add = [&](int i) {
        auto hook = native::prepare(as_fn(code), kChainDetours[i]);
        CHECK(hook);
        g_chain[i] = std::move(*hook);
        CHECK(g_chain[i].enable());
    };
    add(1);
    std::atomic<bool> stop = false;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&] {
            while (!stop) {
                // Digits after the 5 are the detours that ran. A call can span a change, but never
                // loses the function itself, repeats a hook or runs into a loop.
                const int result = as_fn(code)(0);
                int seen = 0, rest = result;
                for (; rest > 5; rest /= 10) {
                    CHECK(rest % 10 >= 1 && rest % 10 <= 3 && !(seen >> rest % 10 & 1));
                    seen |= 1 << rest % 10;
                }
                CHECK(rest == 5);
            }
        });
    int rounds = 0;
    const auto start = std::chrono::steady_clock::now();
    for (; std::chrono::steady_clock::now() - start < std::chrono::seconds(2); ++rounds) {
        add(2);
        add(3);
        g_chain[2] = {};
        g_chain[3] = {};
    }
    const std::chrono::duration<double, std::micro> time = std::chrono::steady_clock::now() - start;
    stop = true;
    for (auto& t : threads) t.join();
    g_chain[1] = {};
    CHECK(as_fn(code)(0) == 5);
    std::printf("  adding and removing a hook on an already hooked function: %.1f us\n", time.count() / rounds / 2);
}

native::BreakpointHook<Fn> g_break;
int __cdecl break_plus_1000(int x) { return g_break.original(x) + 1000; }
int __cdecl returns_7(int) { return 7; }

void test_breakpoint() {
    // xor eax, eax / ret, then other code: too short to patch.
    auto* tiny = emit({0x31, 0xC0, 0xC3, 0xB0, 1, 0xC3});
    unsigned char before[16];
    std::memcpy(before, tiny, sizeof before);
    CHECK(native::prepare(as_fn(tiny), plus_1000).error() == Error::FunctionTooShort);

    std::atomic<int> step = 0;
    std::atomic<int> seen = -1;
    auto wait_for = [&](int value) { while (step != value) std::this_thread::yield(); };
    std::thread older([&] {  // was already running when the hook goes in
        for (int i = 1; i <= 5; i += 2) {
            wait_for(i);
            seen = as_fn(tiny)(0);
            step = i + 1;
        }
    });
    auto check_all_threads = [&](int expected, int turn) {
        CHECK(as_fn(tiny)(0) == expected);
        int fresh = -1;
        std::thread([&] { fresh = as_fn(tiny)(0); }).join();
        CHECK(fresh == expected);
        step = turn;
        wait_for(turn + 1);
        CHECK(seen == expected);
    };
    g_break = std::move(*native::prepare_breakpoint(as_fn(tiny), break_plus_1000));
    check_all_threads(0, 1);
    CHECK(g_break.enable() && g_break.enabled());
    check_all_threads(1000, 3);
    CHECK(std::memcmp(before, tiny, sizeof before) == 0);
    CHECK(g_break.disable() && !g_break.enabled());
    check_all_threads(0, 5);
    older.join();

    // It cannot be mixed with other hooks on the same bytes, in either order.
    CHECK(native::prepare_breakpoint(as_fn(tiny), returns_7).error() == Error::AlreadyHooked);
    g_break = {};
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    {
        auto hook = native::prepare_breakpoint(as_fn(code), returns_7);
        CHECK(hook && native::prepare(as_fn(code), plus_1000).error() == Error::AlreadyHooked);
        CHECK(native::prepare_mid(code, [](native::Registers&) {}).error() == Error::AlreadyHooked);
    }
    {
        auto hook = native::prepare(as_fn(code), returns_7);
        CHECK(hook && native::prepare_breakpoint(as_fn(code), returns_7).error() == Error::AlreadyHooked);
    }

    // Four at once, on real functions too, and whatever someone else has set is left alone.
    Fn functions[5];
    std::vector<native::BreakpointHook<Fn>> hooks;
    for (Fn& f : functions) {
        f = as_fn(emit({0xB8, 5, 0, 0, 0, 0xC3}));
        hooks.push_back(std::move(*native::prepare_breakpoint(f, returns_7)));
    }
    for (int i = 0; i < 4; ++i) CHECK(hooks[i].enable());
    CHECK(hooks[4].enable().error() == Error::NoBreakpointLeft);
    for (int i = 0; i < 5; ++i) CHECK(functions[i](0) == (i < 4 ? 7 : 5));
    CHECK(hooks[1].disable() && hooks[4].enable());
    for (int i = 0; i < 5; ++i) CHECK(functions[i](0) == (i != 1 ? 7 : 5));
    hooks.clear();
    CONTEXT context{};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    static int watched = 0;
    CHECK(GetThreadContext(GetCurrentThread(), &context) && (context.Dr7 & 0xFF) == 0);
    context.Dr2 = reinterpret_cast<std::uintptr_t>(&watched);
    context.Dr7 |= 1 << 4 | 0xDu << 24;  // 4-byte writes
    CHECK(SetThreadContext(GetCurrentThread(), &context));
    for (Fn f : functions) hooks.push_back(std::move(*native::prepare_breakpoint(f, returns_7)));
    for (int i = 0; i < 3; ++i) CHECK(hooks[i].enable() && functions[i](0) == 7);
    CHECK(hooks[3].enable().error() == Error::NoBreakpointLeft);
    hooks.clear();
    context = {};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(GetCurrentThread(), &context));
    CHECK(context.Dr2 == reinterpret_cast<std::uintptr_t>(&watched) && (context.Dr7 & 0xFF) == 1 << 4);
    context.Dr2 = context.Dr7 = 0;
    CHECK(SetThreadContext(GetCurrentThread(), &context));

    CHECK(native::prepare_breakpoint(static_cast<Fn>(nullptr), returns_7).error() == Error::InvalidArgument);
    CHECK(!native::BreakpointHook<Fn>{}.enable());
    static int data = 0;
    CHECK(native::prepare_breakpoint(as_fn(&data), returns_7).error() == Error::NotExecutable);
    if (shadow_stack_on()) CHECK(native::prepare_breakpoint(as_fn(code), as_fn(tiny)).error() == Error::Unsupported);
}

void test_list() {
    using Kind = native::HookInfo::Kind;
    CHECK(native::active_hooks().empty());
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    auto* other = emit({0xB8, 6, 0, 0, 0, 0xC3});
    static Counter counter(10);
    const native::MidCallback callback = [](native::Registers&) {};
    auto function = native::prepare(as_fn(code), returns_7);
    auto mid = native::prepare_mid(code, callback);
    auto pointer = native::prepare_vtable(&counter, 0, add_hook);
    auto breakpoint = native::prepare_breakpoint(as_fn(other), returns_7);
    CHECK(function && mid && pointer && breakpoint && native::active_hooks().empty());  // none enabled yet
    CHECK(function->enable() && mid->enable() && pointer->enable() && breakpoint->enable());
    const std::vector<native::HookInfo> expected = {
        {Kind::Mid, code, reinterpret_cast<void*>(callback)},  // newest first, the order they run in
        {Kind::Function, code, reinterpret_cast<void*>(&returns_7)},
        {Kind::Breakpoint, other, reinterpret_cast<void*>(&returns_7)},
        {Kind::Pointer, *reinterpret_cast<void**>(&counter), reinterpret_cast<void*>(add_hook)},
    };
    CHECK(native::active_hooks() == expected);
    CHECK(mid->disable() && pointer->disable() && native::active_hooks().size() == 2);
    function = {};
    breakpoint = {};
    CHECK(native::active_hooks().empty());
}

// Two breakpoint hooks toggled by two threads, while others call both and new threads come and go.
// Once enable() has returned, every thread must be hooked, and none once disable() has.
void test_breakpoint_in_use() {
    static Fn functions[2];
    static std::atomic<int> versions[2];  // changes before and after each switch: 1 is on, 3 is off, mod 4
    std::atomic<bool> stop = false;
    std::atomic<long long> hooked = 0, plain = 0, started = 0;
    auto call_both = [&] {
        for (int f = 0; f < 2; ++f) {
            const int version = versions[f];
            const int result = functions[f](0);
            CHECK(result == 7 || result == 5);
            if (version == versions[f] && version % 2) CHECK(result == (version % 4 == 1 ? 7 : 5));
            (result == 7 ? hooked : plain)++;
        }
    };
    for (Fn& f : functions) f = as_fn(emit({0xB8, 5, 0, 0, 0, 0xC3}));
    std::vector<std::thread> threads;
    for (int t = 0; t < 5; ++t)
        threads.emplace_back([&] { while (!stop) call_both(); });
    threads.emplace_back([&] {
        for (; !stop; ++started) std::thread(call_both).join();
    });
    std::atomic<int> rounds = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int f = 0; f < 2; ++f)
        threads.emplace_back([&, f] {
            while (!stop) {
                auto hook = native::prepare_breakpoint(functions[f], returns_7);
                CHECK(hook && hook->enable());
                ++versions[f];
                std::this_thread::yield();
                ++versions[f];
                hook = {};
                ++versions[f];
                std::this_thread::yield();
                ++versions[f];
                ++rounds;
            }
        });
    std::this_thread::sleep_for(std::chrono::seconds(3));
    stop = true;
    const std::chrono::duration<double, std::micro> time = std::chrono::steady_clock::now() - start;
    for (auto& t : threads) t.join();
    CHECK(hooked > 0 && plain > 0 && started > 0);
    std::printf("  %d breakpoint hook/unhook rounds: %.0f us each (%lld hooked, %lld plain calls, %lld threads started)\n",
                rounds.load(), time.count() * 2 / rounds, hooked.load(), plain.load(), started.load());
}

// Hooks on one object coming and going while other threads use it and another of its class.
void test_object_in_use() {
    static Counter first(10), second(20);
    std::atomic<bool> stop = false;
    std::atomic<long long> hooked = 0, plain = 0;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&] {
            Counter* volatile a = &first;
            Counter* volatile b = &second;
            while (!stop) {
                const int result = a->add(1);
                CHECK(result == 11 || result == 1011);
                CHECK(b->add(1) == 21 && a->subtract(1) == 9);
                (result == 11 ? plain : hooked)++;
            }
        });
    int rounds = 0;
    const auto start = std::chrono::steady_clock::now();
    for (; std::chrono::steady_clock::now() - start < std::chrono::seconds(2); ++rounds) {
        g_add = std::move(*native::prepare_object(&first, 0, add_hook));
        CHECK(g_add.enable());
        g_add = {};
    }
    const std::chrono::duration<double, std::micro> time = std::chrono::steady_clock::now() - start;
    stop = true;
    for (auto& t : threads) t.join();
    CHECK(hooked > 0 && plain > 0);
    std::printf("  %d object hook/unhook rounds with 8 busy threads: %.1f us each\n", rounds, time.count() / rounds);
}

// Swapping a vtable entry while other threads call through it.
void test_vtable_in_use() {
    static Counter counter(10);
    std::atomic<bool> stop = false;
    std::atomic<long long> hooked = 0, plain = 0;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&] {
            Counter* volatile c = &counter;
            while (!stop) {
                const int result = c->add(1);
                CHECK(result == 11 || result == 1011);
                (result == 11 ? plain : hooked)++;
            }
        });
    int rounds = 0;
    const auto start = std::chrono::steady_clock::now();
    for (; std::chrono::steady_clock::now() - start < std::chrono::seconds(2); ++rounds) {
        g_add = std::move(*native::prepare_vtable(&counter, 0, add_hook));
        CHECK(g_add.enable());
        g_add = {};
    }
    const std::chrono::duration<double, std::micro> time = std::chrono::steady_clock::now() - start;
    stop = true;
    for (auto& t : threads) t.join();
    CHECK(hooked > 0 && plain > 0);
    std::printf("  %d vtable hook/unhook rounds with 8 busy threads: %.1f us each\n", rounds, time.count() / rounds);
}

// Releasing a hook with `g_hook = {}` while other threads are inside its detour.
void test_release_in_use() {
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    std::atomic<bool> stop = false;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&] {
            while (!stop) {
                const int result = as_fn(code)(0);
                CHECK(result == 5 || result == 1005);
            }
        });
    const auto start = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - start < std::chrono::seconds(2)) {
        auto hook = native::prepare(as_fn(code), plus_1000);
        CHECK(hook);
        g_hook = std::move(*hook);
        CHECK(g_hook.enable());
        g_hook = {};
    }
    stop = true;
    for (auto& t : threads) t.join();
}

void test_batch_stress() {
    auto* code = emit_many();
    auto hooks = prepare_many(code);
    std::atomic<bool> stop = false;
    std::atomic<long long> hooked = 0, plain = 0;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&, t] {
            for (int i = t; !stop; i = (i + 1) % kMany) {
                const int result = as_fn(code + i * 16)(0);
                CHECK(result == i || result == 1000);
                (result == 1000 ? hooked : plain)++;
                if (t < 2) std::free(std::malloc(64));  // contend for the heap lock
            }
        });
    using Clock = std::chrono::steady_clock;
    using Micro = std::chrono::duration<double, std::micro>;
    int rounds = 0;
    const auto start = Clock::now();
    for (; Clock::now() - start < std::chrono::seconds(3); ++rounds)
        CHECK(native::enable_all(hooks) && native::disable_all(hooks));
    const double batched = Micro(Clock::now() - start).count() / rounds;

    const auto single_start = Clock::now();
    constexpr int kSingleRounds = 10;
    for (int i = 0; i < kSingleRounds; ++i) {
        for (auto& hook : hooks) CHECK(hook.enable());
        for (auto& hook : hooks) CHECK(hook.disable());
    }
    const double single = Micro(Clock::now() - single_start).count() / kSingleRounds;
    stop = true;
    for (auto& t : threads) t.join();
    CHECK(hooked > 0 && plain > 0);
    std::printf("  %d hooks on and off with 8 busy threads: %.0f us batched (%d rounds), %.0f us one by one\n",
                kMany, batched, rounds, single);
}

void measure_call_cost() {
    auto* code = emit({0xB8, 5, 0, 0, 0, 0xC3});
    auto run = [](Fn volatile target) {
        double best = 1e9;
        for (int round = 0; round < 10; ++round) {
            const auto start = std::chrono::steady_clock::now();
            for (int i = 0; i < 5'000'000; ++i) target(i);
            const std::chrono::duration<double, std::nano> time = std::chrono::steady_clock::now() - start;
            best = std::min(best, time.count() / 5'000'000);
        }
        return best;
    };
    const double plain = run(as_fn(code));
    auto hook = native::prepare(as_fn(code), +[](int x) { return g_hook.original(x); });
    CHECK(hook);
    g_hook = std::move(*hook);
    CHECK(g_hook.enable());
    std::printf("  call: %.2f ns plain, %.2f ns through detour and original\n", plain, run(as_fn(code)));
    g_hook = {};
    auto mid = native::prepare_mid(code, [](native::Registers&) {});
    CHECK(mid && mid->enable());
    std::printf("  call: %.2f ns with a mid-function hook\n", run(as_fn(code)));
    auto redirect = native::prepare_mid(code, [](native::Registers& r) { r.return_now(); });
    CHECK(redirect && redirect->enable());
    std::printf("  call: %.2f ns with one that returns early\n", run(as_fn(code)));
    redirect = native::MidHook{};
    mid = native::MidHook{};
    auto breakpoint = native::prepare_breakpoint(as_fn(code), returns_7);
    CHECK(breakpoint && breakpoint->enable());
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 100'000; ++i) as_fn(code)(i);
    const std::chrono::duration<double, std::micro> time = std::chrono::steady_clock::now() - start;
    std::printf("  call: %.2f us with a breakpoint hook\n", time.count() / 100'000);
}

// Runs every test, or only those named on the command line.
int main(int argc, char** argv) {
    // Debug assertions go to the console instead of a window that waits for a click.
    for ([[maybe_unused]] int kind : {_CRT_ASSERT, _CRT_ERROR}) {
        static_cast<void>(_CrtSetReportMode(kind, _CRTDBG_MODE_FILE));
        static_cast<void>(_CrtSetReportFile(kind, _CRTDBG_FILE_STDERR));
    }
    _set_error_mode(_OUT_TO_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    const std::pair<const char*, void (*)()> tests[] = {
        {"decoder", test_decoder},
        {"relocation", test_relocation},
        {"refusals", test_refusals},
        {"lifecycle", test_lifecycle},
        {"system functions", test_system_functions},
        {"system exports", test_system_exports},
        {"paused thread is moved", test_moves_paused_thread},
        {"batch", test_batch},
        {"vtable", test_vtable},
        {"object", test_object},
        {"breakpoint", test_breakpoint},
        {"list", test_list},
        {"iat", test_iat},
        {"pattern", test_pattern},
        {"patterns together", test_patterns_together},
        {"follow", test_follow},
        {"mid", test_mid},
        {"redirect", test_redirect},
        {"chain", test_chain},
        {"by name", test_by_name},
        {"mid everywhere", test_mid_everywhere},
        {"exceptions", test_exceptions},
        {"stress", test_stress},
        {"batch stress", test_batch_stress},
        {"release in use", test_release_in_use},
        {"vtable in use", test_vtable_in_use},
        {"object in use", test_object_in_use},
        {"breakpoint in use", test_breakpoint_in_use},
        {"mid in use", test_mid_in_use},
        {"chain in use", test_chain_in_use},
        {"by name in use", test_by_name_in_use},
        {"call cost", measure_call_cost},
        {"pattern speed", measure_pattern},
    };
    for (auto& [name, test] : tests) {
        bool selected = argc == 1;
        for (int i = 1; i < argc; ++i) selected |= std::strcmp(argv[i], name) == 0;
        if (!selected) continue;
        std::printf("%s\n", name);
        std::fflush(stdout);
        test();
    }
    if (shadow_stack_on()) std::printf("shadow stack is on\n");
    std::printf("passed (%s)\n", kX64 ? "x64" : "x86");
}
