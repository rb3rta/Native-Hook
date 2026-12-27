#pragma once
#include <cstddef>
#include <array>
#include <cstdint>
#include <expected>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace native {

inline constexpr std::uint32_t api_version = 1;

enum class Error {
    InvalidArgument,      // null pointer, empty hook, or a function hooked to itself
    NotExecutable,        // target is not readable, executable memory
    AlreadyHooked,        // the target overlaps a hook at a slightly different address
    UnknownInstruction,   // the start of the function could not be decoded
    FunctionTooShort,     // no room for a 5-byte jump
    UnsafeBranch,         // code branches or returns into the bytes we would overwrite
    CannotRelocate,       // an instruction there cannot be moved
    OutOfRange,           // a relocated address no longer fits in 32 bits
    OutOfMemory,          // no free memory close enough to the target
    ProtectFailed,        // the OS refused to change page protection
    ThreadControlFailed,  // could not pause or move the other threads
    TargetModified,       // something else changed the target's first bytes, or the hooked pointer
    ImportNotFound,       // the module does not import that function by name
    ImportAmbiguous,      // the module imports that name from more than one place
    NotInstructionStart,  // a mid-function address points inside an instruction
    Unsupported,          // no XSAVE for mid-function hooks, or see prepare_breakpoint
    PatternNotFound,      // no code in the module matches
    PatternAmbiguous,     // more than one place matches, so make the pattern longer
    PatternTooWeak,      // a checked pattern contains too few fixed bytes
    ModuleNotLoaded,      // no DLL of that name is loaded (yet)
    ExportNotFound,       // the DLL does not export that function
    NoReference,          // the instruction does not refer to a readable address
    NoBreakpointLeft,     // all 4 of the CPU's breakpoints are in use
};

const char* to_string(Error error) noexcept;

struct HookInfo {
    enum class Kind { Function, Mid, Pointer, Breakpoint };
    Kind kind;
    void* target;  // the hooked address, or for VTable and IAT hooks, where the pointer is stored
    void* detour;  // or the callback of a mid-function hook

    bool operator==(const HookInfo&) const = default;
};

const char* to_string(HookInfo::Kind kind) noexcept;

// Every enabled hook made by this copy of the library. Those on the same function are in the order they run.
std::vector<HookInfo> active_hooks();

// Finds the only place in a module's code (an HMODULE) that matches a pattern of hex bytes and
// wildcards, such as "48 8B ?? ?? 89". Search before hooking: hooks change the bytes they patch.
std::expected<void*, Error> find_pattern(void* module, std::string_view pattern);

struct PatternInfo {
    std::size_t byte_count;
    std::size_t fixed_byte_count;
    std::size_t wildcard_count;
};

// A reusable, validated pattern. Compile it once when scanning several modules.
class Pattern {
public:
    Pattern(Pattern&&) noexcept = default;
    Pattern& operator=(Pattern&&) noexcept = default;
    Pattern(const Pattern&) = default;
    Pattern& operator=(const Pattern&) = default;

    static std::expected<Pattern, Error> compile(std::string_view pattern,
                                                 std::size_t minimum_fixed_bytes = 4);

    std::expected<void*, Error> scan(void* module) const;
    const PatternInfo& info() const noexcept { return info_; }
    std::string_view text() const noexcept { return text_; }

private:
    Pattern(std::string text, PatternInfo info) : text_(std::move(text)), info_(info) {}

    std::string text_;
    PatternInfo info_{};
};

// Validates a pattern without scanning. The minimum fixed-byte count is an opt-in safety check.
std::expected<PatternInfo, Error> validate_pattern(std::string_view pattern,
                                                   std::size_t minimum_fixed_bytes = 4);

// Validates first, then scans for a unique match.
std::expected<void*, Error> find_pattern_checked(void* module, std::string_view pattern,
                                                std::size_t minimum_fixed_bytes = 4);

// The same for many patterns, in one pass over the code. Returns one result per pattern, in order.
std::vector<std::expected<void*, Error>> find_patterns(void* module, std::span<const std::string_view> patterns);

// What the instruction at `match` + `offset` refers to: where a call or jump goes, or the address of
// the variable that it uses or loads the address of.
std::expected<void*, Error> follow(void* match, std::size_t offset = 0);

union Xmm {
    float f32[4];
    double f64[2];
    std::uint32_t u32[4];
    std::uint64_t u64[2];
};

// The registers at a mid-function hook. Changes take effect when the callback returns.
// The stub in hook.cpp builds this on the stack, so the order of the members matters.
struct Registers {
    // Returns from the hooked function right away. Only for hooks on a function's first instruction.
    // Set rax or eax for the return value. On x86, pass the size of the stack arguments if the
    // function removes them itself (__stdcall, __thiscall, __fastcall), at most 252 bytes.
    void return_now(unsigned argument_bytes = 0);

    Xmm* const xmm;          // xmm[0] to xmm[15] on x64, to xmm[7] on x86
    void* jump_to;           // null to carry on normally, or the instruction to continue at instead
    void* next_instruction;  // the one after the hooked instruction: jump_to = next_instruction skips it
#ifdef _WIN64
    std::uint64_t r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp;
    const std::uint64_t rsp;
    std::uint64_t rbx, rdx, rcx, rax, rflags;
#else
    std::uint32_t edi, esi, ebp;
    const std::uint32_t esp;
    std::uint32_t ebx, edx, ecx, eax, eflags;
#endif
};
using MidCallback = void(__cdecl*)(Registers&);

namespace detail {

struct Link;

// Untyped core. Trampolines and links live until the process exits, since threads may be in them.
class InlineHook {
public:
    InlineHook() = default;
    InlineHook(InlineHook&& other) noexcept : link_(std::exchange(other.link_, nullptr)) {}
    InlineHook& operator=(InlineHook&& other) noexcept {
        std::swap(link_, other.link_);
        return *this;
    }
    ~InlineHook();

    static std::expected<InlineHook, Error> create(void* target, void* detour);
    static std::expected<InlineHook, Error> create_mid(void* address, MidCallback callback);
    static std::expected<void, Error> set_all(std::span<InlineHook* const> hooks, bool on);
    std::expected<void, Error> set(bool on) {
        InlineHook* self = this;
        return set_all({&self, 1}, on);
    }
    bool enabled() const;
    void* original() const;  // the next older hook on the target, or the trampoline

private:
    static std::expected<InlineHook, Error> build(void* target, void* detour, MidCallback callback);
    Link* link_ = nullptr;
};

struct VTableCopy;

// Untyped core of VTable and IAT hooks: swaps one pointer, so no code is patched and no thread paused.
class SlotHook {
public:
    SlotHook() = default;
    SlotHook(SlotHook&& other) noexcept { *this = std::move(other); }
    SlotHook& operator=(SlotHook&& other) noexcept {
        std::swap(slot_, other.slot_);
        std::swap(original_, other.original_);
        std::swap(detour_, other.detour_);
        std::swap(enabled_, other.enabled_);
        std::swap(copy_, other.copy_);
        return *this;
    }
    ~SlotHook();

    static std::expected<SlotHook, Error> create(void** slot, void* detour);
    static std::expected<SlotHook, Error> create_vtable(void* object, std::size_t index, void* detour);
    static std::expected<SlotHook, Error> create_object(void* object, std::size_t index, void* detour);
    static std::expected<SlotHook, Error> create_iat(void* module, const char* function, void* detour);
    std::expected<void, Error> set(bool on);
    bool enabled() const { return enabled_; }
    void* original() const { return original_; }

private:
    void** slot_ = nullptr;
    void* original_ = nullptr;
    void* detour_ = nullptr;
    bool enabled_ = false;
    VTableCopy* copy_ = nullptr;  // only for hooks on a single object
};

struct BreakpointRecord;

// Untyped core of breakpoint hooks. Records live until the process exits, like trampolines.
class Breakpoint {
public:
    Breakpoint() = default;
    Breakpoint(Breakpoint&& other) noexcept { *this = std::move(other); }
    Breakpoint& operator=(Breakpoint&& other) noexcept {
        std::swap(record_, other.record_);
        std::swap(detour_, other.detour_);
        return *this;
    }
    ~Breakpoint();

    static std::expected<Breakpoint, Error> create(void* target, void* detour);
    std::expected<void, Error> set(bool on);
    bool enabled() const;
    void* original() const;

private:
    BreakpointRecord* record_ = nullptr;
    void* detour_ = nullptr;
};

struct Watch;

// Untyped core of LoadHook.
class LoadWatch {
public:
    LoadWatch() = default;
    LoadWatch(const LoadWatch&) = delete;
    LoadWatch& operator=(const LoadWatch&) = delete;
    ~LoadWatch() { stop(); }

    std::expected<void, Error> start(const char* dll, const char* function, void* detour, void** original);
    std::expected<void, Error> status() const;

private:
    void stop();

    Watch* watch_ = nullptr;
};

std::expected<void*, Error> find_export(const char* dll, const char* function);

}  // namespace detail

template <class Fn>
concept FunctionPointer = std::is_pointer_v<Fn> && std::is_function_v<std::remove_pointer_t<Fn>>;

// Removes the hook when destroyed. The detour's own code must stay loaded while calls are in it.
template <FunctionPointer Fn, class Core>
class BasicHook {
public:
    BasicHook() = default;
    explicit BasicHook(Core core) noexcept
        : original(reinterpret_cast<Fn>(core.original())), core_(std::move(core)) {}
    BasicHook(BasicHook&& other) noexcept
        : original(std::exchange(other.original, nullptr)), core_(std::move(other.core_)) {}
    // Unhooks first. After `hook = {}`, `original` still works for calls already in the detour.
    BasicHook& operator=(BasicHook&& other) noexcept {
        if (this == &other) return *this;
        { Core old = std::move(core_); }
        if (other.original) original = std::exchange(other.original, nullptr);
        core_ = std::move(other.core_);
        return *this;
    }

    std::expected<void, Error> enable() { return core_.set(true); }
    std::expected<void, Error> disable() { return core_.set(false); }
    bool enabled() const { return core_.enabled(); }

    Fn original = nullptr;  // calls the next older hook, or the unhooked function

private:
    template <class... Hooks>
    friend std::expected<void, Error> set_all(bool on, Hooks&... hooks);
    template <std::ranges::input_range Hooks>
    friend std::expected<void, Error> set_range(bool on, Hooks& hooks);

    Core core_;
};

template <FunctionPointer Fn>
using Hook = BasicHook<Fn, detail::InlineHook>;
template <FunctionPointer Fn>
using PointerHook = BasicHook<Fn, detail::SlotHook>;
template <FunctionPointer Fn>
using BreakpointHook = BasicHook<Fn, detail::Breakpoint>;

// Runs a callback just before one instruction. Removes the hook when destroyed.
class MidHook {
public:
    MidHook() = default;
    explicit MidHook(detail::InlineHook core) noexcept : core_(std::move(core)) {}

    std::expected<void, Error> enable() { return core_.set(true); }
    std::expected<void, Error> disable() { return core_.set(false); }
    bool enabled() const { return core_.enabled(); }

private:
    template <class... Hooks>
    friend std::expected<void, Error> set_all(bool on, Hooks&... hooks);
    template <std::ranges::input_range Hooks>
    friend std::expected<void, Error> set_range(bool on, Hooks& hooks);

    detail::InlineHook core_;
};

// Builds a hook but leaves it off. Store the result, then enable() it: that way the detour
// can never run on another thread before `original` is available to it.
template <FunctionPointer Fn>
[[nodiscard]] std::expected<Hook<Fn>, Error> prepare(Fn target, std::type_identity_t<Fn> detour) {
    return detail::InlineHook::create(reinterpret_cast<void*>(target), reinterpret_cast<void*>(detour))
        .transform([](detail::InlineHook&& core) { return Hook<Fn>(std::move(core)); });
}

// Like prepare(), but with one of the CPU's 4 hardware breakpoints, so no code changes and even the
// shortest functions work. Each call costs an exception, which is thousands of times slower.
// In a process with CET shadow stacks, the detour must be compiled code in an EXE or DLL.
template <FunctionPointer Fn>
[[nodiscard]] std::expected<BreakpointHook<Fn>, Error> prepare_breakpoint(Fn target, std::type_identity_t<Fn> detour) {
    return detail::Breakpoint::create(reinterpret_cast<void*>(target), reinterpret_cast<void*>(detour))
        .transform([](detail::Breakpoint&& core) { return BreakpointHook<Fn>(std::move(core)); });
}

// Like prepare(), for a function that a loaded DLL exports. Name the type to have the detour checked:
// prepare_export<decltype(&MessageBoxW)>("user32.dll", "MessageBoxW", detour).
template <FunctionPointer Fn>
[[nodiscard]] std::expected<Hook<Fn>, Error> prepare_export(const char* dll, const char* function, Fn detour) {
    return detail::find_export(dll, function).and_then([&](void* target) {
        return prepare<Fn>(reinterpret_cast<Fn>(target), detour);
    });
}

// Hooks an exported function whenever its DLL is loaded: now, later, and again after a reload.
// The hook is in place before the DLL's own startup code runs, and removed when it unloads.
template <FunctionPointer Fn>
class LoadHook {
public:
    // Fails if the DLL is loaded but cannot be hooked. If it is not loaded yet, succeeds and waits.
    // After a success, it cannot be called again on the same object.
    std::expected<void, Error> install(const char* dll, const char* function, Fn detour) {
        return watch_.start(dll, function, reinterpret_cast<void*>(detour), reinterpret_cast<void**>(&original));
    }
    // Success while hooked, ModuleNotLoaded while waiting, or why hooking failed when the DLL loaded.
    std::expected<void, Error> status() const { return watch_.status(); }

    Fn original = nullptr;  // calls the next older hook, or the unhooked function

private:
    detail::LoadWatch watch_;
};

// Hooks one instruction. `address` must be where an instruction starts.
// The callback must not throw. Loops that jump back to `address` run it on every pass.
[[nodiscard]] inline std::expected<MidHook, Error> prepare_mid(void* address, MidCallback callback) {
    return detail::InlineHook::create_mid(address, callback)
        .transform([](detail::InlineHook&& core) { return MidHook(std::move(core)); });
}

// Hooks entry `index` of the object's vtable, which affects every object sharing that vtable.
// The detour takes the object as its first parameter. On x86, ordinary methods (not COM ones)
// pass it in ecx: write those detours as `R __fastcall f(T* self, void* unused, Args...)`.
template <FunctionPointer Fn>
[[nodiscard]] std::expected<PointerHook<Fn>, Error> prepare_vtable(void* object, std::size_t index, Fn detour) {
    return detail::SlotHook::create_vtable(object, index, reinterpret_cast<void*>(detour))
        .transform([](detail::SlotHook&& core) { return PointerHook<Fn>(std::move(core)); });
}

// Like prepare_vtable, but for this one object. It gets its own copy of the vtable, which all hooks
// on the object share. Release the hooks before the object is destroyed.
template <FunctionPointer Fn>
[[nodiscard]] std::expected<PointerHook<Fn>, Error> prepare_object(void* object, std::size_t index, Fn detour) {
    return detail::SlotHook::create_object(object, index, reinterpret_cast<void*>(detour))
        .transform([](detail::SlotHook&& core) { return PointerHook<Fn>(std::move(core)); });
}

// Hooks calls that one module (an HMODULE) makes to a function it imports by name. Name the type
// to have the detour checked: prepare_iat<decltype(&CreateFileW)>(module, "CreateFileW", detour).
template <FunctionPointer Fn>
[[nodiscard]] std::expected<PointerHook<Fn>, Error> prepare_iat(void* module, const char* function, Fn detour) {
    return detail::SlotHook::create_iat(module, function, reinterpret_cast<void*>(detour))
        .transform([](detail::SlotHook&& core) { return PointerHook<Fn>(std::move(core)); });
}

template <class... Hooks>
std::expected<void, Error> set_all(bool on, Hooks&... hooks) {
    detail::InlineHook* cores[] = {&hooks.core_...};
    return detail::InlineHook::set_all(cores, on);
}

template <std::ranges::input_range Hooks>
std::expected<void, Error> set_range(bool on, Hooks& hooks) {
    std::vector<detail::InlineHook*> cores;
    for (auto& hook : hooks) cores.push_back(&hook.core_);
    return detail::InlineHook::set_all(cores, on);
}

template <class T>
inline constexpr bool patches_code = false;
template <FunctionPointer Fn>
inline constexpr bool patches_code<Hook<Fn>> = true;
template <>
inline constexpr bool patches_code<MidHook> = true;

// Turn many hooks on or off while pausing the other threads only once. If any of them fails,
// none are changed. Takes any mix of Hook and MidHook, or one container of either.
template <class... Hooks>
    requires(sizeof...(Hooks) > 0 && (patches_code<Hooks> && ...))
std::expected<void, Error> enable_all(Hooks&... hooks) { return set_all(true, hooks...); }
template <class... Hooks>
    requires(sizeof...(Hooks) > 0 && (patches_code<Hooks> && ...))
std::expected<void, Error> disable_all(Hooks&... hooks) { return set_all(false, hooks...); }
template <std::ranges::input_range Hooks>
std::expected<void, Error> enable_all(Hooks& hooks) { return set_range(true, hooks); }
template <std::ranges::input_range Hooks>
std::expected<void, Error> disable_all(Hooks& hooks) { return set_range(false, hooks); }

// A non-owning group of hooks. Hooks should be disabled when the group is created.
// If activation fails, hooks enabled by the group are rolled back.
template <class... Hooks>
    requires((requires(Hooks& hook) {
        hook.enable();
        hook.disable();
    }) && ...)
class HookGroup {
public:
    explicit HookGroup(Hooks&... hooks) : hooks_(&hooks...) {}

    std::expected<void, Error> enable() {
        bool failed = false;
        std::expected<void, Error> first_error{};
        auto enable_one = [&](auto* hook) {
            if (failed) return;
            if (auto result = hook->enable(); !result) {
                first_error = std::unexpected(result.error());
                failed = true;
            }
        };
        std::apply([&](auto*... hook) { (enable_one(hook), ...); }, hooks_);
        if (failed) {
            std::apply([](auto*... hook) { ((void)hook->disable(), ...); }, hooks_);
            return first_error;
        }
        return {};
    }

    std::expected<void, Error> disable() {
        std::expected<void, Error> first_error{};
        bool failed = false;
        auto disable_one = [&](auto* hook) {
            if (auto result = hook->disable(); !result && !failed) {
                first_error = std::unexpected(result.error());
                failed = true;
            }
        };
        std::apply([&](auto*... hook) { (disable_one(hook), ...); }, hooks_);
        return first_error;
    }

private:
    std::tuple<Hooks*...> hooks_;
};

template <class... Hooks>
HookGroup(Hooks&...) -> HookGroup<Hooks...>;

template <class... Hooks>
HookGroup<Hooks...> make_group(Hooks&... hooks) {
    return HookGroup<Hooks...>(hooks...);
}

// prepare() + enable().
template <FunctionPointer Fn>
[[nodiscard]] std::expected<Hook<Fn>, Error> hook(Fn target, std::type_identity_t<Fn> detour) {
    auto result = prepare<Fn>(target, detour);
    if (result)
        if (auto on = result->enable(); !on) return std::unexpected(on.error());
    return result;
}

// Recommended explicit name for one-step inline hooks.
template <FunctionPointer Fn>
[[nodiscard]] auto make_inline_hook(Fn target, std::type_identity_t<Fn> detour) {
    return hook(target, detour);
}

}  // namespace native
