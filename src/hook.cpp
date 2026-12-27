#include <native/native.hpp>

#include "decoder.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <bit>
#include <cassert>
#include <cstring>
#include <exception>
#include <memory>
#include <initializer_list>
#include <mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace native {
namespace detail {
namespace {

using u8 = std::uint8_t;
using Status = std::expected<void, Error>;

constexpr bool kX64 = sizeof(void*) == 8;
constexpr std::size_t kPatch = 5;         // jmp rel32
constexpr std::size_t kBlock = 0x10000;   // allocation granularity
constexpr std::size_t kSlot = 64;
// Slot layout: detour pointer at 0, `jmp [pointer]` at 8, trampoline at 16.
constexpr std::size_t kRelay = 8;
constexpr std::size_t kCode = 16;
constexpr std::size_t kMaxStolen = kPatch - 1 + 15;
// Mid-function stub layout: a StubData, then the code.
constexpr std::size_t kStub = 6 * kSlot;
constexpr std::size_t kStubCode = 4 * sizeof(void*);

std::unexpected<Error> fail(Error e) { return std::unexpected(e); }

}  // namespace

struct Record;

// One hook in a target's chain. Calls go from the newest enabled link to the oldest, then on to the
// trampoline. Released links are reused, and until then pass late calls to the trampoline.
struct Link {
    Record* record = nullptr;
    void* detour = nullptr;
    void* original = nullptr;     // what this hook calls to continue
    void** next = nullptr;        // where the address to continue at is stored, null for the oldest link
    u8* relay = nullptr;          // function hooks above another one: makes `next` callable
    u8* stub = nullptr;           // mid-function hooks
    bool in_use = false;          // owned by a Hook or MidHook
    bool enabled = false;
};

struct Record {
    u8* target = nullptr;
    u8* slot = nullptr;
    std::size_t stolen = 0;       // whole instructions covering the patch
    std::size_t first = 0;        // length of the first one
    std::vector<Link*> links;     // oldest first
    u8 original[kMaxStolen]{};
    u8 moved_to[kPatch]{};        // trampoline offset of the instruction at each target offset
    DWORD protection = 0;         // the target page's own protection while we patch it
    bool enabled = false;         // the jump is in place
    bool live = false;            // some link is in use
};

namespace {

}  // namespace

// A vtable of its own for one object. Never freed, since a thread may be about to read an entry,
// but reused when the same object is hooked again.
struct VTableCopy {
    void** object = nullptr;
    void** original = nullptr;
    std::vector<void*> memory;    // the type info pointer that precedes a vtable, then its entries
    std::size_t hooks = 0;

    void** table() { return memory.data() + 1; }
};

struct BreakpointRecord {
    Record code;                          // for its trampoline only, the target is never patched
    std::atomic<void*> detour = nullptr;  // null while disabled
    int index = -1;                       // which of the CPU's breakpoints it uses, -1 while disabled
    bool in_use = false;
    BreakpointRecord* older = nullptr;
};

namespace {

using NtGetNextThread = LONG(NTAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE*);

struct LoadNotice {
    ULONG flags;
    const UNICODE_STRING* full_name;
    const UNICODE_STRING* base_name;
    void* base;
    ULONG size;
};
using LoadCallback = void(CALLBACK*)(ULONG reason, const LoadNotice* notice, void* context);
using LdrRegister = LONG(NTAPI*)(ULONG, LoadCallback, void*, void**);
using LdrUnregister = LONG(NTAPI*)(void*);
using VirtualAlloc2Fn = PVOID(WINAPI*)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER*, ULONG);

template <class Fn>
Fn system_function(const wchar_t* dll, const char* name) {
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(dll), name)));
}

struct Block {
    u8* base;
    std::size_t used;
};

// First come, first served. With std::mutex, a thread that hooks in a loop can keep everyone else
// waiting for seconds, including a thread that is loading a DLL a LoadHook watches.
class FairLock {
public:
    void lock() {
        const auto ticket = next_++;
        for (auto now = serving_.load(); now != ticket; now = serving_.load()) serving_.wait(now);
    }
    void unlock() {
        ++serving_;
        serving_.notify_all();
    }

private:
    std::atomic<std::uint32_t> next_ = 0, serving_ = 0;
};

struct State {
    FairLock lock;
    std::unordered_map<void*, Record*> records;
    std::vector<Block> blocks;
    u8* returns = nullptr;         // `ret 0`, `ret 4` and so on up to `ret 252`, 3 bytes each
    std::unordered_map<void*, VTableCopy*> copies;                    // in use, by table()
    std::unordered_map<void*, std::vector<VTableCopy*>> free_copies;  // by object
    std::vector<HookInfo> slots;   // enabled VTable and IAT hooks
    std::vector<Record*> patched;  // those with their jump in place
    // Resolved up front, because lookups take the loader lock. That could deadlock while threads are
    // paused, and also while `lock` is held: LoadHook takes `lock` with the loader lock already held.
    const NtGetNextThread next_thread = system_function<NtGetNextThread>(L"ntdll.dll", "NtGetNextThread");
    const LdrRegister watch_loads = system_function<LdrRegister>(L"ntdll.dll", "LdrRegisterDllNotification");
    const LdrUnregister unwatch_loads = system_function<LdrUnregister>(L"ntdll.dll", "LdrUnregisterDllNotification");
    const VirtualAlloc2Fn virtual_alloc2 = system_function<VirtualAlloc2Fn>(L"kernelbase.dll", "VirtualAlloc2");
    // shortcut: at most 16384 other threads, hooks fail cleanly beyond that.
    HANDLE threads[16384];
};

State& state() {
    static State& s = *new State;  // never destroyed, so global hooks can still unhook at exit
    return s;
}

// Used by the exception handler and by starting threads, neither of which may take locks.
std::atomic<BreakpointRecord*> g_breakpoints;  // newest first, never removed
constexpr int kBreakpoints = 4;
std::atomic<void*> g_armed[kBreakpoints];      // the address each one should be at
std::atomic<std::uint32_t> g_armed_version;    // changes after g_armed does
std::atomic<void*> g_handler;

// ---- Memory near the target ------------------------------------------------------------------

u8* allocate_block([[maybe_unused]] const State& s, [[maybe_unused]] u8* near_to, [[maybe_unused]] std::uintptr_t radius) {
#ifdef _WIN64
    if (!s.virtual_alloc2) return nullptr;

    SYSTEM_INFO info;
    GetSystemInfo(&info);
    const auto lowest = reinterpret_cast<std::uintptr_t>(info.lpMinimumApplicationAddress);
    const auto highest = reinterpret_cast<std::uintptr_t>(info.lpMaximumApplicationAddress);
    const auto center = reinterpret_cast<std::uintptr_t>(near_to) & ~(kBlock - 1);

    MEM_ADDRESS_REQUIREMENTS range{};
    range.LowestStartingAddress = reinterpret_cast<void*>(center > lowest + radius ? center - radius : lowest);
    range.HighestEndingAddress = reinterpret_cast<void*>(highest - center > radius ? center + radius - 1 : highest);
    MEM_EXTENDED_PARAMETER parameter{};
    parameter.Type = MemExtendedParameterAddressRequirements;
    parameter.Pointer = &range;
    return static_cast<u8*>(s.virtual_alloc2(GetCurrentProcess(), nullptr, kBlock, MEM_RESERVE | MEM_COMMIT,
                                           PAGE_EXECUTE_READ, &parameter, 1));
#else
    return static_cast<u8*>(VirtualAlloc(nullptr, kBlock, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READ));
#endif
}

// Starts close, because data the moved instructions refer to must be in range as well.
Block* find_block(State& s, u8* target, std::size_t slots) {
    for (const std::uintptr_t radius : {0x4000000u, 0x20000000u, 0x7FFE0000u}) {
        for (Block& block : s.blocks) {
            const auto distance = block.base > target ? block.base - target : target - block.base;
            const bool reachable = !kX64 || static_cast<std::uintptr_t>(distance) < radius;
            if (reachable && block.used + slots <= kBlock / kSlot) return &block;
        }
        if (u8* base = allocate_block(s, target, radius)) return &s.blocks.emplace_back(base, 0u);
    }
    return nullptr;
}

// Pages stay executable during the write: other trampolines on them may be running.
bool write_slot(u8* at, const void* bytes, std::size_t size) {
    DWORD old;
    if (!VirtualProtect(at, size, PAGE_EXECUTE_READWRITE, &old)) return false;
    std::memcpy(at, bytes, size);
    VirtualProtect(at, size, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, size);
    return true;
}

// Works for the callback pointer of a stub too: both sit at the very start.
bool set_relay(u8* slot, void* destination) {
    DWORD old;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_EXECUTE_READWRITE, &old)) return false;
    InterlockedExchangePointer(reinterpret_cast<void**>(slot), destination);
    VirtualProtect(slot, sizeof(void*), old, &old);
    return true;
}

constexpr DWORD kReadExecute = PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
constexpr DWORD kRead = kReadExecute | PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY;
constexpr DWORD kWrite = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

// How many bytes from `p` on have one of these protections, 0 if none.
std::size_t accessible(const void* p, DWORD protections) {
    MEMORY_BASIC_INFORMATION info{};
    if (!VirtualQuery(p, &info, sizeof info) || info.State != MEM_COMMIT || !(info.Protect & protections) ||
        (info.Protect & PAGE_GUARD))
        return 0;
    return static_cast<const u8*>(info.BaseAddress) + info.RegionSize - static_cast<const u8*>(p);
}

// Null unless `module` is the base address of a loaded module.
IMAGE_NT_HEADERS* image_headers(void* module) {
    MEMORY_BASIC_INFORMATION info{};
    if (!VirtualQuery(module, &info, sizeof info) || info.Type != MEM_IMAGE || info.AllocationBase != module)
        return nullptr;
    auto* base = static_cast<u8*>(module);
    return reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
}

// ---- Relocation ------------------------------------------------------------------------------

std::uintptr_t address(const void* p) { return reinterpret_cast<std::uintptr_t>(p); }

// Writes the offset from `next` (address of the following instruction) to `destination`.
bool put_rel32(u8* at, std::uintptr_t next, std::uintptr_t destination) {
    const auto distance = static_cast<std::intptr_t>(destination - next);
    const auto rel = static_cast<std::int32_t>(distance);
    std::memcpy(at, &rel, sizeof rel);
    return rel == distance;
}

std::intptr_t read_rel(const u8* end, std::size_t size) {
    if (size == 1) return static_cast<std::int8_t>(end[-1]);
    std::int32_t rel;
    std::memcpy(&rel, end - 4, sizeof rel);
    return rel;
}

// Looks for a jump in `code` into the bytes we overwrite at `patch`. If `bounded`,
// `size` is exactly the function's size, otherwise this works out where the function ends.
// Jumping to `patch` itself is fine for a mid-function hook. For a function hook only calls may.
// All positions are offsets into `code`, a copy without our own jumps in it.
// shortcut: linear sweep, so targets of jump tables and code after embedded data are missed;
// upgrade to full control-flow analysis if that ever shows up.
Status check_branches(const u8* code, std::size_t end, bool bounded, std::size_t patch, bool mid) {
    std::intptr_t furthest = 0;
    for (std::size_t at = 0; at < end;) {
        const Insn in = decode(code + at, end - at, kX64);
        if (!in.length) return {};
        if (at < patch && patch < at + in.length) return fail(Error::NotInstructionStart);
        at += in.length;
        if (in.rel_size && !in.opsize) {
            const std::intptr_t to = static_cast<std::intptr_t>(at) + read_rel(code + at, in.rel_size);
            const std::uintptr_t offset = static_cast<std::uintptr_t>(to) - patch;
            if (offset < kPatch && !(offset == 0 && (mid || in.flow == Flow::Call)))
                return fail(Error::UnsafeBranch);
            // A long jmp is usually a tail call, so it says nothing about where this function ends.
            if (in.flow != Flow::Call && !(in.flow == Flow::Jump && in.rel_size == 4))
                furthest = std::max(furthest, to);
        }
        const bool ends = in.flow == Flow::Stop || in.flow == Flow::Jump;
        if (!bounded && ends && at > patch &&
            (static_cast<std::intptr_t>(at) > furthest || (at < end && code[at] == 0xCC)))
            return {};
    }
    return {};
}

// Checks that patching `target` cannot break code that jumps around it.
Status check_target(const State& s, const u8* target, std::size_t readable, bool mid) {
    constexpr std::size_t kReach = 0x4000;
    const u8* start = target;
    std::size_t size = std::min(readable, kReach);
    bool bounded = false;
    if (mid) {  // earlier code in the function matters too, so find where the function starts
#ifdef _WIN64
        DWORD64 image_base = 0;
        if (const auto* function = RtlLookupFunctionEntry(address(target), &image_base, nullptr)) {
            start = reinterpret_cast<const u8*>(image_base + function->BeginAddress);
            size = std::min<std::size_t>(function->EndAddress - function->BeginAddress, target - start + readable);
            bounded = true;
        }
#endif
        if (!bounded) {  // no function table: compilers align functions to 16 and pad with int3
            MEMORY_BASIC_INFORMATION info{};
            VirtualQuery(target, &info, sizeof info);
            const std::uintptr_t first = address(info.BaseAddress);
            for (std::uintptr_t at = address(target) & ~std::uintptr_t{15}; at > first && address(target) - at < kReach; at -= 16) {
                if (reinterpret_cast<const u8*>(at)[-1] != 0xCC) continue;
                start = reinterpret_cast<const u8*>(at);
                size += target - start;
                break;
            }
        }
    }
    std::vector<u8> code(start, start + size);
    for (const Record* r : s.patched) {  // look at the code as it was before we hooked it
        const std::uintptr_t offset = address(r->target) - address(start);
        if (offset < size) std::memcpy(code.data() + offset, r->original, std::min(kPatch, size - offset));
    }
    return check_branches(code.data(), size, bounded, target - start, mid);
}

// CET shadow stacks reject returns that no call made. Windows only has them for x64 programs.
bool shadow_stack_on() {
#ifdef _WIN64
    return _rdsspq() != 0;
#else
    return false;
#endif
}

// Whether moved calls have to stay calls. x86 exceptions don't depend on return addresses.
bool must_keep_calls() {
#ifdef _WIN64
    return shadow_stack_on();
#else
    return true;
#endif
}

// Turns the near call in `code` into the matching jmp. False if it has to stay a call.
bool call_to_jump(u8* code, const Insn& in) {
    if (in.opsize) return false;
    if (in.rel_size) {
        code[in.length - 5] = 0xE9;
        return true;
    }
    std::size_t at = 0;
    while (code[at] != 0xFF) ++at;  // no prefix is FF
    const bool extended = at > 0 && (code[at - 1] & 0xF1) == 0x41;  // REX.B: r12, not rsp
    u8& modrm = code[at + 1];
    const bool uses_sp = !extended && (modrm & 7) == 4 && (modrm >= 0xC0 || (code[at + 2] & 7) == 4);
    if ((modrm & 0x38) != 0x10 || uses_sp) return false;  // far call, or an operand our push would shift
    modrm = (modrm & ~0x38) | 0x20;
    return true;
}

// Writes a relay for `slot`. The pointer at the start is left for set_relay.
void build_relay(const u8* slot, u8 (&image)[kSlot]) {
    std::memset(image, 0xCC, sizeof image);
    image[kRelay] = 0xFF;  // jmp [pointer]: RIP-relative on x64, absolute on x86
    image[kRelay + 1] = 0x25;
    const std::int32_t pointer = kX64 ? -static_cast<std::int32_t>(kRelay + 6)
                                      : static_cast<std::int32_t>(address(slot));
    std::memcpy(image + kRelay + 2, &pointer, sizeof pointer);
}

// Fills `image` with the relay and a trampoline for at least the first `need` bytes, and completes `r`.
Status build_slot(Record& r, std::size_t readable, u8 (&image)[kSlot], std::size_t need = kPatch) {
    build_relay(r.slot, image);

    std::size_t from = 0, to = kCode;
    while (from < need) {
        const u8* source = r.target + from;
        const Insn in = decode(source, readable - from, kX64);
        if (!in.length) return fail(Error::UnknownInstruction);
        u8 code[15];
        std::memcpy(code, source, in.length);
        r.moved_to[from] = static_cast<u8>(to);
        if (from == 0) r.first = in.length;
        from += in.length;
        const u8* source_end = source + in.length;

        // A thread inside that call would later return into the middle of our jump.
        if (in.flow == Flow::Call && from < need) return fail(Error::UnsafeBranch);
        if (in.flow == Flow::Fixed) return fail(Error::CannotRelocate);

        // Return straight to the original function, whose x64 unwind data lets exceptions through.
        if (in.flow == Flow::Call && !must_keep_calls() && call_to_jump(code, in)) {
            const std::uint64_t back = address(source_end);
            const auto low = static_cast<std::uint32_t>(back), high = static_cast<std::uint32_t>(back >> 32);
            image[to++] = 0x68;  // push low half, sign-extended
            std::memcpy(image + to, &low, 4);
            to += 4;
            for (u8 b : {u8{0xC7}, u8{0x44}, u8{0x24}, u8{0x04}}) image[to++] = b;  // mov dword [rsp+4], high half
            std::memcpy(image + to, &high, 4);
            to += 4;
        }

        if (in.rel_size) {
            if (in.opsize) return fail(Error::CannotRelocate);
            const std::uintptr_t destination = address(source_end) + read_rel(source_end, in.rel_size);
            const std::uintptr_t offset = destination - address(r.target);
            // Offset 0 re-enters the hook. check_branches has already decided whether that is allowed.
            if (offset != 0 && offset < need) return fail(Error::UnsafeBranch);
            // `call next` reads its own address, which would be the trampoline's.
            if (in.flow == Flow::Call && destination == address(source_end)) return fail(Error::CannotRelocate);
            if (in.rel_size == 1) {  // widen, the short form cannot reach
                if (in.flow == Flow::Cond) {
                    image[to++] = 0x0F;
                    image[to++] = in.opcode + 0x10;
                } else {
                    image[to++] = 0xE9;
                }
                to += 4;
            } else {
                std::memcpy(image + to, code, in.length);
                to += in.length;
            }
            if (!put_rel32(image + to - 4, address(r.slot + to), destination)) return fail(Error::OutOfRange);
        } else {
            std::memcpy(image + to, code, in.length);
            if (in.rip_offset) {
                if (in.addrsize) return fail(Error::CannotRelocate);
                const std::uintptr_t destination = address(source_end) + read_rel(source + in.rip_offset + 4, 4);
                if (!put_rel32(image + to + in.rip_offset, address(r.slot + to + in.length), destination))
                    return fail(Error::OutOfRange);
            }
            to += in.length;
        }

        // The function ended early. Padding after it is ours to overwrite, anything else is not.
        if (in.flow == Flow::Stop || in.flow == Flow::Jump) {
            for (; from < need; ++from)
                if (from >= readable || (r.target[from] != 0xCC && r.target[from] != 0x90))
                    return fail(Error::FunctionTooShort);
        }
    }
    r.stolen = from;
    std::memcpy(r.original, r.target, r.stolen);

    image[to++] = 0xE9;
    to += 4;
    if (!put_rel32(image + to - 4, address(r.slot + to), address(r.target + r.stolen)))
        return fail(Error::OutOfRange);
    return {};
}

// ---- Mid-function stub -----------------------------------------------------------------------

struct StubData {
    MidCallback callback;
    void(__cdecl* run)(Registers*, const StubData*) noexcept;
    void* next;
    const Record* record;
};
static_assert(sizeof(StubData) == kStubCode);

// noexcept: an exception cannot be unwound through the stub, so end the program cleanly instead.
void __cdecl run_callback(Registers* registers, const StubData* stub) noexcept {
    const Record& r = *stub->record;
    registers->jump_to = nullptr;
    registers->next_instruction = r.target + r.first;
    stub->callback(*registers);
    // Our own jump covers the first bytes, so go to the moved copy of an instruction there.
    const std::uintptr_t offset = address(registers->jump_to) - address(r.target);
    if (offset != 0 && offset < kPatch && r.moved_to[offset]) registers->jump_to = r.slot + r.moved_to[offset];
}

struct VectorState {
    std::uint32_t mask = 0;  // 0 if XSAVE is not available
    std::uint32_t size = 0;
};

// x87, SSE, AVX and AVX-512 state. A callback may use any of it, even just by calling memcpy.
VectorState vector_state() {
    int id[4];
    __cpuid(id, 1);
    if (!(id[2] & (1 << 27))) return {};
    VectorState v{static_cast<std::uint32_t>(_xgetbv(0)) & 0xE7, 512 + 64};
    for (int part = 2; part < 8; ++part) {
        if (!(v.mask & (1u << part))) continue;
        __cpuidex(id, 0xD, part);
        v.size = std::max(v.size, static_cast<std::uint32_t>(id[0] + id[1]));
    }
    v.size = (v.size + 63) & ~63u;
    return v;
}

void build_stub(const u8* stub, const Record& r, const VectorState& vectors, MidCallback callback, u8 (&image)[kStub]) {
    std::memset(image, 0xCC, sizeof image);
    const StubData data{callback, run_callback, r.slot + kCode, &r};
    std::memcpy(image, &data, sizeof data);

    std::size_t at = kStubCode;
    auto emit = [&](std::initializer_list<int> bytes) {
        assert(at + bytes.size() <= kStub);
        for (int b : bytes) image[at++] = static_cast<u8>(b);
    };
    auto emit32 = [&](std::uint32_t v) {
        assert(at + sizeof v <= kStub);
        std::memcpy(image + at, &v, sizeof v);
        at += sizeof v;
    };
    auto emit_data = [&](std::size_t offset) {  // operand naming a member of the StubData
        emit32(static_cast<std::uint32_t>(kX64 ? offset - (at + 4) : address(stub) + offset));
    };
    auto wide = [&] { if (kX64) emit({0x48}); };  // REX.W

    // Build a Registers on the stack, with a spare word above it for the redirect path below.
    // The last three pushes reserve xmm, jump_to and next_instruction.
    constexpr int kWord = sizeof(void*);
    wide(); emit({0x8D, 0x64, 0x24, -kWord});                          // lea rsp, [rsp-8]
    emit({0x9C});                                                      // pushf
    if (kX64) {
        for (int reg = 0; reg < 8; ++reg) emit({0x50 + reg});          // push rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi
        for (int reg = 0; reg < 8; ++reg) emit({0x41, 0x50 + reg});    // push r8 to r15
        emit({0x50, 0x50, 0x50});
        emit({0x48, 0x83, 0x44, 0x24, 0x70, 0x30});  // add qword [rsp+112], 48: undo our pushes
    } else {
        emit({0x60, 0x50, 0x50, 0x50});                                // pushad; push eax three times
        emit({0x83, 0x44, 0x24, 0x18, 0x08});                          // add dword [esp+24], 8
    }
    wide(); emit({0x89, 0xE3});                                        // mov rbx, rsp

    // XSAVE area, 64-byte aligned. XRSTOR faults unless its header starts out as zeros.
    wide(); emit({0x81, 0xEC}); emit32(vectors.size);                  // sub rsp, size
    wide(); emit({0x83, 0xE4, 0xC0});                                  // and rsp, -64
    emit({0x31, 0xC0});                                                // xor eax, eax
    for (std::uint32_t i = 0; i < 64; i += sizeof(void*)) {
        wide(); emit({0x89, 0x84, 0x24}); emit32(512 + i);             // mov [rsp+512+i], rax
    }
    wide(); emit({0x8D, 0x84, 0x24}); emit32(160);                     // lea rax, [rsp+160]: xmm0 in the area
    wide(); emit({0x89, 0x03});                                        // mov [rbx], rax
    emit({0xB8}); emit32(vectors.mask); emit({0x31, 0xD2});            // mov eax, mask; xor edx, edx
    wide(); emit({0x0F, 0xAE, 0x24, 0x24});                            // xsave [rsp]
    emit({0x80, 0x8C, 0x24}); emit32(512); emit({0x02});               // or byte [rsp+512], 2: always reload xmm

    emit({0xDB, 0xE3, 0xFC});                                          // fninit; cld: what compiled code expects
    if (kX64) {
        emit({0x48, 0x89, 0xD9});                                      // mov rcx, rbx
        emit({0x48, 0x8D, 0x15}); emit_data(0);                        // lea rdx, [data]
        emit({0x48, 0x83, 0xEC, 0x20});                                // sub rsp, 32
        emit({0xFF, 0x15}); emit_data(offsetof(StubData, run));        // call [run]
        emit({0x48, 0x83, 0xC4, 0x20});                                // add rsp, 32
    } else {
        emit({0x68}); emit_data(0);                                    // push data
        emit({0x53});                                                  // push ebx
        emit({0xFF, 0x15}); emit_data(offsetof(StubData, run));        // call [run]
        emit({0x83, 0xC4, 0x08});                                      // add esp, 8
    }

    emit({0xB8}); emit32(vectors.mask); emit({0x31, 0xD2});            // mov eax, mask; xor edx, edx
    wide(); emit({0x0F, 0xAE, 0x2C, 0x24});                            // xrstor [rsp]
    wide(); emit({0x89, 0xDC});                                        // mov rsp, rbx

    auto restore = [&] {
        wide(); emit({0x8D, 0x64, 0x24, 3 * kWord});                   // lea rsp, [rsp+24]: drop the first three
        if (kX64) {
            for (int reg = 7; reg >= 0; --reg) emit({0x41, 0x58 + reg});  // pop r15 to r8
            emit({0x5F, 0x5E, 0x5D});                                  // pop rdi, rsi, rbp
            emit({0x48, 0x8D, 0x64, 0x24, 0x08});                      // lea rsp, [rsp+8]: skip rsp
            emit({0x5B, 0x5A, 0x59, 0x58});                            // pop rbx, rdx, rcx, rax
        } else {
            emit({0x61});                                              // popad, which skips esp itself
        }
        emit({0x9D});                                                  // popf
    };
    wide(); emit({0x83, 0x7C, 0x24, kWord, 0x00});                     // cmp qword [rsp+8], 0: jump_to
    emit({0x75, 0x00});                                                // jne redirect
    const std::size_t branch_end = at;
    restore();
    wide(); emit({0x8D, 0x64, 0x24, kWord});                           // lea rsp, [rsp+8]
    emit({0xFF, 0x25}); emit_data(offsetof(StubData, next));           // jmp [next]

    // redirect: every register is taken, so leave the address in the spare word and return to it.
    image[branch_end - 1] = static_cast<u8>(at - branch_end);
    wide(); emit({0x8B, 0x44, 0x24, kWord});                           // mov rax, [rsp+8]
    wide(); emit({0x89, 0x84, 0x24}); emit32(sizeof(Registers));       // mov [rsp+sizeof(Registers)], rax
    restore();
    if (shadow_stack_on()) {  // which would reject that return
        wide(); emit({0x8D, 0x64, 0x24, kWord});                       // lea rsp, [rsp+8]
        emit({0xFF, 0x64, 0x24, -kWord});                              // jmp [rsp-8]
    } else {
        emit({0xC3});                                                  // ret
    }
}

// ---- Chains ----------------------------------------------------------------------------------

// Reserves `slots` slots near the target. The caller fills them.
u8* take_slots(State& s, u8* near_to, std::size_t slots) {
    Block* block = find_block(s, near_to, slots);
    if (!block) return nullptr;
    return block->base + kSlot * std::exchange(block->used, block->used + slots);
}

// Rebuilds the chain. Works from the oldest link up, so calls running meanwhile always see a
// complete chain, with or without the change.
bool relink(Record& r) {
    auto point = [](void** at, void* to) { return *at == to || set_relay(reinterpret_cast<u8*>(at), to); };
    void* const trampoline = r.slot + kCode;
    void* next = trampoline;
    bool ok = true;
    for (const Link* link : r.links) {
        if (link->next) ok &= point(link->next, link->in_use ? next : trampoline);
        if (link->enabled) next = link->detour;
    }
    return point(reinterpret_cast<void**>(r.slot), next) && ok;
}

// Adds a disabled link at the top of the chain.
std::expected<Link*, Error> add_link(State& s, Record& r, void* detour, MidCallback callback) {
    const auto free = std::ranges::find_if(r.links, [&](const Link* link) { return !link->in_use && !link->stub == !callback; });
    const bool oldest = std::ranges::none_of(r.links, &Link::in_use);
    std::unique_ptr<Link> fresh;
    if (free == r.links.end()) fresh = std::make_unique<Link>();
    Link* link = fresh ? fresh.get() : *free;
    void* const trampoline = r.slot + kCode;

    if (callback) {
        if (link->stub) {
            if (!set_relay(link->stub, reinterpret_cast<void*>(callback))) return fail(Error::ProtectFailed);
        } else {
            static const VectorState vectors = vector_state();
            if (!vectors.mask) return fail(Error::Unsupported);
            if (!s.returns) {
                u8 image[64 * 3];
                for (int i = 0; i < 64; ++i) {
                    image[i * 3] = 0xC2;
                    image[i * 3 + 1] = static_cast<u8>(i * 4);
                    image[i * 3 + 2] = 0;
                }
                u8* returns = take_slots(s, r.target, sizeof image / kSlot);
                if (!returns) return fail(Error::OutOfMemory);
                if (!write_slot(returns, image, sizeof image)) return fail(Error::ProtectFailed);
                s.returns = returns;
            }
            u8* stub = take_slots(s, r.target, kStub / kSlot);
            if (!stub) return fail(Error::OutOfMemory);
            u8 image[kStub];
            build_stub(stub, r, vectors, callback, image);
            if (!write_slot(stub, image, sizeof image)) return fail(Error::ProtectFailed);
            link->stub = stub;
            link->next = reinterpret_cast<void**>(stub + offsetof(StubData, next));
        }
        detour = link->stub + kStubCode;
    } else if (!oldest && !link->relay) {
        u8* relay = take_slots(s, r.target, 1);
        if (!relay) return fail(Error::OutOfMemory);
        u8 image[kSlot];
        build_relay(relay, image);
        std::memcpy(image, &trampoline, sizeof trampoline);
        if (!write_slot(relay, image, sizeof image)) return fail(Error::ProtectFailed);
        link->relay = relay;
        link->next = reinterpret_cast<void**>(relay);
    }
    link->record = &r;
    link->detour = detour;
    // Nothing is ever added below the oldest link, so it can skip the relay.
    link->original = oldest || callback ? trampoline : link->relay + kRelay;

    if (fresh) r.links.push_back(fresh.release());
    else std::rotate(free, free + 1, r.links.end());
    link->in_use = true;
    if (!relink(r)) {
        link->in_use = false;
        return fail(Error::ProtectFailed);
    }
    r.live = true;
    return link;
}

// Whether a hook in use at another address has moved any of these bytes, or a breakpoint hook is there.
bool overlaps_live_hook(const State& s, u8* target, std::size_t size) {
    for (const auto* b = g_breakpoints.load(); b; b = b->older)
        if (b->in_use && b->code.target < target + size && target < b->code.target + b->code.stolen) return true;
    for (std::uintptr_t at = address(target) - (kMaxStolen - 1); at != address(target) + size; ++at) {
        const auto found = s.records.find(reinterpret_cast<void*>(at));
        if (at != address(target) && found != s.records.end() && found->second->live && at + found->second->stolen > address(target))
            return true;
    }
    return false;
}

// ---- Patching --------------------------------------------------------------------------------

// Pauses every other thread. No heap, loader or CRT locks may be taken while one of these is
// active, since a paused thread could be holding them.
class PausedThreads {
public:
    explicit PausedThreads(State& s) : s_(s) {}
    PausedThreads(const PausedThreads&) = delete;
    ~PausedThreads() {
        for (std::size_t i = 0; i < count_; ++i) {
            ResumeThread(s_.threads[i]);
            CloseHandle(s_.threads[i]);
        }
    }

    // Threads stopped partway through the patch bytes of a `leaving` target continue in its trampoline.
    Status pause(std::span<Record* const> leaving) {
        if (!s_.next_thread) return fail(Error::ThreadControlFailed);
        constexpr ACCESS_MASK kAccess =
            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION;
        constexpr LONG kNoMoreEntries = static_cast<LONG>(0x8000001A);

        // New threads join the end of the list, so one pass also catches those started meanwhile.
        HANDLE previous = nullptr;
        bool kept = true;
        for (;;) {
            HANDLE thread = nullptr;
            const LONG status = s_.next_thread(GetCurrentProcess(), previous, kAccess, 0, 0, &thread);
            if (!kept) CloseHandle(previous);
            if (status == kNoMoreEntries) return {};
            if (status < 0) return fail(Error::ThreadControlFailed);
            previous = thread;
            kept = false;

            if (GetThreadId(thread) == GetCurrentThreadId()) continue;
            if (count_ == std::size(s_.threads)) {
                CloseHandle(thread);
                return fail(Error::ThreadControlFailed);
            }
            if (SuspendThread(thread) == static_cast<DWORD>(-1)) continue;  // already exiting
            s_.threads[count_++] = thread;
            kept = true;

            // Also needed because SuspendThread returns before the thread has really stopped.
            CONTEXT context{};
            context.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(thread, &context)) return fail(Error::ThreadControlFailed);
#ifdef _WIN64
            auto& ip = context.Rip;
#else
            auto& ip = context.Eip;
#endif
            for (const Record* r : leaving) {
                const std::uintptr_t offset = ip - address(r->target);
                if (offset == 0 || offset >= kPatch || !r->moved_to[offset]) continue;
                ip = address(r->slot + r->moved_to[offset]);
                if (!SetThreadContext(thread, &context)) return fail(Error::ThreadControlFailed);
                break;
            }
        }
    }

private:
    State& s_;
    std::size_t count_ = 0;
};

bool make_jump(const Record& r, u8 (&jump)[kPatch]) {
    jump[0] = 0xE9;
    return put_rel32(jump + 1, address(r.target + kPatch), address(r.slot + kRelay));
}

// The part of set_enabled that runs while the other threads are paused.
Status patch_paused(State& s, std::span<Record*> records, bool on) {
    PausedThreads threads(s);
    if (auto paused = threads.pause(on ? records : std::span<Record*>{}); !paused) return paused;
    u8 jump[kPatch];
    for (Record* r : records) {  // check everything before changing anything
        if (!make_jump(*r, jump)) return fail(Error::OutOfRange);
        if (std::memcmp(r->target, on ? r->original : jump, kPatch) != 0) return fail(Error::TargetModified);
    }
    for (Record* r : records) {
        make_jump(*r, jump);
        std::memcpy(r->target, on ? jump : r->original, kPatch);
        FlushInstructionCache(GetCurrentProcess(), r->target, kPatch);
        r->enabled = on;
    }
    return {};
}

// Switches all of `records` together, or none of them. Reorders the span.
Status set_enabled(State& s, std::span<Record*> records, bool on) {
    std::ranges::sort(records);
    const auto repeated = std::ranges::unique(records);
    records = records.first(records.size() - repeated.size());
    const auto unchanged = std::ranges::remove(records, on, &Record::enabled);
    records = records.first(records.size() - unchanged.size());
    if (records.empty()) return {};

    Status result;
    std::size_t writable = 0;
    for (Record* r : records) {
        if (!VirtualProtect(r->target, kPatch, PAGE_EXECUTE_READWRITE, &r->protection)) {
            result = fail(Error::ProtectFailed);
            break;
        }
        ++writable;
    }
    // With CET shadow stacks on, Windows refuses to move a thread out of the patch bytes. It only
    // spends an instant there, so let it run on and try again.
    for (int attempts = 200; writable == records.size() && attempts > 0; --attempts) {
        result = patch_paused(s, records, on);
        if (result || result.error() != Error::ThreadControlFailed) break;
        SwitchToThread();
    }
    // Backwards, because hooks sharing a page each saved what the one before had set.
    while (writable > 0) {
        Record* r = records[--writable];
        VirtualProtect(r->target, kPatch, r->protection, &r->protection);
    }
    return result;
}

// Switches all of `links` together, or none of them. Reorders the span. Threads are only paused if
// some target gets its first enabled link or loses its last one.
Status switch_links(State& s, std::span<Link*> links, bool on) {
    std::ranges::sort(links);
    const auto repeated = std::ranges::unique(links);
    links = links.first(links.size() - repeated.size());
    const auto unchanged = std::ranges::remove(links, on, &Link::enabled);
    links = links.first(links.size() - unchanged.size());

    std::vector<Record*> touched, patching;
    for (Link* link : links) {
        link->enabled = on;
        touched.push_back(link->record);
    }
    std::ranges::sort(touched);
    const auto same = std::ranges::unique(touched);
    touched.erase(same.begin(), same.end());
    for (Record* r : touched)
        if (r->enabled != std::ranges::any_of(r->links, &Link::enabled)) patching.push_back(r);

    // A new jump must find its chain ready. Chains already in use change only once nothing can fail.
    bool linked = true;
    if (on)
        for (Record* r : patching) linked &= relink(*r);
    Status result = linked ? set_enabled(s, patching, on) : fail(Error::ProtectFailed);
    if (!result) {
        for (Link* link : links) link->enabled = !on;
        if (on)
            for (Record* r : patching) relink(*r);
        return result;
    }
    for (Record* r : patching) {
        if (on) s.patched.push_back(r);
        else std::erase(s.patched, r);
    }
    // A lone hook that was just turned off keeps its pointer, which makes toggling it much cheaper.
    for (Record* r : touched)
        if (r->enabled || r->links.size() > 1) linked &= relink(*r);
    if (!linked) return fail(Error::ProtectFailed);
    return {};
}

}  // namespace

// ---- InlineHook ------------------------------------------------------------------------------

std::expected<InlineHook, Error> InlineHook::create(void* target, void* detour) {
    if (!detour || target == detour) return fail(Error::InvalidArgument);
    return build(target, detour, nullptr);
}

std::expected<InlineHook, Error> InlineHook::create_mid(void* address, MidCallback callback) {
    if (!callback) return fail(Error::InvalidArgument);
    return build(address, nullptr, callback);
}

// `callback` is set for mid-function hooks, `detour` for all others.
std::expected<InlineHook, Error> InlineHook::build(void* target_, void* detour, MidCallback callback) {
    auto* target = static_cast<u8*>(target_);
    if (!target) return fail(Error::InvalidArgument);
    const std::size_t readable = accessible(target, kReadExecute);
    if (!readable) return fail(Error::NotExecutable);

    State& s = state();
    std::scoped_lock guard(s.lock);
    if (overlaps_live_hook(s, target, 1)) return fail(Error::AlreadyHooked);
    if (auto safe = check_target(s, target, readable, callback != nullptr); !safe) return fail(safe.error());

    // Same code as last time: its trampoline is still right, so repeat hooks use no memory.
    Record* r = nullptr;
    if (const auto found = s.records.find(target); found != s.records.end()) {
        r = found->second;
        if (!r->live && (r->stolen > readable || std::memcmp(r->original, target, r->stolen) != 0)) r = nullptr;
    }
    if (!r) {
        Block* block = find_block(s, target, 1);
        if (!block) return fail(Error::OutOfMemory);
        Record made;
        made.target = target;
        made.slot = block->base + block->used * kSlot;
        u8 image[kSlot];
        if (auto built = build_slot(made, readable, image); !built) return fail(built.error());
        if (overlaps_live_hook(s, target, made.stolen)) return fail(Error::AlreadyHooked);
        if (!write_slot(made.slot, image, sizeof image)) return fail(Error::ProtectFailed);
        r = s.records[target] = new Record(made);
        ++block->used;
    } else if (overlaps_live_hook(s, target, r->stolen)) {
        return fail(Error::AlreadyHooked);
    }

    const auto link = add_link(s, *r, detour, callback);
    if (!link) return fail(link.error());
    InlineHook hook;
    hook.link_ = *link;
    return hook;
}

InlineHook::~InlineHook() {
    if (!link_) return;
    State& s = state();
    std::scoped_lock guard(s.lock);
    Record& r = *link_->record;
    if (!switch_links(s, {&link_, 1}, false)) {
        // Someone patched over us and may still jump here. relink makes such calls pass straight through.
        link_->enabled = false;
        r.enabled = false;
        std::erase(s.patched, &r);
    }
    link_->in_use = false;
    relink(r);
    r.live = std::ranges::any_of(r.links, &Link::in_use);
}

Status InlineHook::set_all(std::span<InlineHook* const> hooks, bool on) {
    std::vector<Link*> links;
    for (const InlineHook* hook : hooks) {
        if (!hook->link_) return fail(Error::InvalidArgument);
        links.push_back(hook->link_);
    }
    State& s = state();
    std::scoped_lock guard(s.lock);
    return switch_links(s, links, on);
}

bool InlineHook::enabled() const {
    if (!link_) return false;
    std::scoped_lock guard(state().lock);
    return link_->enabled;
}

void* InlineHook::original() const { return link_ ? link_->original : nullptr; }

// ---- SlotHook --------------------------------------------------------------------------------

std::expected<SlotHook, Error> SlotHook::create(void** slot, void* detour) {
    if (!detour || accessible(slot, kRead) < sizeof(void*)) return fail(Error::InvalidArgument);
    SlotHook hook;
    hook.original_ = *slot;
    if (hook.original_ == detour) return fail(Error::InvalidArgument);
    if (!accessible(hook.original_, kReadExecute)) return fail(Error::NotExecutable);
    hook.slot_ = slot;
    hook.detour_ = detour;
    return hook;
}

std::expected<SlotHook, Error> SlotHook::create_vtable(void* object, std::size_t index, void* detour) {
    if (accessible(object, kRead) < sizeof(void*)) return fail(Error::InvalidArgument);
    void** table = *static_cast<void***>(object);
    {
        State& s = state();
        std::scoped_lock guard(s.lock);
        if (const auto own = s.copies.find(table); own != s.copies.end()) table = own->second->original;
    }
    return create(table + index, detour);
}

std::expected<SlotHook, Error> SlotHook::create_object(void* object_, std::size_t index, void* detour) {
    auto* const object = static_cast<void**>(object_);
    if (accessible(object, kWrite) < sizeof(void*)) return fail(Error::InvalidArgument);
    State& s = state();
    std::scoped_lock guard(s.lock);
    void* const current = *object;
    auto* original = static_cast<void**>(current);
    VTableCopy* copy = nullptr;
    if (const auto own = s.copies.find(current); own != s.copies.end()) {
        if (own->second->object == object) copy = own->second;
        original = own->second->original;  // or the object was copied from a hooked one, bytes and all
    }

    std::unique_ptr<VTableCopy> fresh;
    if (!copy) {
        // The size is not stored anywhere, but every entry is a function and what follows is not.
        // Without type info another vtable may follow directly. Copying that too does no harm.
        constexpr std::size_t kMost = 4096;
        const std::size_t limit = std::min(kMost, accessible(original, kRead) / sizeof(void*));
        std::vector<void*> memory{accessible(original - 1, kRead) >= sizeof(void*) ? original[-1] : nullptr};
        while (memory.size() <= limit && accessible(original[memory.size() - 1], kReadExecute))
            memory.push_back(original[memory.size() - 1]);

        auto& free = s.free_copies[object];
        const auto same = std::ranges::find(free, memory, &VTableCopy::memory);
        if (same != free.end()) {
            fresh.reset(*same);
            free.erase(same);
        } else {
            fresh = std::make_unique<VTableCopy>();
            fresh->memory = std::move(memory);
        }
        fresh->object = object;
        fresh->original = original;
        copy = fresh.get();
    }

    // Until a hook on it is enabled, the copy behaves exactly like the original.
    auto hook = index < copy->memory.size() - 1 ? create(copy->table() + index, detour) : fail(Error::NotExecutable);
    if (hook && fresh && InterlockedCompareExchangePointer(object, copy->table(), current) != current)
        hook = fail(Error::TargetModified);
    if (!hook) {
        if (fresh) s.free_copies[object].push_back(fresh.release());
        return hook;
    }
    if (fresh) s.copies[copy->table()] = fresh.release();
    ++copy->hooks;
    hook->copy_ = copy;
    return hook;
}

static void forget_slot(State& s, void** slot, void* detour) {
    std::erase_if(s.slots, [&](const HookInfo& hook) { return hook.target == slot && hook.detour == detour; });
}

SlotHook::~SlotHook() {
    State& s = state();
    if (enabled_ && !set(false)) {  // a newer hook is on top and calls the detour as its original
        std::scoped_lock guard(s.lock);
        forget_slot(s, slot_, detour_);
    }
    if (!copy_) return;  // create_object drops these with the lock held
    std::scoped_lock guard(s.lock);
    if (--copy_->hooks > 0) return;
    // If the object is gone, its memory no longer holds our table and is left alone.
    if (accessible(copy_->object, kWrite) >= sizeof(void*))
        InterlockedCompareExchangePointer(copy_->object, copy_->original, copy_->table());
    s.copies.erase(copy_->table());
    s.free_copies[copy_->object].push_back(copy_);
}

std::expected<SlotHook, Error> SlotHook::create_iat(void* module, const char* function, void* detour) {
    const auto* nt = image_headers(module);
    if (!nt || !function) return fail(Error::InvalidArgument);
    auto* base = static_cast<u8*>(module);
    const auto imports = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!imports.VirtualAddress) return fail(Error::ImportNotFound);

    void** found = nullptr;
    for (auto* dll = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + imports.VirtualAddress); dll->Name; ++dll) {
        if (!dll->OriginalFirstThunk) continue;  // no names left once loaded
        const auto* name = reinterpret_cast<IMAGE_THUNK_DATA*>(base + dll->OriginalFirstThunk);
        auto** slot = reinterpret_cast<void**>(base + dll->FirstThunk);
        for (; name->u1.AddressOfData; ++name, ++slot) {
            if (IMAGE_SNAP_BY_ORDINAL(name->u1.Ordinal)) continue;
            const auto* import = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + name->u1.AddressOfData);
            if (std::strcmp(import->Name, function) != 0) continue;
            if (found) return fail(Error::ImportAmbiguous);
            found = slot;
        }
    }
    if (!found) return fail(Error::ImportNotFound);
    return create(found, detour);
}

Status SlotHook::set(bool on) {
    if (!slot_) return fail(Error::InvalidArgument);
    std::scoped_lock guard(state().lock);  // also keeps page protection changes from overlapping
    if (enabled_ == on) return {};
    if (on && copy_ && (accessible(copy_->object, kRead) < sizeof(void*) || *copy_->object != copy_->table()))
        return fail(Error::TargetModified);  // the object is gone, or got another vtable

    // Keep execute rights if the pointer shares its page with code.
    const DWORD writable = accessible(slot_, kReadExecute) ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
    DWORD old;
    if (!VirtualProtect(slot_, sizeof(void*), writable, &old)) return fail(Error::ProtectFailed);
    void* const from = on ? original_ : detour_;
    void* const to = on ? detour_ : original_;
    const bool swapped = InterlockedCompareExchangePointer(slot_, to, from) == from;
    VirtualProtect(slot_, sizeof(void*), old, &old);
    if (!swapped) return fail(Error::TargetModified);
    enabled_ = on;
    if (on) state().slots.push_back({HookInfo::Kind::Pointer, slot_, detour_});
    else forget_slot(state(), slot_, detour_);
    return {};
}

// ---- Breakpoint hooks ------------------------------------------------------------------------

namespace {

bool is_ours(std::uintptr_t at) {
    for (const auto* b = g_breakpoints.load(); b; b = b->older)
        if (address(b->code.target) == at) return true;
    return false;
}

// The parts of Dr7 for breakpoint `i`: its two enable bits, and its kind and size (0 is "execute").
constexpr DWORD kDebugRegisters = 0x10;  // CONTEXT_DEBUG_REGISTERS without the CPU type
constexpr std::uintptr_t enable_bits(int i) { return std::uintptr_t{3} << 2 * i; }
constexpr std::uintptr_t kind_bits(int i) { return std::uintptr_t{15} << (16 + 4 * i); }

bool read_breakpoints(HANDLE thread, CONTEXT& context) {
    context = {};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    return GetThreadContext(thread, &context);
}

// Whether breakpoint `i` was set by someone else, such as a debugger.
bool is_foreign(const CONTEXT& context, int i) {
    return (context.Dr7 & enable_bits(i)) && ((context.Dr7 & kind_bits(i)) || !is_ours((&context.Dr0)[i]));
}

// Makes a suspended thread's breakpoints, or the current one's, match g_armed.
bool arm_thread(HANDLE thread) {
    CONTEXT context;
    if (!read_breakpoints(thread, context)) return false;
    bool changed = false;
    for (int i = 0; i < kBreakpoints; ++i) {
        const std::uintptr_t wanted = address(g_armed[i].load());
        const bool on = context.Dr7 & enable_bits(i);
        if (is_foreign(context, i) || on == (wanted != 0) && (!on || (&context.Dr0)[i] == wanted)) continue;
        context.Dr7 &= ~(enable_bits(i) | kind_bits(i));
        if (wanted) {
            (&context.Dr0)[i] = wanted;
            context.Dr7 |= std::uintptr_t{1} << 2 * i;
        }
        changed = true;
    }
    return !changed || SetThreadContext(thread, &context);
}

// Calls `visit` for the current thread and every other one, each suspended meanwhile.
// `visit` may not take locks, since the suspended thread could be holding them.
template <class Visit>
Status visit_threads(const State& s, Visit visit) {
    if (!s.next_thread || !visit(GetCurrentThread())) return fail(Error::ThreadControlFailed);
    constexpr ACCESS_MASK kAccess = SYNCHRONIZE | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                    THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION;
    constexpr LONG kNoMoreEntries = static_cast<LONG>(0x8000001A);
    HANDLE previous = nullptr;
    for (;;) {
        HANDLE thread = nullptr;
        const LONG status = s.next_thread(GetCurrentProcess(), previous, kAccess, 0, 0, &thread);
        if (previous) CloseHandle(previous);
        if (status == kNoMoreEntries) return {};
        if (status < 0) return fail(Error::ThreadControlFailed);
        previous = thread;
        if (GetThreadId(thread) == GetCurrentThreadId()) continue;
        if (SuspendThread(thread) == static_cast<DWORD>(-1)) continue;  // already exiting
        const bool visited = visit(thread);
        ResumeThread(thread);
        // A thread that is exiting refuses too, but is gone soon after.
        if (!visited && WaitForSingleObject(thread, 100) != WAIT_OBJECT_0) {
            CloseHandle(thread);
            return fail(Error::ThreadControlFailed);
        }
    }
}

// Runs in the thread that reached a breakpoint, before the instruction there. Takes no locks.
LONG CALLBACK on_exception(EXCEPTION_POINTERS* exception) {
    if (exception->ExceptionRecord->ExceptionCode != static_cast<DWORD>(EXCEPTION_SINGLE_STEP)) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT& context = *exception->ContextRecord;
#ifdef _WIN64
    auto& ip = context.Rip;
#else
    auto& ip = context.Eip;
#endif
    const BreakpointRecord* disabled = nullptr;
    void* detour = nullptr;
    for (const auto* b = g_breakpoints.load(); b && !detour; b = b->older) {
        if (address(b->code.target) != ip) continue;
        detour = b->detour.load();
        disabled = b;
    }
    if (!disabled) return EXCEPTION_CONTINUE_SEARCH;
    if (detour) {
        ip = address(detour);
    } else {  // turned off just as we got here, so carry on past the breakpoint
#ifdef _WIN64
        context.EFlags |= 0x10000;  // resume flag: skip breakpoints for one instruction
#else
        ip = address(disabled->code.slot + kCode);  // Windows may drop that flag here
#endif
    }
    // Leave the breakpoints alone: they may have been changed since this copy was made.
    context.ContextFlags &= ~kDebugRegisters;
    return EXCEPTION_CONTINUE_EXECUTION;
}

std::uintptr_t g_thread_start;  // where the first registers of every thread point

// Windows starts a new thread by loading a CONTEXT from its stack once the callbacks below are done.
// That would clear the breakpoints, so take the debug registers out of it.
void keep_breakpoints() {
    ULONG_PTR low, high;
    GetCurrentThreadStackLimits(&low, &high);
    constexpr std::uintptr_t kStep = alignof(CONTEXT);
    for (std::uintptr_t at = (address(_AddressOfReturnAddress()) + kStep - 1) & ~(kStep - 1); at + sizeof(CONTEXT) <= high; at += kStep) {
        auto& context = *reinterpret_cast<CONTEXT*>(at);
#ifdef _WIN64
        const auto ip = context.Rip;
#else
        const auto ip = context.Eip;
#endif
        if (ip != g_thread_start || (context.ContextFlags & CONTEXT_CONTROL) != CONTEXT_CONTROL) continue;
        context.ContextFlags &= ~kDebugRegisters;
        return;
    }
}

// Threads start without breakpoints. Windows calls this in each new one before its own code runs.
void NTAPI on_thread(void*, DWORD reason, void* process_exiting) {
    if (reason == DLL_PROCESS_ATTACH) g_thread_start = address(system_function<void*>(L"ntdll.dll", "RtlUserThreadStart"));
    if (reason == DLL_PROCESS_DETACH && !process_exiting) {  // the DLL we are part of is unloading
        if (void* handler = g_handler.exchange(nullptr)) RemoveVectoredExceptionHandler(handler);
    }
    if (reason != DLL_THREAD_ATTACH) return;
    keep_breakpoints();  // even if there are none yet, as a hook may be enabled before the thread is ready
    if (std::ranges::none_of(g_armed, [](const auto& at) { return at.load() != nullptr; })) return;
    // Again if a hook changed meanwhile, since we may just have undone its visit to this thread.
    std::uint32_t version;
    do {
        version = g_armed_version;
        arm_thread(GetCurrentThread());
    } while (version != g_armed_version);
}

// Safe even if some thread cannot be reached: the handler makes it carry on normally.
void disarm(const State& s, BreakpointRecord& b) {
    b.detour = nullptr;
    g_armed[b.index] = nullptr;
    ++g_armed_version;
    b.index = -1;
    static_cast<void>(visit_threads(s, arm_thread));
}

}  // namespace

// Registers on_thread as a TLS callback, and keeps the linker from dropping it.
#pragma section(".CRT$XLN", long, read)
extern "C" __declspec(allocate(".CRT$XLN")) const PIMAGE_TLS_CALLBACK native_on_thread = on_thread;
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:native_on_thread")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_native_on_thread")
#endif

std::expected<Breakpoint, Error> Breakpoint::create(void* target_, void* detour) {
    auto* target = static_cast<u8*>(target_);
    if (!target || !detour || target == detour) return fail(Error::InvalidArgument);
    const std::size_t readable = accessible(target, kReadExecute);
    if (!readable) return fail(Error::NotExecutable);
    if (shadow_stack_on()) {  // Windows then ends the process if the handler continues in generated code
        MEMORY_BASIC_INFORMATION info{};
        if (!VirtualQuery(detour, &info, sizeof info) || info.Type != MEM_IMAGE) return fail(Error::Unsupported);
    }

    State& s = state();
    std::scoped_lock guard(s.lock);
    if (const auto found = s.records.find(target); found != s.records.end() && found->second->live)
        return fail(Error::AlreadyHooked);
    BreakpointRecord* b = g_breakpoints;
    while (b && (b->code.target != target || b->in_use || b->code.stolen > readable ||
                 std::memcmp(b->code.original, target, b->code.stolen) != 0))
        b = b->older;
    if (!b) {
        Block* block = find_block(s, target, 1);
        if (!block) return fail(Error::OutOfMemory);
        // Skipping as much as a jump would cover keeps late calls to `original` safe if the function is
        // patched after this hook is released. If that much cannot be moved, nor can it be patched.
        u8 image[kSlot];
        Record code;
        Status built;
        for (const std::size_t need : {kPatch, std::size_t{1}}) {
            code = {};
            code.target = target;
            code.slot = block->base + block->used * kSlot;
            built = build_slot(code, readable, image, need);
            if (built) break;
        }
        if (!built) return fail(built.error());
        if (overlaps_live_hook(s, target, code.stolen)) return fail(Error::AlreadyHooked);
        if (!write_slot(code.slot, image, sizeof image)) return fail(Error::ProtectFailed);
        ++block->used;
        b = new BreakpointRecord;
        b->code = code;
        b->older = g_breakpoints;
        g_breakpoints = b;
    } else if (overlaps_live_hook(s, target, b->code.stolen)) {
        return fail(Error::AlreadyHooked);
    }
    b->in_use = true;
    Breakpoint hook;
    hook.record_ = b;
    hook.detour_ = detour;
    return hook;
}

Breakpoint::~Breakpoint() {
    if (!record_) return;
    State& s = state();
    std::scoped_lock guard(s.lock);
    if (record_->index >= 0) disarm(s, *record_);
    record_->in_use = false;
}

Status Breakpoint::set(bool on) {
    if (!record_) return fail(Error::InvalidArgument);
    State& s = state();
    std::scoped_lock guard(s.lock);
    BreakpointRecord& b = *record_;
    if ((b.index >= 0) == on) return {};
    if (!on) {
        disarm(s, b);
        return {};
    }
    if (std::memcmp(b.code.target, b.code.original, b.code.stolen) != 0) return fail(Error::TargetModified);
    if (!g_handler) g_handler = AddVectoredExceptionHandler(1, on_exception);
    if (!g_handler) return fail(Error::OutOfMemory);

    bool taken[kBreakpoints];
    for (int i = 0; i < kBreakpoints; ++i) taken[i] = g_armed[i].load() != nullptr;
    const auto look = visit_threads(s, [&](HANDLE thread) {
        CONTEXT context;
        if (!read_breakpoints(thread, context)) return false;
        for (int i = 0; i < kBreakpoints; ++i) taken[i] |= is_foreign(context, i);
        return true;
    });
    if (!look) return look;
    const int index = static_cast<int>(std::ranges::find(taken, false) - taken);
    if (index == kBreakpoints) return fail(Error::NoBreakpointLeft);

    b.index = index;
    b.detour = detour_;
    g_armed[index] = b.code.target;
    ++g_armed_version;
    auto armed = visit_threads(s, arm_thread);
    if (!armed) disarm(s, b);
    return armed;
}

bool Breakpoint::enabled() const {
    if (!record_) return false;
    std::scoped_lock guard(state().lock);
    return record_->index >= 0;
}

void* Breakpoint::original() const { return record_ ? record_->code.slot + kCode : nullptr; }

// ---- Hooks by name ---------------------------------------------------------------------------

std::expected<void*, Error> find_export(const char* dll, const char* function) {
    if (!dll || !function) return fail(Error::InvalidArgument);
    const HMODULE module = GetModuleHandleA(dll);
    if (!module) return fail(Error::ModuleNotLoaded);
    void* found = reinterpret_cast<void*>(GetProcAddress(module, function));
    if (!found) return fail(Error::ExportNotFound);
    return found;
}

struct Watch {
    std::mutex lock;
    std::wstring dll;
    std::string function;
    void* detour = nullptr;
    void** original = nullptr;
    void* cookie = nullptr;
    void* base = nullptr;  // of the DLL while it is loaded
    bool closed = false;
    InlineHook hook;
    Status status = fail(Error::ModuleNotLoaded);

    // Both need `lock` held.
    void loaded(void* module, void* target) {
        base = module;
        if (!target) {
            status = fail(Error::ExportNotFound);
            return;
        }
        auto made = InlineHook::create(target, detour);
        if (!made) {
            status = fail(made.error());
            return;
        }
        hook = std::move(*made);
        *original = hook.original();  // before the detour can run
        status = hook.set(true);
    }
    void unloaded() {
        { InlineHook old = std::move(hook); }
        base = nullptr;
        status = fail(Error::ModuleNotLoaded);
    }
};

namespace {

// GetProcAddress for a DLL that is still being loaded, when the loader must not be called.
// shortcut: forwarded exports are not followed, add that if a DLL that loads late needs it.
void* export_of(void* module, const char* function) {
    auto* base = static_cast<u8*>(module);
    const auto entry = image_headers(module)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!entry.VirtualAddress) return nullptr;
    const auto* table = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + entry.VirtualAddress);
    const auto* names = reinterpret_cast<DWORD*>(base + table->AddressOfNames);
    const auto* ordinals = reinterpret_cast<WORD*>(base + table->AddressOfNameOrdinals);
    const auto* functions = reinterpret_cast<DWORD*>(base + table->AddressOfFunctions);
    for (DWORD i = 0; i < table->NumberOfNames; ++i) {
        if (std::strcmp(reinterpret_cast<const char*>(base + names[i]), function) != 0) continue;
        const DWORD rva = functions[ordinals[i]];
        return rva - entry.VirtualAddress < entry.Size ? nullptr : base + rva;
    }
    return nullptr;
}

// Runs with the loader lock held: before a DLL's startup code, and before its memory goes away.
void CALLBACK on_module_change(ULONG reason, const LoadNotice* notice, void* context) {
    constexpr ULONG kLoaded = 1;
    Watch& w = *static_cast<Watch*>(context);
    std::scoped_lock guard(w.lock);
    if (w.closed) return;
    if (reason != kLoaded) {
        if (w.base == notice->base) w.unloaded();
        return;
    }
    const UNICODE_STRING& name = *notice->base_name;
    if (!w.base && CompareStringOrdinal(name.Buffer, name.Length / sizeof(wchar_t), w.dll.c_str(),
                                        static_cast<int>(w.dll.size()), TRUE) == CSTR_EQUAL)
        w.loaded(notice->base, export_of(notice->base, w.function.c_str()));
}

}  // namespace

Status LoadWatch::start(const char* dll, const char* function, void* detour, void** original) {
    if (watch_ || !dll || !function || !detour) return fail(Error::InvalidArgument);
    std::string name = dll;
    if (name.empty() || name.find_first_of("\\/") != std::string::npos) return fail(Error::InvalidArgument);
    if (name.find('.') == std::string::npos) name += ".dll";  // as GetModuleHandle does

    auto watch = std::make_unique<Watch>();
    wchar_t wide[MAX_PATH];
    if (!MultiByteToWideChar(CP_ACP, 0, name.c_str(), -1, wide, MAX_PATH)) return fail(Error::InvalidArgument);
    watch->dll = wide;
    watch->function = function;
    watch->detour = detour;
    watch->original = original;

    // Watch first and look second, so a DLL that loads in between is not missed.
    State& s = state();
    if (!s.watch_loads || !s.unwatch_loads || s.watch_loads(0, on_module_change, watch.get(), &watch->cookie) < 0)
        return fail(Error::Unsupported);
    watch_ = watch.release();

    HMODULE module = nullptr;  // the reference keeps it loaded while we hook it
    if (!GetModuleHandleExW(0, wide, &module)) return {};
    void* const target = reinterpret_cast<void*>(GetProcAddress(module, function));
    Status result;
    {
        std::scoped_lock guard(watch_->lock);
        if (!watch_->base) watch_->loaded(module, target);
        result = watch_->status;
    }
    FreeLibrary(module);  // outside the lock, since it can run on_module_change
    if (!result) stop();
    return result;
}

void LoadWatch::stop() {
    if (!watch_) return;
    {
        // Holding the lock stalls an unload at on_module_change, so the DLL stays while we unhook.
        std::scoped_lock guard(watch_->lock);
        watch_->unloaded();
        watch_->closed = true;
    }
    state().unwatch_loads(watch_->cookie);  // waits for a running on_module_change, so not under the lock
    delete std::exchange(watch_, nullptr);
}

Status LoadWatch::status() const {
    if (!watch_) return fail(Error::InvalidArgument);
    std::scoped_lock guard(watch_->lock);
    return watch_->status;
}

// ---- Pattern scanning ------------------------------------------------------------------------

namespace {

struct ScanPattern {
    std::vector<u8> bytes;  // 0 where the mask is 0
    std::vector<u8> mask;   // 0xFF for a fixed byte, 0 for a wildcard
};

// Empty if the text is malformed or has no fixed byte.
ScanPattern parse_pattern(std::string_view text) {
    auto digit = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    ScanPattern pattern;
    for (std::size_t at = text.find_first_not_of(' '); at < text.size(); at = text.find_first_not_of(' ', at)) {
        const std::string_view token = text.substr(at, text.find(' ', at) - at);
        at += token.size();
        if (token == "?" || token == "??") {
            pattern.bytes.push_back(0);
            pattern.mask.push_back(0);
        } else if (token.size() == 2 && digit(token[0]) >= 0 && digit(token[1]) >= 0) {
            pattern.bytes.push_back(static_cast<u8>(digit(token[0]) * 16 + digit(token[1])));
            pattern.mask.push_back(0xFF);
        } else {
            return {};
        }
    }
    if (std::ranges::count(pattern.mask, 0xFF) == 0) return {};
    return pattern;
}

bool matches(const u8* p, const ScanPattern& pattern) {
    for (std::size_t i = 0; i < pattern.bytes.size(); ++i)
        if ((p[i] & pattern.mask[i]) != pattern.bytes[i]) return false;
    return true;
}

// First match that lies entirely inside [at, end), or null.
const u8* scan(const u8* at, const u8* end, const ScanPattern& pattern) {
    const auto size = static_cast<std::ptrdiff_t>(pattern.bytes.size());
    if (end - at < size) return nullptr;
    const u8* const last = end - size;
    const u8* const bytes = pattern.bytes.data();
    const u8* const mask = pattern.mask.data();

    // Test 16 starting points at once on the first and last fixed bytes, then check survivors fully.
    std::ptrdiff_t first = 0, second = size - 1;
    while (!mask[first]) ++first;
    while (!mask[second]) --second;
    const __m128i first_byte = _mm_set1_epi8(static_cast<char>(bytes[first]));
    const __m128i second_byte = _mm_set1_epi8(static_cast<char>(bytes[second]));
    for (; last - at >= 15; at += 16) {
        const __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(at + first));
        const __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(at + second));
        auto hits = static_cast<unsigned>(
            _mm_movemask_epi8(_mm_and_si128(_mm_cmpeq_epi8(a, first_byte), _mm_cmpeq_epi8(b, second_byte))));
        for (; hits; hits &= hits - 1)
            if (const u8* p = at + std::countr_zero(hits); matches(p, pattern)) return p;
    }
    for (; at <= last; ++at)
        if (matches(at, pattern)) return at;
    return nullptr;
}

// The readable parts of a module's executable sections.
std::vector<std::span<const u8>> code_ranges(const IMAGE_NT_HEADERS* nt, const void* module) {
    std::vector<std::span<const u8>> ranges;
    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if (!(section->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const u8* at = static_cast<const u8*>(module) + section->VirtualAddress;
        const u8* const section_end = at + section->Misc.VirtualSize;
        while (at < section_end) {
            // Join neighbouring regions, so a match may cross them.
            const u8* end = at;
            while (end < section_end) {
                const std::size_t readable = accessible(end, kRead);
                if (!readable) break;
                end += std::min<std::size_t>(readable, section_end - end);
            }
            if (end > at) ranges.emplace_back(at, end);
            // Only an unreadable page can have stopped us early, so continue on the next one.
            at = reinterpret_cast<const u8*>((address(end) & ~std::uintptr_t{0xFFF}) + 0x1000);
        }
    }
    return ranges;
}

struct Search {
    ScanPattern pattern;
    std::expected<void*, Error> result = fail(Error::PatternNotFound);
    std::size_t key_at = 0;       // offset of the byte pair it is looked up by
    Search* same_key = nullptr;

    bool finished() const { return !result && result.error() != Error::PatternNotFound; }
    void found(const u8* match) {
        if (result) result = fail(Error::PatternAmbiguous);
        else result = const_cast<u8*>(match);
    }
};

void search_one(Search& search, std::span<const std::span<const u8>> ranges) {
    for (const auto range : ranges) {
        const u8* const end = range.data() + range.size();
        for (const u8* at = range.data(); const u8* match = scan(at, end, search.pattern); at = match + 1) {
            search.found(match);
            if (search.finished()) return;
        }
    }
}

std::uint16_t pair_at(const u8* p) {
    std::uint16_t pair;
    std::memcpy(&pair, p, sizeof pair);
    return pair;
}

// One pass for all of `searches`: looks up each pair of bytes in a table of pairs that patterns
// contain. Patterns without two neighbouring fixed bytes are searched for on their own.
void search_together(std::span<Search> searches, std::span<const std::span<const u8>> ranges) {
    // Sample the code, to look each pattern up by its rarest pair.
    std::vector<std::uint32_t> common(0x10000);
    for (const auto range : ranges)
        for (std::size_t block = 0; block < range.size(); block += 0x8000)
            for (std::size_t i = block; i + 1 < std::min(block + 0x800, range.size()); ++i) ++common[pair_at(&range[i])];

    std::vector<Search*> by_pair(0x10000);
    std::vector<u8> wanted(0x10000 / 8);  // one bit per pair, small enough to stay in the L1 cache
    for (Search& search : searches) {
        const auto& [bytes, mask] = search.pattern;
        bool usable = false;
        for (std::size_t i = 0; i + 1 < bytes.size(); ++i) {
            if (!mask[i] || !mask[i + 1]) continue;
            if (!usable || common[pair_at(&bytes[i])] < common[pair_at(&bytes[search.key_at])]) search.key_at = i;
            usable = true;
        }
        if (!usable) {
            search_one(search, ranges);
            continue;
        }
        const std::uint16_t pair = pair_at(&bytes[search.key_at]);
        search.same_key = std::exchange(by_pair[pair], &search);
        wanted[pair / 8] |= 1 << pair % 8;
    }

    for (const auto range : ranges) {
        const u8* const begin = range.data();
        const u8* const bits = wanted.data();
        const std::size_t last = range.size() - 1;
        for (std::size_t at = 0; at < last; ++at) {
            const std::uint16_t pair = pair_at(begin + at);
            if (!(bits[pair / 8] >> pair % 8 & 1)) continue;
            for (Search* search = by_pair[pair]; search; search = search->same_key) {
                if (search->finished() || at < search->key_at) continue;
                const std::size_t start = at - search->key_at;
                if (range.size() - start < search->pattern.bytes.size()) continue;
                if (matches(begin + start, search->pattern)) search->found(begin + start);
            }
        }
    }
}

}  // namespace

}  // namespace detail

// Goes through a real `ret`, which keeps shadow stacks and return prediction right.
void Registers::return_now(unsigned argument_bytes) {
    if constexpr (detail::kX64) argument_bytes = 0;  // x64 callers always clean up
    if (argument_bytes > 252 || argument_bytes % 4) std::terminate();
    jump_to = detail::state().returns + argument_bytes / 4 * 3;
}

std::expected<void*, Error> find_pattern(void* module, std::string_view text) {
    using namespace detail;
    const auto* nt = image_headers(module);
    Search search{parse_pattern(text)};
    if (!nt || search.pattern.bytes.empty()) return fail(Error::InvalidArgument);
    search_one(search, code_ranges(nt, module));
    return search.result;
}

std::expected<PatternInfo, Error> validate_pattern(std::string_view text, std::size_t minimum_fixed_bytes) {
    using namespace detail;
    const ScanPattern parsed = parse_pattern(text);
    if (parsed.bytes.empty()) return fail(Error::InvalidArgument);

    const std::size_t fixed = std::ranges::count(parsed.mask, static_cast<u8>(0xFF));
    if (fixed < minimum_fixed_bytes) return fail(Error::PatternTooWeak);
    return PatternInfo{parsed.bytes.size(), fixed, parsed.bytes.size() - fixed};
}

std::expected<void*, Error> find_pattern_checked(void* module, std::string_view text,
                                                std::size_t minimum_fixed_bytes) {
    auto valid = validate_pattern(text, minimum_fixed_bytes);
    if (!valid) return std::unexpected(valid.error());
    return find_pattern(module, text);
}

std::expected<Pattern, Error> Pattern::compile(std::string_view text,
                                               std::size_t minimum_fixed_bytes) {
    auto valid = validate_pattern(text, minimum_fixed_bytes);
    if (!valid) return std::unexpected(valid.error());
    return Pattern(std::string(text), *valid);
}

std::expected<void*, Error> Pattern::scan(void* module) const {
    return find_pattern_checked(module, text_, info_.fixed_byte_count);
}

std::vector<std::expected<void*, Error>> find_patterns(void* module, std::span<const std::string_view> patterns) {
    using namespace detail;
    std::vector<std::expected<void*, Error>> results(patterns.size(), fail(Error::InvalidArgument));
    const auto* nt = image_headers(module);
    if (!nt) return results;

    std::vector<Search> searches;
    std::vector<std::size_t> indices;
    for (std::size_t i = 0; i < patterns.size(); ++i) {
        Search search{parse_pattern(patterns[i])};
        if (search.pattern.bytes.empty()) continue;
        searches.push_back(std::move(search));
        indices.push_back(i);
    }
    const auto ranges = code_ranges(nt, module);
    constexpr std::size_t kWorthwhile = 24;  // measured: for fewer, separate SIMD scans are faster
    if (searches.size() < kWorthwhile)
        for (Search& search : searches) search_one(search, ranges);
    else
        search_together(searches, ranges);
    for (std::size_t i = 0; i < searches.size(); ++i) results[indices[i]] = searches[i].result;
    return results;
}

std::expected<void*, Error> follow(void* match, std::size_t offset) {
    using namespace detail;
    const u8* const at = static_cast<const u8*>(match) + offset;
    const std::size_t readable = match ? accessible(at, kRead) : 0;
    if (!readable) return fail(Error::InvalidArgument);
    const Insn in = decode(at, readable, kX64);
    if (!in.length) return fail(Error::UnknownInstruction);

    std::uintptr_t to = 0;
    if (in.rel_size && !in.opsize) to = address(at + in.length) + read_rel(at + in.length, in.rel_size);
    else if (in.rip_offset && !in.addrsize) to = address(at + in.length) + read_rel(at + in.rip_offset + 4, 4);
    else if (in.abs_offset) std::memcpy(&to, at + in.abs_offset, sizeof to);
    void* const target = reinterpret_cast<void*>(to);
    if (!accessible(target, kRead)) return fail(Error::NoReference);
    return target;
}

std::vector<HookInfo> active_hooks() {
    using namespace detail;
    State& s = state();
    std::scoped_lock guard(s.lock);
    std::vector<HookInfo> hooks;
    for (const Record* r : s.patched)
        for (auto link = r->links.rbegin(); link != r->links.rend(); ++link) {
            if (!(*link)->enabled) continue;
            if (const u8* stub = (*link)->stub)
                hooks.push_back({HookInfo::Kind::Mid, r->target, reinterpret_cast<void*>(reinterpret_cast<const StubData*>(stub)->callback)});
            else
                hooks.push_back({HookInfo::Kind::Function, r->target, (*link)->detour});
        }
    for (const auto* b = g_breakpoints.load(); b; b = b->older)
        if (b->index >= 0) hooks.push_back({HookInfo::Kind::Breakpoint, b->code.target, b->detour});
    hooks.insert(hooks.end(), s.slots.rbegin(), s.slots.rend());
    return hooks;
}

const char* to_string(HookInfo::Kind kind) noexcept {
    switch (kind) {
    case HookInfo::Kind::Function: return "function hook";
    case HookInfo::Kind::Mid: return "mid-function hook";
    case HookInfo::Kind::Pointer: return "pointer hook";
    case HookInfo::Kind::Breakpoint: return "breakpoint hook";
    }
    return "unknown hook";
}

const char* to_string(Error error) noexcept {
    switch (error) {
    case Error::InvalidArgument: return "invalid argument";
    case Error::NotExecutable: return "target is not readable, executable memory";
    case Error::AlreadyHooked: return "target overlaps another hook";
    case Error::UnknownInstruction: return "unknown instruction at the start of the target";
    case Error::FunctionTooShort: return "target is too short for a 5-byte jump";
    case Error::UnsafeBranch: return "code branches or returns into the bytes to overwrite";
    case Error::CannotRelocate: return "an instruction at the start of the target cannot be moved";
    case Error::OutOfRange: return "a relocated address is out of 32-bit range";
    case Error::OutOfMemory: return "no free memory near the target";
    case Error::ProtectFailed: return "could not change page protection";
    case Error::ThreadControlFailed: return "could not pause the other threads";
    case Error::TargetModified: return "something else modified the target";
    case Error::ImportNotFound: return "the module does not import that function by name";
    case Error::ImportAmbiguous: return "the module imports that name more than once";
    case Error::NotInstructionStart: return "address is inside an instruction";
    case Error::Unsupported: return "this CPU, OS or process does not support that hook";
    case Error::PatternNotFound: return "no code matches the pattern";
    case Error::PatternAmbiguous: return "more than one place matches the pattern";
    case Error::PatternTooWeak: return "the pattern contains too few fixed bytes";
    case Error::ModuleNotLoaded: return "the DLL is not loaded";
    case Error::ExportNotFound: return "the DLL does not export that function";
    case Error::NoReference: return "the instruction does not refer to a readable address";
    case Error::NoBreakpointLeft: return "all of the CPU's breakpoints are in use";
    }
    return "unknown error";
}

}  // namespace native
