# Native Hook

> A Windows x86/x64 C++23 hooking and instrumentation library for debugging, testing, and offline modding of software you own or control.

[![Build](https://github.com/rb3rta/Native-Hook/actions/workflows/build.yml/badge.svg)](https://github.com/rb3rta/Native-Hook/actions/workflows/build.yml)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-blue.svg)](https://en.cppreference.com/w/cpp/23)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6.svg)](https://learn.microsoft.com/windows/)


Inline, mid-function, VTable, IAT and hardware breakpoint hooking for Windows, x86 and x64. C++23, no dependencies.

## Add it to your project

You need Windows 10 1803 or newer and Visual Studio 2022 17.8 or newer (or its Build Tools) with the
"Desktop development with C++" workload.

**With CMake**, put this in your `CMakeLists.txt`:

```cmake
cmake_minimum_required(VERSION 3.24)
project(my_app LANGUAGES CXX)

include(FetchContent)
FetchContent_Declare(native
    GIT_REPOSITORY https://github.com/rb3rta/Native-Hook.git
    GIT_TAG main)
FetchContent_MakeAvailable(native)

add_executable(my_app main.cpp)
target_link_libraries(my_app PRIVATE native)
```

Then build it, with `-A Win32` instead for x86:

```
cmake -S . -B build -A x64
cmake --build build --config Release
```

**With a Visual Studio project**, no CMake needed:

1. Download this repository and add `src/hook.cpp` and `src/decoder.cpp` to your project.
2. Add the `include` folder under C/C++ > General > Additional Include Directories.
3. Set C/C++ > Language > C++ Language Standard to `/std:c++latest`.

## Your first hook

```cpp
#include <native/native.hpp>
#include <windows.h>
#include <cstdio>

native::Hook<decltype(&MessageBoxW)> g_box;

int WINAPI my_box(HWND window, LPCWSTR text, LPCWSTR title, UINT type) {
    return g_box.original(window, L"hooked", title, type);
}

int main() {
    auto hook = native::prepare(&MessageBoxW, my_box);
    if (!hook) return puts(native::to_string(hook.error()));
    g_box = std::move(*hook);           // store it first, so my_box can use g_box.original
    if (!g_box.enable()) return 1;
    MessageBoxW(nullptr, L"hi", L"title", MB_OK);
}                                       // unhooks when g_box is destroyed
```

The pattern is the same for every kind of hook: **prepare** it, check for an error, **store** it, then
**enable** it. The detour needs the same signature and calling convention as the function it replaces.

| You want to hook | Use |
|---|---|
| A function you have the address of | `native::prepare` |
| A function a DLL exports | `native::prepare_export`, or `native::LoadHook` if the DLL loads later |
| A spot in the middle of a function | `native::prepare_mid` |
| A virtual method, for all objects or for one | `native::prepare_vtable`, `native::prepare_object` |
| Calls one module makes to an imported function | `native::prepare_iat` |
| A function whose code must not change | `native::prepare_breakpoint` |

`native::hook()` does `prepare()` and `enable()` in one step, for detours that don't need `original`.

## Logging and crash diagnostics

Logging is opt-in and callback-based, so the library does not allocate or write files behind your back:

```cpp
#include <native/diagnostics.hpp>

void log(native::LogLevel level, std::string_view message) noexcept {
    // Forward to your own logger, debugger, or test harness.
}

native::set_log_callback(log);
native::log(native::LogLevel::info, "hook installed");
```

The crash callback reports first-chance Windows exceptions and always returns control to the normal
exception chain. It is intended for diagnostics, not for swallowing or hiding crashes:

```cpp
void crash(const native::CrashInfo& info) noexcept {
    // Capture info.code and info.address in your own crash-reporting system.
}

native::install_crash_handler(crash);
// ...
native::uninstall_crash_handler();
```

Both features are optional and remain inactive until explicitly enabled.

## Public API map

| Need | Recommended API | Behavior |
|---|---|---|
| Inline detour | `make_inline_hook` | Creates and enables a typed trampoline hook |
| Safe staged setup | `prepare` | Creates a disabled hook so `original` is ready before activation |
| Mid-function callback | `prepare_mid` | Exposes registers and controlled continuation |
| VTable/IAT interception | `prepare_vtable`, `prepare_object`, `prepare_iat` | Swaps function pointers instead of patching code |
| DLL export interception | `prepare_export` | Resolves an already-loaded export |
| Reload-aware DLL hook | `LoadHook::install` | Follows a DLL through load, unload, and reload |
| Group lifecycle | `make_group` | Enables a non-owning group with rollback |
| Reusable signatures | `Pattern::compile` | Validates once, then scans repeatedly |
| Diagnostics | `set_log_callback`, `install_crash_handler` | Opt-in callbacks with no default logging |

All hook objects use the same basic lifecycle: prepare or create, check the `std::expected`, store the object,
then enable it. Destruction removes the hook. `HookGroup` does not own its members, so the individual hooks
must outlive the group.

## Recommended API

The original `prepare_*` functions remain available. For new code, the following helpers provide
clearer intent:

```cpp
auto hook = native::make_inline_hook(target, detour);
if (!hook) {
    puts(native::to_string(hook.error()));
    return;
}

auto group = native::make_group(first_hook, second_hook);
if (auto enabled = group.enable(); !enabled) {
    puts(native::to_string(enabled.error()));
}
```

`HookGroup` is non-owning. It rolls back hooks it enabled when one member fails, and it supports the
same `enable()`/`disable()` lifecycle as individual hooks.

## Stronger pattern validation

`find_pattern` retains its original behavior. For safer versioned signatures, validate the pattern
before scanning and require a minimum number of fixed bytes:

```cpp
auto pattern = native::Pattern::compile("48 8B ?? ?? 89 5C 24", 4);
if (!pattern) {
    puts(native::to_string(pattern.error()));
    return;
}

auto checked = pattern->scan(module);
if (!checked) {
    puts(native::to_string(checked.error()));
}
```

`validate_pattern` reports the total byte count, fixed-byte count, and wildcard count without touching
process memory. `Pattern::compile` stores a validated signature for reuse across scans. This helps
reject malformed or overly generic signatures early.

## API design notes

- Hooks are move-only and disable themselves during destruction.
- `original` is typed as the same function pointer as the target.
- `std::expected` is used for recoverable setup and lifecycle errors.
- `HookGroup` provides rollback when enabling a set of hooks.
- `api_version` is exposed for consumers that need a compatibility check.
- The older `prepare_*`, `hook`, `enable_all`, and `disable_all` APIs remain supported.

## Hooks by name

```cpp
// A DLL that is already loaded
auto box = native::prepare_export<decltype(&MessageBoxW)>("user32.dll", "MessageBoxW", my_box);

// A DLL that may load later, unload, and load again
native::LoadHook<int(__cdecl*)(int)> g_update;
auto installed = g_update.install("plugin.dll", "Update", my_update);   // g_update.original works as usual
```

A `LoadHook` is in place before the DLL's own startup code runs. `status()` says whether it is hooked,
still waiting (`ModuleNotLoaded`), or failed when the DLL loaded. It cannot be moved, so make it a
global or a class member. In a DLL that loads later, a forwarded export gives `ExportNotFound`: name
the DLL it forwards to instead.

## Many hooks at once

Pausing the other threads is the slow part of hooking, so switch groups of hooks together:

```cpp
native::enable_all(g_box, g_open, g_close);   // any mix of hook types
native::disable_all(hooks);                   // or a container of hooks
```

Each call normally pauses the other threads once (CET shadow stacks can make it retry). If any hook in the call fails, none of them are changed.
Call `disable_all` before destroying a group, otherwise each hook unhooks itself separately.

## Several hooks on one function

Just hook it again. The newest hook runs first, and its `original` calls the next older one. They can
be turned off or removed in any order, and mid-function hooks can share the address too. Threads are
only paused for the first hook on a function and the last one to go.

## Mid-function hooks

Run a callback just before any instruction, and read or change the registers there:

```cpp
native::MidHook g_damage;
auto damage = native::prepare_mid(address, [](native::Registers& r) {
    r.rax /= 2;                 // r.eax on x86
    r.xmm[0].f32[0] = 1.0f;
});
```

The callback can also change what runs next:

```cpp
r.jump_to = r.next_instruction;   // skip the hooked instruction
r.jump_to = other_address;        // continue somewhere else
r.rax = 0; r.return_now();        // return from the function, for hooks on its first instruction
```

On x86, `return_now` needs the size of the stack arguments for functions that remove them, such as
`r.return_now(16)` for a `__stdcall` function with four `int` parameters. It cannot set a `float` or
`double` result on x86. `jump_to` must be the start of an instruction, and not one that a different
hook has overwritten.

All general, flag and vector registers are saved and restored. The stack pointer is read-only.
`address` must be the start of an instruction, and the callback must not throw.

## Finding functions by pattern

```cpp
auto address = native::find_pattern(GetModuleHandleW(L"game.dll"), "48 8B ?? ?? 89 5C 24");
if (!address) puts(native::to_string(address.error()));
```

`?` or `??` matches any byte. Only the module's code is searched, and the pattern must match exactly
one place: otherwise you get `PatternNotFound` or `PatternAmbiguous`. Search before hooking, because
a hook changes the first 5 bytes of its target.

Often the match is not the function itself but code that uses it. `follow` gives you what the
instruction there refers to: where a `call` or jump goes, or the address of a global variable.

```cpp
// 48 8B CB        mov rcx, rbx
// E8 ?? ?? ?? ??  call the_function_we_want    <- 3 bytes into the match
auto match = native::find_pattern(module, "48 8B CB E8 ?? ?? ?? ?? 84 C0 74");
auto function = match ? native::follow(*match, 3) : match;
```

The offset must be where an instruction starts. For a call through a pointer, such as `call [address]`,
you get the address of the pointer: read it to get the function.

To look for many patterns, `find_patterns` goes over the code once and returns a result for each:

```cpp
const std::string_view patterns[] = {"48 8B ?? ?? 89 5C 24", "E8 ?? ?? ?? ?? 84 C0 74"};
auto results = native::find_patterns(module, patterns);
```

## VTable and IAT hooks

These swap a pointer instead of patching code, so they are cheap to turn on and pause nothing.

```cpp
// Entry 8 of a COM object's vtable. Affects every object that shares the vtable.
native::PointerHook<HRESULT(STDMETHODCALLTYPE*)(IDXGISwapChain*, UINT, UINT)> g_present;
auto present = native::prepare_vtable(swap_chain, 8, my_present);

// The same entry, for this one object only.
auto mine = native::prepare_object(swap_chain, 8, my_present);

// Calls that one module makes to a function it imports.
native::PointerHook<decltype(&CreateFileW)> g_create;
auto create = native::prepare_iat<decltype(&CreateFileW)>(GetModuleHandleW(L"plugin.dll"), "CreateFileW", my_create);
```

Store and `enable()` them like inline hooks. On x86, ordinary C++ methods (not COM ones) need a
detour of the form `R __fastcall f(T* self, void* unused, Args...)`.

## Breakpoint hooks

```cpp
auto hook = native::prepare_breakpoint(&check, my_check);   // a native::BreakpointHook
```

These use the CPU's hardware breakpoints and change no code, so they also work on functions that are
too short to patch. They cover all threads, including ones that start later. There are only 4, and
each call costs an exception (microseconds, not nanoseconds), so use them for functions that are not
called often. Store and `enable()` them like inline hooks.

## What is hooked right now

```cpp
for (const native::HookInfo& hook : native::active_hooks())
    printf("%s at %p goes to %p\n", native::to_string(hook.kind), hook.target, hook.detour);
```

This lists every enabled hook this copy of the library has made, for finding out what is in place
when something goes wrong. Hooks on the same function are listed in the order they run.

## Install with CMake

Build and install the library and its CMake package:

```powershell
cmake -S . -B build/x64 -A x64
cmake --build build/x64 --config Release
cmake --install build/x64 --config Release --prefix install
```

Consumers can then use:

```cmake
find_package(NativeHook CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE NativeHook::native)
```

To build the included Windows example, add `-DNATIVE_BUILD_EXAMPLES=ON` during configuration.

## Build and test

```
cmake -S . -B build/x64 -A x64
cmake --build build/x64 --config Release
ctest --test-dir build/x64 -C Release --output-on-failure
```

Use `-A Win32` for x86. On Windows systems with CET shadow stacks enabled, the synthetic relocation test is skipped because dynamically emitted test code cannot safely exercise that path under CET; the supported hook paths remain covered.

To compare the instruction decoder with `dumpbin`:

```
dumpbin /disasm C:\Windows\System32\ntdll.dll | build\x64\Release\decoder_check.exe x64
```

## Limits

- Two hooks can share an address, but not overlap at slightly different ones: that returns
  `AlreadyHooked`.
- Functions it can see are unsafe to patch return an error and are left untouched. Jumps back into
  the patched bytes through a jump table are not detected.
- C++ exceptions pass through hooked functions normally, with two exceptions on x64. The instructions
  moved to make room (5 bytes or slightly more) have no unwind info, so a crash in one of them, such
  as a null read, cannot be caught with `__try`. And in processes with CET shadow stacks on,
  exceptions cannot pass through a `call` that was moved.
- Mid-function hooks cannot see where a `catch` block resumes. Don't hook the 4 bytes before that point.
- Mid-function hooks refuse addresses inside an instruction, and spots that other code jumps into. On
  x86, and on x64 code without unwind info, that relies on finding the function's start by the
  `int3` padding most Windows compilers put before it.
- Mid-function callbacks save the full vector state, so they cost much more per call than other hooks.
- Trampolines (64 bytes each) are kept until the process exits, because a thread may still be in one.
  Hooking the same function again reuses its trampoline.
- VTable and IAT hooks on the same pointer can be stacked, but must be removed newest first. Removing
  an older one returns `TargetModified`; don't destroy it while a newer hook still calls it.
- Release a `prepare_object` hook before its object is destroyed. An object with its own hooks does not
  see class-wide hooks added or removed later, until its own are gone.
- IAT hooks miss imports by ordinal, delay-loaded imports, and calls through `GetProcAddress`.
- Optimized code can load an import's address once and reuse it, for example across a loop. A function
  already past that load keeps calling the old address until it runs again. Use an inline hook to
  catch every call.
- `enable_all` and `disable_all` only take inline and mid-function hooks.
- Hooking many different objects with `prepare_object` uses a little memory for each address, which is
  kept until the process exits.
- A breakpoint hook cannot share a function with an inline or mid-function hook. An attached debugger
  may stop at breakpoint hooks, and uses up some of the 4 breakpoints if it sets its own.
- In a DLL that calls `DisableThreadLibraryCalls`, breakpoint hooks miss threads that start later.
  Release them before that DLL unloads. Covering new threads relies on how Windows starts them, which
  is not documented: the `breakpoint` test shows whether it still works on a new Windows version.
- With CET shadow stacks on, the detour of a breakpoint hook must be compiled code in an EXE or DLL.
- Before unloading a DLL that contains a detour, make sure no thread is still running that detour.
- Avoid hooking the functions the library itself uses while threads are paused: `GetThreadContext`,
  `SetThreadContext`, `SuspendThread`, `ResumeThread`, `CloseHandle`, `FlushInstructionCache`.


## Project scope

Native Hook is intended for software you own or are authorized to test, including application debugging, QA instrumentation, accessibility experiments, and offline modding. It does not provide process injection, anti-cheat bypass, stealth, or online multiplayer functionality.

## License

Native Hook is released under the [MIT License](LICENSE). Imported code is documented in [NOTICE.md](NOTICE.md);
confirm the upstream rights and attribution before redistributing binaries.
