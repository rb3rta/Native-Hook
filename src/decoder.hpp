#pragma once
#include <cstddef>
#include <cstdint>

namespace native::detail {

enum class Flow : std::uint8_t {
    None,
    Jump,   // unconditional, relative
    Cond,   // conditional, relative
    Call,   // relative or indirect
    Stop,   // ret, indirect jmp, int3, ud2: execution does not fall through
    Fixed,  // relative, but has no rel32 form we can move (loop, jcxz, xbegin)
};

struct Insn {
    std::uint8_t length = 0;      // 0 means the bytes could not be decoded
    std::uint8_t opcode = 0;      // last opcode byte
    std::uint8_t rel_size = 0;    // size of the branch offset, always the instruction's last bytes
    std::uint8_t rip_offset = 0;  // where the RIP-relative disp32 sits, 0 if there is none
    std::uint8_t abs_offset = 0;  // where a full address sits (memory operand, or mov/push of one), 0 if none
    bool opsize = false;          // has a 66 prefix
    bool addrsize = false;        // has a 67 prefix
    Flow flow = Flow::None;
};

// Reads at most `size` bytes. The mode is a parameter so one build can test both.
Insn decode(const std::uint8_t* code, std::size_t size, bool x64) noexcept;

}  // namespace native::detail
