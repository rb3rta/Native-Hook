#include "decoder.hpp"

#include <algorithm>

namespace native::detail {
namespace {

// One character per opcode, 16 per row.
//   -  no operands          m  ModRM                r  ModRM, always registers
//   b  imm8                 B  ModRM + imm8         w  imm16
//   z  imm16/32             Z  ModRM + imm16/32     v  imm16/32/64
//   j  rel8                 J  rel16/32             e  imm16 + imm8 (enter)
//   o  memory offset        f  far pointer          6/7  group 3 (F6/F7)
//   D  ModRM + imm32        x  invalid, or handled before the lookup
constexpr char kOneByte[] =
    "mmmmbz--mmmmbz-x"  // 00
    "mmmmbz--mmmmbz--"  // 10
    "mmmmbz--mmmmbz--"  // 20
    "mmmmbz--mmmmbz--"  // 30
    "----------------"  // 40
    "----------------"  // 50
    "--mmxxxxzZbB----"  // 60
    "jjjjjjjjjjjjjjjj"  // 70
    "BZBBmmmmmmmmmmmm"  // 80
    "----------f-----"  // 90
    "oooo----bz------"  // A0
    "bbbbbbbbvvvvvvvv"  // B0
    "BBw-mmBZe-w--b--"  // C0
    "mmmmbb--mmmmmmmm"  // D0
    "jjjjbbbbJJfj----"  // E0
    "x-xx--67------mm"; // F0

constexpr char kTwoByte[] =
    "mmmmx-----x-xm-B"  // 00
    "mmmmmmmmmmmmmmmm"  // 10
    "rrrrxxxxmmmmmmmm"  // 20
    "------x-xxxxxxxx"  // 30
    "mmmmmmmmmmmmmmmm"  // 40
    "mmmmmmmmmmmmmmmm"  // 50
    "mmmmmmmmmmmmmmmm"  // 60
    "BBBBmmm-mmxxmmmm"  // 70
    "JJJJJJJJJJJJJJJJ"  // 80
    "mmmmmmmmmmmmmmmm"  // 90
    "---mBmxx---mBmmm"  // A0
    "mmmmmmmmmmBmmmmm"  // B0
    "mmBmBBBm--------"  // C0
    "mmmmmmmmmmmmmmmm"  // D0
    "mmmmmmmmmmmmmmmm"  // E0
    "mmmmmmmmmmmmmmmm"; // F0

static_assert(sizeof(kOneByte) == 257 && sizeof(kTwoByte) == 257);

bool invalid_in_x64(std::uint8_t op) {
    switch (op) {
    case 0x06: case 0x07: case 0x0E: case 0x16: case 0x17: case 0x1E: case 0x1F:
    case 0x27: case 0x2F: case 0x37: case 0x3F: case 0x60: case 0x61: case 0x82:
    case 0x9A: case 0xCE: case 0xD4: case 0xD5: case 0xD6: case 0xEA:
        return true;
    }
    return false;
}

enum class Map { One, Two, ThreeA, Three8, Vector };

}  // namespace

Insn decode(const std::uint8_t* code, std::size_t size, bool x64) noexcept {
    const std::size_t limit = std::min<std::size_t>(size, 15);
    std::size_t pos = 0;
    bool truncated = false;
    auto next = [&]() -> std::uint8_t {
        if (pos < limit) return code[pos++];
        truncated = true;
        return 0;
    };
    auto peek = [&]() -> std::uint8_t { return pos < limit ? code[pos] : 0; };

    Insn in;
    std::uint8_t op = 0, rex = 0;
    bool repne = false;
    for (;;) {
        op = next();
        if (x64 && (op & 0xF0) == 0x40) {
            rex = op;
            continue;
        }
        const bool prefix = op == 0x66 || op == 0x67 || op == 0x26 || op == 0x2E || op == 0x36 ||
                            op == 0x3E || op == 0x64 || op == 0x65 || op == 0xF0 || op == 0xF2 ||
                            op == 0xF3;
        if (!prefix) break;
        in.opsize |= op == 0x66;
        in.addrsize |= op == 0x67;
        repne |= op == 0xF2;
        rex = 0;  // REX only counts directly before the opcode
    }

    Map map = Map::One;
    char form = 'x';
    if (op == 0x0F) {
        op = next();
        if (op == 0x38) {
            op = next();
            map = Map::Three8;
            form = 'm';
        } else if (op == 0x3A) {
            op = next();
            map = Map::ThreeA;
            form = 'B';
        } else {
            map = Map::Two;
            form = kTwoByte[op];
        }
    } else {
        // In 32-bit code these bytes are also LES, LDS and BOUND, which need a memory operand.
        const bool vex = (op == 0xC4 || op == 0xC5) && (x64 || peek() >= 0xC0);
        const bool evex = op == 0x62 && (x64 || peek() >= 0xC0);
        const bool xop = op == 0x8F && (peek() & 0x1F) >= 8;
        if (vex || evex || xop) {
            int vector_map = 1;
            if (op == 0xC5) {
                next();
            } else {
                vector_map = next() & (evex ? 0x07 : 0x1F);
                next();
                if (evex) next();
            }
            op = next();
            map = Map::Vector;
            if (vector_map == 1 && !xop)
                form = kTwoByte[op] == 'B' || (vex && op == 0x77) ? kTwoByte[op] : 'm';
            else if (vector_map == 2 || (evex && (vector_map == 5 || vector_map == 6)) ||
                     (xop && vector_map == 9))
                form = 'm';
            else if (vector_map == 3 || (xop && vector_map == 8))
                form = 'B';
            else if (xop && vector_map == 10)
                form = 'D';
        } else if (!(x64 && invalid_in_x64(op))) {
            form = kOneByte[op];
        }
    }
    if (truncated || form == 'x') return {};
    in.opcode = op;

    const bool wide = rex & 8;
    const std::size_t imm_z = in.opsize && !wide ? 2 : 4;

    std::uint8_t modrm = 0;
    switch (form) {
    case 'r':
        next();
        break;
    case 'm': case 'B': case 'Z': case 'D': case '6': case '7': {
        modrm = next();
        const int mod = modrm >> 6, rm = modrm & 7;
        if (mod == 3) break;
        std::size_t disp = 0;
        if (!x64 && in.addrsize) {
            disp = mod == 1 ? 1 : mod == 2 || rm == 6 ? 2 : 0;
        } else {
            const int base = rm == 4 ? next() & 7 : rm;
            disp = mod == 1 ? 1 : mod == 2 || base == 5 ? 4 : 0;
            if (x64 && mod == 0 && rm == 5) in.rip_offset = static_cast<std::uint8_t>(pos);
            if (!x64 && mod == 0 && base == 5) in.abs_offset = static_cast<std::uint8_t>(pos);
        }
        pos += disp;
        break;
    }
    }

    const int reg = (modrm >> 3) & 7;
    std::size_t imm = 0;
    switch (form) {
    case 'b': case 'B': imm = 1; break;
    case 'w': imm = 2; break;
    case 'e': imm = 3; break;
    case 'D': imm = 4; break;
    case 'z': case 'Z': imm = imm_z; break;
    case 'v': imm = wide ? 8 : imm_z; break;
    case 'j': imm = in.rel_size = 1; break;
    case 'J': imm = in.rel_size = !x64 && in.opsize ? 2 : 4; break;
    case 'o': imm = (x64 ? 8 : 4) >> (in.addrsize ? 1 : 0); break;
    case 'f': imm = in.opsize ? 4 : 6; break;
    case '6': imm = reg < 2 ? 1 : 0; break;
    case '7': imm = reg < 2 ? imm_z : 0; break;
    }
    if (map == Map::Two && op == 0x78 && (in.opsize || repne)) imm = 2;  // SSE4a extrq/insertq

    const std::size_t imm_at = pos;
    const bool holds_address = form == 'o' || (map == Map::One && (form == 'v' || op == 0x68));
    if (holds_address && imm == (x64 ? 8u : 4u)) in.abs_offset = static_cast<std::uint8_t>(pos);
    pos += imm;
    if (truncated || pos > limit) return {};
    in.length = static_cast<std::uint8_t>(pos);

    if (map == Map::Two) {
        if (form == 'J') in.flow = Flow::Cond;
        if (op == 0x0B) in.flow = Flow::Stop;
    } else if (map == Map::One) {
        if (op >= 0x70 && op <= 0x7F) in.flow = Flow::Cond;
        else if (op >= 0xE0 && op <= 0xE3) in.flow = Flow::Fixed;
        else if (op == 0xE8 || op == 0x9A || (op == 0xFF && (reg == 2 || reg == 3))) in.flow = Flow::Call;
        else if (op == 0xE9 || op == 0xEB) in.flow = Flow::Jump;
        else if (op == 0xC2 || op == 0xC3 || op == 0xCA || op == 0xCB || op == 0xCC || op == 0xCF ||
                 op == 0xEA || (op == 0xFF && (reg == 4 || reg == 5)) ||
                 (op == 0xCD && code[imm_at] == 0x29))  // int 29h is __fastfail
            in.flow = Flow::Stop;
        else if (op == 0xC7 && modrm == 0xF8) {  // xbegin
            in.flow = Flow::Fixed;
            in.rel_size = static_cast<std::uint8_t>(imm);
        }
    }
    return in;
}

}  // namespace native::detail
