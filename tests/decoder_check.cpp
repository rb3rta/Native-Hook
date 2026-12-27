// Compares our decoder with dumpbin. Usage: dumpbin /disasm file.dll | decoder_check x86|x64
#include "decoder.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool is_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'); }

// Reads "48 8B C4 " style bytes starting at `at` and leaves `at` after them.
std::vector<unsigned char> read_bytes(const std::string& line, std::size_t& at) {
    std::vector<unsigned char> bytes;
    while (at + 1 < line.size() && is_hex(line[at]) && is_hex(line[at + 1]) &&
           (at + 2 == line.size() || line[at + 2] == ' ')) {
        bytes.push_back(static_cast<unsigned char>(std::stoi(line.substr(at, 2), nullptr, 16)));
        at = std::min(at + 3, line.size());
    }
    return bytes;
}

struct Item {
    unsigned long long address = 0;
    std::vector<unsigned char> bytes;
    std::string text;
};

long long total = 0, unknown_to_dumpbin = 0, bad = 0, branches = 0, rip = 0, absolute_operands = 0;

void check(const Item& item, bool x64) {
    if (item.bytes.empty()) return;
    // dumpbin still knows the 386 test registers (tr0-tr7). Current CPUs fault on them, so we refuse them.
    const bool test_register = item.bytes.size() > 1 && item.bytes[0] == 0x0F && (item.bytes[1] & 0xFC) == 0x24;
    if (item.text.find("??") != std::string::npos || item.text.empty() || test_register) {
        ++unknown_to_dumpbin;
        return;
    }
    ++total;
    unsigned char code[32];
    std::memset(code, 0xCC, sizeof code);
    std::memcpy(code, item.bytes.data(), std::min<std::size_t>(item.bytes.size(), 16));
    const auto in = native::detail::decode(code, 15, x64);
    bool ok = in.length == item.bytes.size();

    auto operand_address = [&](std::size_t end, std::size_t size) {
        long long offset = 0;
        if (size == 1) offset = static_cast<signed char>(code[end - 1]);
        if (size == 4) { int v; std::memcpy(&v, code + end - 4, 4); offset = v; }
        const unsigned long long to = item.address + in.length + offset;
        return x64 ? to : to & 0xFFFFFFFF;
    };
    const std::size_t digits = x64 ? 16 : 8;
    const auto operand = item.text.find_last_of(' ') + 1;
    const std::string last = item.text.substr(operand);
    const bool branch = item.text[0] == 'j' || item.text.starts_with("call") || item.text.starts_with("loop");
    if (ok && branch && last.size() == digits && last.find_first_not_of("0123456789ABCDEF") == std::string::npos) {
        ++branches;
        // dumpbin cuts the target to 16 bits after a 66 prefix, CPUs disagree. The engine refuses to move those.
        ok = in.opsize || (in.rel_size && operand_address(in.length, in.rel_size) == std::stoull(last, nullptr, 16));
    }
    if (const auto open = item.text.find('['); ok && x64 && open != std::string::npos &&
        item.text.size() > open + 18 && item.text.compare(open + 17, 2, "h]") == 0) {
        const std::string inside = item.text.substr(open + 1, 16);
        if (inside.find_first_not_of("0123456789ABCDEF") == std::string::npos) {
            // Absolute operands such as gs:[60h] are sign-extended 32-bit values, or moffs (A0-A3).
            const auto value = static_cast<long long>(std::stoull(inside, nullptr, 16));
            const bool absolute = value == static_cast<int>(value) || (in.opcode >= 0xA0 && in.opcode <= 0xA3);
            if (absolute && !in.rip_offset) return;
            ++rip;
            ok = in.rip_offset && operand_address(in.rip_offset + 4, 4) == std::stoull(inside, nullptr, 16);
        }
    }
    if (const auto open = item.text.find('['); ok && !x64 && !in.addrsize && open != std::string::npos &&
        item.text.size() > open + 10 && item.text.compare(open + 9, 2, "h]") == 0) {
        const std::string inside = item.text.substr(open + 1, 8);
        if (inside.find_first_not_of("0123456789ABCDEF") == std::string::npos) {
            ++absolute_operands;
            unsigned value = 0;
            std::memcpy(&value, code + in.abs_offset, 4);
            ok = in.abs_offset && value == std::stoul(inside, nullptr, 16);
        }
    }
    if (!ok && ++bad <= 40) {
        std::printf("%llX ours=%d theirs=%zu ", item.address, in.length, item.bytes.size());
        for (unsigned char b : item.bytes) std::printf(" %02X", b);
        std::printf("  %s\n", item.text.c_str());
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const bool x64 = std::strcmp(argv[1], "x64") == 0;
    std::ios::sync_with_stdio(false);
    Item item;
    for (std::string line; std::getline(std::cin, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        std::size_t at = line.find_first_not_of(' ');
        if (at == std::string::npos) continue;
        const std::size_t colon = line.find(": ");
        if (at == 2 && colon != std::string::npos && line.find_first_not_of("0123456789ABCDEF", 2) == colon) {
            check(item, x64);
            item = {};
            item.address = std::stoull(line.substr(2, colon - 2), nullptr, 16);
            at = colon + 2;
            item.bytes = read_bytes(line, at);
            at = line.find_first_not_of(' ', at);
            if (at != std::string::npos) item.text = line.substr(at);
        } else if (at > 8) {  // long instructions wrap their bytes onto the next line
            const auto more = read_bytes(line, at);
            item.bytes.insert(item.bytes.end(), more.begin(), more.end());
        }
    }
    check(item, x64);
    std::printf("%lld instructions, %lld mismatches (%lld branch targets, %lld RIP and %lld absolute addresses checked, %lld skipped)\n",
                total, bad, branches, rip, absolute_operands, unknown_to_dumpbin);
    return total == 0 || bad != 0;
}
