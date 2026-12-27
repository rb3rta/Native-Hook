#include <native/native.hpp>

#include <cstdio>
#include <string_view>

int main(int argc, char** argv) {
    const std::string_view pattern = argc > 1
        ? std::string_view(argv[1])
        : std::string_view("48 8B ?? ?? 89 5C 24");

    const auto compiled = native::Pattern::compile(pattern, 4);
    if (!compiled) {
        std::printf("invalid pattern: %s\n", native::to_string(compiled.error()));
        return 1;
    }

    std::printf("pattern: %.*s\n"
                "bytes: %zu, fixed: %zu, wildcards: %zu\n",
                static_cast<int>(pattern.size()), pattern.data(),
                compiled->info().byte_count, compiled->info().fixed_byte_count, compiled->info().wildcard_count);
    return 0;
}
