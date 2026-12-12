// File adapter for the upstream SMOL-V codec.
#include "smolv.h"
#include <fstream>
#include <iostream>
#include <iterator>
#include <string_view>

int main(int argc, char** argv)
{
    if (argc != 4) {
        std::cerr << "Usage: smolv_codec encode|decode input output\n";
        return 1;
    }
    std::ifstream in(argv[2], std::ios::binary);
    if (!in) return 1;
    smolv::ByteArray input{std::istreambuf_iterator<char>(in), {}};
    smolv::ByteArray output;
    const std::string_view action = argv[1];
    if (action == "encode") {
        if (!smolv::Encode(input.data(), input.size(), output)) return 2;
    } else if (action == "decode") {
        const auto size = smolv::GetDecodedBufferSize(input.data(), input.size());
        if (size == 0 || size > (64u << 20)) return 2;
        output.resize(size);
        if (!smolv::Decode(input.data(), input.size(), output.data(), output.size())) return 2;
    } else {
        return 1;
    }
    std::ofstream out(argv[3], std::ios::binary);
    return out.write(reinterpret_cast<const char*>(output.data()), output.size()) ? 0 : 1;
}
