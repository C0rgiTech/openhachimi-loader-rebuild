// Build-time packer for RCDATA_101 (libloader.dll -> rcdata_101.bin)
// Format: 16-byte magic + 8-byte FNV-1a-64 + stream-XOR encrypted PE

#include "hachimi/crypto.hpp"
#include <cstdio>
#include <fstream>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "Usage: pack_rcdata101 <input.dll> <output.bin>\n");
        return 2;
    }
    std::ifstream ifs(argv[1], std::ios::binary);
    if (!ifs) {
        std::fprintf(stderr, "Cannot open input: %s\n", argv[1]);
        return 1;
    }
    std::vector<uint8_t> dll((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    auto packed = hachimi::crypto::encrypt_rcdata101(dll.data(), dll.size());

    // Self-verify round-trip before writing
    std::vector<uint8_t> check;
    if (!hachimi::crypto::decrypt_rcdata101(packed.data(), packed.size(), check) || check != dll) {
        std::fprintf(stderr, "Self-verification failed!\n");
        return 3;
    }

    std::ofstream ofs(argv[2], std::ios::binary);
    ofs.write(reinterpret_cast<const char*>(packed.data()), static_cast<std::streamsize>(packed.size()));
    std::printf("[pack_rcdata101] Packed %zu B -> %zu B (FNV-1a-64 OK)\n", dll.size(), packed.size());
    return 0;
}
