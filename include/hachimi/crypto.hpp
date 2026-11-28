#pragma once
// Unified crypto & container definitions reconstructed from HachimiLoader 1.4.2:
// - RCDATA_101 (libloader.dll): RVA 0x03ea0a..0x03ec69
// - HKC2 cloud container:       307-entry stream XOR container
// - JLG2 diagnostic log:        SHA-256(build-key|machine-guid|file-salt) + AES-256-GCM

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace hachimi::crypto {

inline constexpr std::array<uint8_t, 16> kRcdata101Magic = {
    0x8f, 0x2c, 0x6a, 0xd1, 0x77, 0x03, 0xb9, 0xe4,
    0x51, 0xcd, 0x38, 0x96, 0x0f, 0xa7, 0x62, 0x1b
};

inline constexpr std::array<uint8_t, 16> kMasterKey16 = {
    0x9e, 0x3b, 0x71, 0xc4, 0x28, 0xe5, 0x57, 0x1a,
    0xb6, 0x42, 0xfd, 0x8c, 0x63, 0x0f, 0xd1, 0xa7
};

inline constexpr uint64_t kFnv1a64Init  = 0x14650fb0739d0383ULL;
inline constexpr uint64_t kFnv1a64Prime = 0x00000100000001b3ULL;

inline constexpr const char* kJlg2BuildKey =
    "RA3Drn9Zla2TDS01QPMJo7UknvxyQ7mBzIqHea1vhc69n1ma";

inline uint64_t fnv1a_64(const uint8_t* data, size_t len, uint64_t seed = kFnv1a64Init) noexcept {
    uint64_t h = seed;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= kFnv1a64Prime;
    }
    return h;
}

inline void stream_xor_inplace(uint8_t* buf, size_t len, uint8_t rot = 0) noexcept {
    uint32_t acc = 0;
    for (size_t i = 0; i < len; ++i) {
        buf[i] ^= kMasterKey16[(i + rot) & 0x0F] ^ static_cast<uint8_t>(acc & 0xFF);
        acc += 0x1F;
    }
}

inline bool decrypt_rcdata101(const uint8_t* raw, size_t raw_len, std::vector<uint8_t>& out_dll) {
    if (!raw || raw_len <= 0x1000) return false;
    if (std::memcmp(raw, kRcdata101Magic.data(), 16) != 0) return false;
    uint64_t expected_hash = 0;
    std::memcpy(&expected_hash, raw + 0x10, 8);
    const size_t payload_len = raw_len - 0x18;
    if (payload_len <= 0xFFF) return false;
    out_dll.assign(raw + 0x18, raw + raw_len);
    stream_xor_inplace(out_dll.data(), out_dll.size(), 0);
    if (out_dll[0] != 'M' || out_dll[1] != 'Z') return false;
    return fnv1a_64(out_dll.data(), out_dll.size()) == expected_hash;
}

inline std::vector<uint8_t> encrypt_rcdata101(const uint8_t* dll_bytes, size_t len) {
    std::vector<uint8_t> out(0x18 + len);
    std::memcpy(out.data(), kRcdata101Magic.data(), 16);
    uint64_t h = fnv1a_64(dll_bytes, len);
    std::memcpy(out.data() + 0x10, &h, 8);
    std::memcpy(out.data() + 0x18, dll_bytes, len);
    stream_xor_inplace(out.data() + 0x18, len, 0);
    return out;
}

struct Hkc2Entry {
    std::string name;
    std::vector<uint8_t> data;
    uint8_t rotation = 0;
};

inline int detect_hkc2_rotation(const std::string& name, const uint8_t* enc, size_t len) noexcept {
    if (len < 4) return -1;
    uint8_t h[16]{};
    const size_t n = len < 16 ? len : 16;
    auto ends_with = [&](const char* suf) {
        size_t sl = std::strlen(suf);
        return name.size() >= sl && name.compare(name.size() - sl, sl, suf) == 0;
    };
    for (uint8_t rot = 0; rot < 16; ++rot) {
        for (size_t i = 0; i < n; ++i)
            h[i] = static_cast<uint8_t>(enc[i] ^ kMasterKey16[(i + rot) & 0x0F] ^ static_cast<uint8_t>(i * 0x1F));
        if (ends_with(".class") && h[0] == 0xCA && h[1] == 0xFE && h[2] == 0xBA && h[3] == 0xBE) return rot;
        if (ends_with(".dll")   && h[0] == 'M'  && h[1] == 'Z') return rot;
        if (ends_with(".png")   && n >= 8 && std::memcmp(h, "\x89PNG\r\n\x1a\n", 8) == 0) return rot;
        if (ends_with(".ttf")   && (std::memcmp(h, "\x00\x01\x00\x00", 4) == 0 || std::memcmp(h, "OTTO", 4) == 0)) return rot;
        if (name == "META-INF/MANIFEST.MF" || name == "pack.mcmeta") {
            bool ok = true;
            for (size_t i = 0; i < n; ++i)
                if (!((h[i] >= 0x20 && h[i] <= 0x7E) || h[i] == '\r' || h[i] == '\n' || h[i] == '\t')) { ok = false; break; }
            if (ok) return rot;
        }
    }
    return -1;
}

inline bool parse_hkc2(const uint8_t* raw, size_t raw_len, std::vector<Hkc2Entry>& out) {
    if (!raw || raw_len < 8 || std::memcmp(raw, "HKC2", 4) != 0) return false;
    uint32_t count = 0;
    std::memcpy(&count, raw + 4, 4);
    out.clear();
    out.reserve(count);
    size_t pos = 8;
    for (uint32_t i = 0; i < count; ++i) {
        if (pos + 2 > raw_len) return false;
        uint16_t nlen = 0;
        std::memcpy(&nlen, raw + pos, 2);
        pos += 2;
        if (pos + nlen + 4 > raw_len) return false;
        std::string name(reinterpret_cast<const char*>(raw + pos), nlen);
        pos += nlen;
        uint32_t dlen = 0;
        std::memcpy(&dlen, raw + pos, 4);
        pos += 4;
        if (pos + dlen > raw_len) return false;
        int rot = detect_hkc2_rotation(name, raw + pos, dlen);
        if (rot < 0) return false;
        Hkc2Entry e;
        e.name = std::move(name);
        e.rotation = static_cast<uint8_t>(rot);
        e.data.assign(raw + pos, raw + pos + dlen);
        stream_xor_inplace(e.data.data(), e.data.size(), e.rotation);
        out.push_back(std::move(e));
        pos += dlen;
    }
    return pos == raw_len;
}

} // namespace hachimi::crypto
