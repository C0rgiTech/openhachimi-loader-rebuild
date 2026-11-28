// Automated C++20 verification suite for reconstructed HachimiLoader core modules.
// Runs self-contained synthetic tests by default; optionally verifies real samples
// if HACHIMI_SAMPLE_RCDATA101 / HACHIMI_SAMPLE_HKC2 environment variables are set.
#include "hachimi/crypto.hpp"
#include "hachimi/subsystems.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            std::exit(1);                                                                \
        }                                                                                \
    } while (0)

static void append_u16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

static void append_u32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

static std::vector<uint8_t> build_synthetic_hkc2() {
    struct Spec {
        const char* name;
        std::vector<uint8_t> plain;
        uint8_t rot;
    };
    std::vector<Spec> specs = {
        { "net/minecraft/client/Bootstrap.class",
          { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x41, 0x01, 0x02, 0x03, 0x04 }, 3 },
        { "assets/hachimi/native/hachimi.dll",
          { 'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 }, 11 },
        { "assets/hachimi/icon.png",
          { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0x00, 0x00, 0x00, 0x0D }, 7 },
        { "assets/hachimi/font.ttf",
          { 0x00, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x80, 0x00, 0x03, 0x00, 0x70 }, 15 },
    };

    std::vector<uint8_t> container = { 'H', 'K', 'C', '2' };
    append_u32(container, static_cast<uint32_t>(specs.size()));
    for (const auto& s : specs) {
        uint16_t nlen = static_cast<uint16_t>(std::strlen(s.name));
        append_u16(container, nlen);
        container.insert(container.end(), s.name, s.name + nlen);
        append_u32(container, static_cast<uint32_t>(s.plain.size()));
        std::vector<uint8_t> enc = s.plain;
        hachimi::crypto::stream_xor_inplace(enc.data(), enc.size(), s.rot);
        container.insert(container.end(), enc.begin(), enc.end());
    }
    return container;
}

static void test_rcdata101_roundtrip_and_optional_sample() {
    // 1. Self-contained synthetic PE round-trip
    std::vector<uint8_t> fake_dll(8192, 0x90);
    fake_dll[0] = 'M';
    fake_dll[1] = 'Z';
    auto enc = hachimi::crypto::encrypt_rcdata101(fake_dll.data(), fake_dll.size());
    std::vector<uint8_t> dec;
    CHECK(hachimi::crypto::decrypt_rcdata101(enc.data(), enc.size(), dec));
    CHECK(dec == fake_dll);

    // 2. Tamper detection check (flip 1 bit -> FNV-1a-64 must reject)
    enc.back() ^= 0x01;
    std::vector<uint8_t> bad;
    CHECK(!hachimi::crypto::decrypt_rcdata101(enc.data(), enc.size(), bad));
    std::printf("[PASS] RCDATA_101 synthetic pack/unpack & FNV-1a-64 tamper check OK\n");

    // 3. Optional external sample check via environment variable
    if (const char* sample = std::getenv("HACHIMI_SAMPLE_RCDATA101"); sample && *sample) {
        std::ifstream ifs(sample, std::ios::binary);
        CHECK(static_cast<bool>(ifs));
        std::vector<uint8_t> orig((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        uint64_t h = hachimi::crypto::fnv1a_64(orig.data(), orig.size());
        CHECK(h == 0x1f9e6ae0e10731ebULL);
        auto re_enc = hachimi::crypto::encrypt_rcdata101(orig.data(), orig.size());
        std::vector<uint8_t> re_dec;
        CHECK(hachimi::crypto::decrypt_rcdata101(re_enc.data(), re_enc.size(), re_dec));
        CHECK(re_dec == orig);
        std::printf("[PASS] RCDATA_101 external sample FNV-1a-64 match (0x%016llx) OK\n",
                    static_cast<unsigned long long>(h));
    }
}

static void test_hkc2_synthetic_and_optional_sample() {
    // 1. Self-contained synthetic multi-entry HKC2 container
    auto raw = build_synthetic_hkc2();
    std::vector<hachimi::crypto::Hkc2Entry> entries;
    CHECK(hachimi::crypto::parse_hkc2(raw.data(), raw.size(), entries));
    CHECK(entries.size() == 4);
    CHECK(entries[0].data[0] == 0xCA && entries[0].data[1] == 0xFE && entries[0].data[2] == 0xBA && entries[0].data[3] == 0xBE);
    CHECK(entries[1].data[0] == 'M' && entries[1].data[1] == 'Z');
    CHECK(entries[2].data[0] == 0x89 && entries[2].data[1] == 'P');
    CHECK(entries[3].data[0] == 0x00 && entries[3].data[1] == 0x01);
    std::printf("[PASS] HKC2 synthetic container (4 entries across rotations 3/11/7/15) OK\n");

    // 2. Optional external HKC2 sample check via environment variable
    if (const char* sample = std::getenv("HACHIMI_SAMPLE_HKC2"); sample && *sample) {
        std::ifstream ifs(sample, std::ios::binary);
        CHECK(static_cast<bool>(ifs));
        std::vector<uint8_t> full_raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        std::vector<hachimi::crypto::Hkc2Entry> full_entries;
        CHECK(hachimi::crypto::parse_hkc2(full_raw.data(), full_raw.size(), full_entries));
        CHECK(full_entries.size() == 307);
        int cls_ok = 0, dll_ok = 0;
        for (const auto& e : full_entries) {
            if (e.name.ends_with(".class")) {
                CHECK(e.data.size() >= 4 && e.data[0] == 0xCA && e.data[1] == 0xFE && e.data[2] == 0xBA && e.data[3] == 0xBE);
                ++cls_ok;
            } else if (e.name.ends_with(".dll")) {
                CHECK(e.data.size() >= 2 && e.data[0] == 'M' && e.data[1] == 'Z');
                ++dll_ok;
            }
        }
        CHECK(cls_ok == 248 && dll_ok == 1);
        std::printf("[PASS] HKC2 external sample decrypted all %zu entries OK\n", full_entries.size());
    }
}

static void test_token_redaction_and_jlg2_kdf() {
    std::wstring cmd = L"javaw.exe --username Steve --accessToken eyJhbGciOiJIUzI1NiJ9.SECRET --version 1.21.11 -DToken=\"quoted secret\" --gameDir C:\\mc";
    std::wstring red = hachimi::redact_minecraft_cmdline(cmd);
    CHECK(red.find(L"SECRET") == std::wstring::npos);
    CHECK(red.find(L"quoted secret") == std::wstring::npos);
    CHECK(red.find(L"--accessToken <redacted>") != std::wstring::npos);
    CHECK(red.find(L"-DToken=<redacted>") != std::wstring::npos);

    uint8_t k1[32]{}, k2[32]{};
    CHECK(hachimi::derive_jlg2_key("0000-1111", "saltA", k1));
    CHECK(hachimi::derive_jlg2_key("0000-1111", "saltA", k2));
    CHECK(std::memcmp(k1, k2, 32) == 0);
    std::printf("[PASS] JLG2 --accessToken/-DToken= redaction & SHA-256 KDF OK\n");
}

static void test_hwid_and_callback_server() {
    CHECK(hachimi::is_placeholder_serial("To Be Filled By O.E.M."));
    CHECK(hachimi::is_placeholder_serial("Default string"));
    CHECK(!hachimi::is_placeholder_serial("S5P2NX0R801234A"));

    auto hw = hachimi::collect_hwid();
    CHECK(hw.formatted_hwid.size() == 24);
    CHECK(hw.formatted_hwid[8] == '-' && hw.formatted_hwid[17] == '-');

    hachimi::LocalCallbackServer srv;
    std::string url;
    CHECK(srv.start(url));
    CHECK(url.starts_with("http://127.0.0.1:") && url.ends_with("/callback"));
    CHECK(srv.port() > 0);
    srv.stop();
    std::printf("[PASS] HWID format & LocalCallbackServer (%s) OK\n", url.c_str());
}

int main() {
    test_rcdata101_roundtrip_and_optional_sample();
    test_hkc2_synthetic_and_optional_sample();
    test_token_redaction_and_jlg2_kdf();
    test_hwid_and_callback_server();
    std::printf("=== ALL C++20 LOADER CORE TESTS PASSED ===\n");
    return 0;
}
