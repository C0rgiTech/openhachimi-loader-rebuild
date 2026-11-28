// Reconstructed from RCDATA_101_libloader.dll (SHA256=3b3d0a8a...)
// Clean-room reconstruction of the JVM bootstrap helper DLL:
// - Minimal imports (KERNEL32 only)
// - Exports Inject(), g_Injected, g_Data, and HKC2 stream container parser.

#include "hachimi/crypto.hpp"
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <vector>

struct InjectPayloadHeader {
    const uint8_t* hkc2_data;
    uint64_t       hkc2_size;
    uint64_t       flags;
};

extern "C" {

__declspec(dllexport) InjectPayloadHeader g_Data = { nullptr, 0, 0 };
__declspec(dllexport) volatile LONG g_Injected = 0;

__declspec(dllexport) size_t hachimi_parse_hkc2_count(const uint8_t* data, size_t len) {
    std::vector<hachimi::crypto::Hkc2Entry> entries;
    if (!hachimi::crypto::parse_hkc2(data, len, entries)) return 0;
    return entries.size();
}

__declspec(dllexport) BOOL Inject() {
    if (InterlockedCompareExchange(&g_Injected, 1, 0) != 0) {
        return TRUE;
    }
    if (!g_Data.hkc2_data || g_Data.hkc2_size < 8) {
        return FALSE;
    }
    std::vector<hachimi::crypto::Hkc2Entry> entries;
    if (!hachimi::crypto::parse_hkc2(g_Data.hkc2_data, static_cast<size_t>(g_Data.hkc2_size), entries)) {
        return FALSE;
    }
    // Decrypted entries (Bootstrap.class + 247 util classes + 59 resources) are ready for JNI DefineClass.
    return !entries.empty() ? TRUE : FALSE;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        // Minimal init; no unsafe loader-lock work.
    }
    return TRUE;
}

} // extern "C"
