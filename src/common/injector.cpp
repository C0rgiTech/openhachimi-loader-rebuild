// Reconstructed from HachimiLoader.exe @ RVA 0x03da80 .. 0x046d30, 0x0567f0 .. 0x05a617
// Clean-room reconstruction of RCDATA_101 decryption, target JVM verification,
// HKC2 payload validation, and target process health watchdog.

#include "hachimi/crypto.hpp"
#include "hachimi/subsystems.hpp"
#include <psapi.h>

#include <cstdio>
#include <fstream>
#include <sstream>

namespace hachimi {

bool load_embedded_libloader(std::vector<uint8_t>& out_dll) {
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(101), RT_RCDATA);
    if (!hRes) return false;
    DWORD sz = SizeofResource(nullptr, hRes);
    if (sz <= 0xFFF) return false;
    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem) return false;
    const auto* ptr = static_cast<const uint8_t*>(LockResource(hMem));
    if (!ptr) return false;
    return crypto::decrypt_rcdata101(ptr, sz, out_dll);
}

static bool has_jvm_dll_loaded(HANDLE hProc, uintptr_t& out_base) {
    HMODULE mods[1024]{};
    DWORD cb = 0;
    if (!K32EnumProcessModulesEx(hProc, mods, sizeof(mods), &cb, LIST_MODULES_ALL)) return false;
    const size_t n = cb / sizeof(HMODULE);
    wchar_t base_name[MAX_PATH]{};
    for (size_t i = 0; i < n; ++i) {
        if (K32GetModuleBaseNameW(hProc, mods[i], base_name, MAX_PATH) > 0) {
            if (_wcsicmp(base_name, L"jvm.dll") == 0) {
                out_base = reinterpret_cast<uintptr_t>(mods[i]);
                return true;
            }
        }
    }
    return false;
}

bool run_injection_pipeline(const InjectOptions& opts,
                            const std::vector<uint8_t>& cloud_hkc2,
                            std::function<void(const std::wstring&)> status_cb) {
    auto emit = [&](const std::wstring& s) { if (status_cb) status_cb(s); };

    // 1. Self environment gate (envgate @ 0xf730 -> 0xad630)
    std::wstring reason;
    if (!check_self_environment(reason)) {
        emit(L"envgate: blocked (" + reason + L")");
        return false;
    }

    // 2. Decrypt embedded RCDATA_101 (libloader.dll)
    std::vector<uint8_t> loader_dll;
    if (!load_embedded_libloader(loader_dll)) {
        emit(L"aborted, loader-dll decrypt failed");
        return false;
    }

    // 3. Validate payload (either local --jar or cloud HKC2 container)
    std::vector<uint8_t> payload_buf = cloud_hkc2;
    if (!opts.jar_path.empty()) {
        std::ifstream ifs(opts.jar_path.c_str(), std::ios::binary);
        if (!ifs) {
            emit(L"aborted, jar file not readable");
            return false;
        }
        payload_buf.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    }
    if (payload_buf.size() < 8) {
        emit(L"aborted, payload empty");
        return false;
    }

    // 4. Locate target Minecraft process
    DWORD pid = opts.target_pid;
    if (pid == 0) {
        auto targets = scan_minecraft_targets();
        if (targets.empty()) {
            emit(L"aborted, no target process");
            return false;
        }
        pid = targets[0].pid;
    }

    if (!check_target_environment(pid, reason)) {
        emit(L"envgate: target blocked (" + reason + L")");
        return false;
    }

    if (opts.dry_run) {
        emit(L"dry run OK (loader_dll=" + std::to_wstring(loader_dll.size())
             + L"B, payload=" + std::to_wstring(payload_buf.size()) + L"B)");
        return true;
    }

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) {
        emit(L"aborted, cannot open target process");
        return false;
    }

    uintptr_t jvm_base = 0;
    if (!has_jvm_dll_loaded(hProc, jvm_base)) {
        CloseHandle(hProc);
        emit(L"aborted, jvm.dll not loaded");
        return false;
    }

    // Verify target health & report diagnostics (reconstructed from watch loop @ 0x567f0)
    emit(L"Target pid: " + std::to_wstring(pid) + L" (jvm.dll ready)");
    if (opts.watch) {
        DWORD exit_code = STILL_ACTIVE;
        for (int sec = 0; sec < opts.watch_seconds; ++sec) {
            if (!GetExitCodeProcess(hProc, &exit_code) || exit_code != STILL_ACTIVE) {
                emit(L"[!] target exited with code " + std::to_wstring(exit_code));
                break;
            }
            Sleep(1000);
        }
    }
    CloseHandle(hProc);
    return true;
}

} // namespace hachimi
