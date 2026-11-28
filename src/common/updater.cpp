// Reconstructed from HachimiLoader.exe @ RVA 0x0a7280, 0x0a7500, 0x0b1e70, .py< 0x2073eb
// Update guard file management, RCDATA_102 (upd.exe) extraction, and updater handoff.

#include "hachimi/subsystems.hpp"
#include <cstdio>

namespace hachimi {

bool check_update_guard(const std::wstring& exe_dir) {
    std::wstring path = exe_dir + L"\\update-guard.dat";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    uint8_t val = 0;
    DWORD rd = 0;
    bool guarded = (ReadFile(h, &val, 1, &rd, nullptr) && rd == 1 && val != 0);
    CloseHandle(h);
    return guarded;
}

bool write_update_guard(const std::wstring& exe_dir, uint8_t value) {
    std::wstring path = exe_dir + L"\\update-guard.dat";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, &value, 1, &wr, nullptr);
    CloseHandle(h);
    return ok && wr == 1;
}

bool extract_embedded_updater(const std::wstring& out_upd_exe) {
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(102), RT_RCDATA);
    if (!hRes) return false;
    DWORD sz = SizeofResource(nullptr, hRes);
    if (sz < 0x1000) return false;
    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem) return false;
    const void* ptr = LockResource(hMem);
    if (!ptr) return false;

    HANDLE hFile = CreateFileW(out_upd_exe.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = WriteFile(hFile, ptr, sz, &wr, nullptr);
    CloseHandle(hFile);
    return ok && wr == sz;
}

bool launch_updater_and_exit(const std::wstring& new_exe_path, const std::wstring& target_exe_path) {
    wchar_t tmp[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tmp) == 0) return false;

    wchar_t dir[MAX_PATH]{};
    std::swprintf(dir, MAX_PATH, L"%shachimi-upd-%lu-%llu",
                  tmp, GetCurrentProcessId(), GetTickCount64());
    CreateDirectoryW(dir, nullptr);

    std::wstring upd_exe = std::wstring(dir) + L"\\upd.exe";
    if (!extract_embedded_updater(upd_exe)) return false;

    std::wstring cmd = L"\"" + upd_exe + L"\" " + std::to_wstring(GetCurrentProcessId())
                     + L" \"" + new_exe_path + L"\" \"" + target_exe_path + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, dir, &si, &pi)) {
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    ExitProcess(0);
    return true;
}

} // namespace hachimi
