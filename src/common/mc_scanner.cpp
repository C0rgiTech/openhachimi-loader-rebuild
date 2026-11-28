// Reconstructed from HachimiLoader.exe @ RVA 0x005c10, 0x01f010, 0x036a60
// Discovers running Minecraft Java processes (java.exe/javaw.exe) via EnumWindows + PEB CommandLine.

#include "hachimi/subsystems.hpp"
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <cwctype>
#include <map>

namespace hachimi {

using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(
    HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

static std::wstring to_lower_w(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return s;
}

static std::wstring read_process_cmdline(HANDLE hProc) {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return {};
    auto fn = reinterpret_cast<FnNtQueryInformationProcess>(
        reinterpret_cast<void*>(GetProcAddress(hNt, "NtQueryInformationProcess")));
    if (!fn) return {};

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG ret_len = 0;
    if (fn(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &ret_len) != 0 || !pbi.PebBaseAddress) {
        return {};
    }

    PEB peb{};
    SIZE_T rd = 0;
    if (!ReadProcessMemory(hProc, pbi.PebBaseAddress, &peb, sizeof(peb), &rd) || !peb.ProcessParameters) {
        return {};
    }

    RTL_USER_PROCESS_PARAMETERS params{};
    if (!ReadProcessMemory(hProc, peb.ProcessParameters, &params, sizeof(params), &rd)) {
        return {};
    }
    if (params.CommandLine.Length == 0 || params.CommandLine.Length > 32768 || !params.CommandLine.Buffer) {
        return {};
    }

    std::wstring cmd(params.CommandLine.Length / sizeof(wchar_t), L'\0');
    if (!ReadProcessMemory(hProc, params.CommandLine.Buffer, cmd.data(), params.CommandLine.Length, &rd)) {
        return {};
    }
    return cmd;
}

static std::wstring extract_arg_value(const std::wstring& cmd, const wchar_t* flag) {
    size_t p = cmd.find(flag);
    if (p == std::wstring::npos) return {};
    p += wcslen(flag);
    while (p < cmd.size() && cmd[p] == L' ') ++p;
    if (p >= cmd.size()) return {};
    if (cmd[p] == L'"') {
        size_t e = cmd.find(L'"', p + 1);
        return cmd.substr(p + 1, e == std::wstring::npos ? std::wstring::npos : e - p - 1);
    }
    size_t e = cmd.find(L' ', p);
    return cmd.substr(p, e == std::wstring::npos ? std::wstring::npos : e - p);
}

std::vector<MinecraftTarget> scan_minecraft_targets() {
    std::map<DWORD, std::pair<HWND, std::wstring>> glfw_wins;
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        if (!IsWindowVisible(hwnd)) return TRUE;
        wchar_t cls[128]{};
        GetClassNameW(hwnd, cls, 128);
        std::wstring wcls(cls);
        if (wcls.find(L"GLFW") != std::wstring::npos || wcls.find(L"LWJGL") != std::wstring::npos) {
            DWORD pid = 0;
            GetWindowThreadProcessId(hwnd, &pid);
            wchar_t title[256]{};
            GetWindowTextW(hwnd, title, 256);
            auto* m = reinterpret_cast<std::map<DWORD, std::pair<HWND, std::wstring>>*>(lp);
            (*m)[pid] = { hwnd, title };
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&glfw_wins));

    std::vector<MinecraftTarget> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring exe_low = to_lower_w(pe.szExeFile);
            if (exe_low != L"java.exe" && exe_low != L"javaw.exe") continue;

            auto it = glfw_wins.find(pe.th32ProcessID);
            if (it == glfw_wins.end()) continue;

            MinecraftTarget t;
            t.pid = pe.th32ProcessID;
            t.exe_name = pe.szExeFile;
            t.hwnd = it->second.first;
            t.window_title = it->second.second;

            HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, t.pid);
            if (hProc) {
                wchar_t img[MAX_PATH]{};
                DWORD isz = MAX_PATH;
                if (QueryFullProcessImageNameW(hProc, 0, img, &isz)) t.image_path = img;

                BOOL wow64 = FALSE;
                if (IsWow64Process(hProc, &wow64)) t.is_64bit = !wow64;

                std::wstring cmd = read_process_cmdline(hProc);
                t.mc_version = extract_arg_value(cmd, L"--fml.mcVersion");
                if (t.mc_version.empty()) t.mc_version = extract_arg_value(cmd, L"--version");
                t.game_dir = extract_arg_value(cmd, L"--gameDir");
                t.cmdline_redacted = redact_minecraft_cmdline(cmd);
                CloseHandle(hProc);
            }
            out.push_back(std::move(t));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

std::vector<std::wstring> scan_local_mc_versions() {
    std::vector<std::wstring> out;
    wchar_t appdata[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH) == 0) return out;
    std::wstring pattern = std::wstring(appdata) + L"\\.minecraft\\versions\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(pattern.c_str(), &fd);
    if (hf == INVALID_HANDLE_VALUE) return out;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
            out.emplace_back(fd.cFileName);
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return out;
}

} // namespace hachimi
