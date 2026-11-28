// Reconstructed from HachimiLoader.exe
// - envgate_antidebug_self:   RVA 0x0ad630 .. 0x0ad8b7
// - envgate_antidebug_target: RVA 0x0ad8c0 .. 0x0adc10
// - VM BIOS check:            .py< RVA 0x20e56a .. 0x20e8c0

#include "hachimi/subsystems.hpp"
#include <psapi.h>
#include <algorithm>
#include <cwctype>

namespace hachimi {

static std::wstring to_lower_w(const std::wstring& s) {
    std::wstring out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return out;
}

static bool has_frida_module(HANDLE hProc) {
    HMODULE mods[512]{};
    DWORD cb = 0;
    if (!K32EnumProcessModulesEx(hProc, mods, sizeof(mods), &cb, LIST_MODULES_ALL)) {
        if (!K32EnumProcessModules(hProc, mods, sizeof(mods), &cb)) return false;
    }
    const size_t n = cb / sizeof(HMODULE);
    wchar_t path[MAX_PATH]{};
    static constexpr const wchar_t* kFrida[] = { L"frida-agent", L"frida-helper", L"frida-gadget" };
    for (size_t i = 0; i < n; ++i) {
        DWORD len = (hProc == GetCurrentProcess())
            ? GetModuleFileNameW(mods[i], path, MAX_PATH)
            : K32GetModuleFileNameExW(hProc, mods[i], path, MAX_PATH);
        if (len == 0) continue;
        std::wstring low = to_lower_w(path);
        for (const wchar_t* sig : kFrida) {
            if (low.find(sig) != std::wstring::npos) return true;
        }
    }
    return false;
}

bool check_self_environment(std::wstring& out_reason) {
    if (IsDebuggerPresent()) {
        out_reason = L"debugger";
        return false;
    }
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) {
        out_reason = L"debugger";
        return false;
    }
    if (has_frida_module(GetCurrentProcess())) {
        out_reason = L"Frida";
        return false;
    }
    return true;
}

bool check_target_environment(DWORD pid, std::wstring& out_reason) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return true;
    BOOL remote = FALSE;
    bool ok = true;
    if (CheckRemoteDebuggerPresent(h, &remote) && remote) {
        out_reason = L"debugger";
        ok = false;
    } else if (has_frida_module(h)) {
        out_reason = L"Frida";
        ok = false;
    }
    CloseHandle(h);
    return ok;
}

bool is_vm_bios_manufacturer() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS",
                      0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    wchar_t buf[256]{};
    DWORD sz = sizeof(buf), type = 0;
    bool vm = false;
    if (RegQueryValueExW(hKey, L"SystemManufacturer", nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS && type == REG_SZ) {
        std::wstring low = to_lower_w(buf);
        static constexpr const wchar_t* kVendors[] = {
            L"vmware", L"virtualbox", L"innotek", L"qemu", L"xen", L"kvm", L"vbox"
        };
        for (const wchar_t* v : kVendors) {
            if (low.find(v) != std::wstring::npos) { vm = true; break; }
        }
    }
    RegCloseKey(hKey);
    return vm;
}

std::string collect_tamper_flags() {
    std::vector<std::string> flags;
    if (IsDebuggerPresent()) flags.push_back("peb-debugged");
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) flags.push_back("debugger");

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if ((ctx.Dr7 & 0xFF) != 0 || ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) {
            flags.push_back("hwbp-dr7");
        }
    }
    if (is_vm_bios_manufacturer()) flags.push_back("vm-bios");

    if (flags.empty()) return "clean";
    std::string res;
    for (size_t i = 0; i < flags.size(); ++i) {
        if (i) res += ",";
        res += flags[i];
    }
    return res;
}

} // namespace hachimi
