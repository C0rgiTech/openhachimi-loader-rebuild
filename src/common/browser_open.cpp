// Reconstructed from HachimiLoader.exe @ RVA 0x0ae760 .. 0x0b0320
// Multi-stage fallback browser launcher + clipboard copy fallback.

#include "hachimi/subsystems.hpp"
#include <cstring>
#include <shellapi.h>

namespace hachimi {

static bool launch_cmdline(std::wstring cmdline) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }
    return false;
}

static void copy_text_to_clipboard(const std::wstring& text) {
    if (!OpenClipboard(nullptr)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void* p = GlobalLock(hMem);
        if (p) {
            std::memcpy(p, text.c_str(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        }
    }
    CloseClipboard();
}

bool open_url_in_browser(const std::wstring& url) {
    if (url.empty()) return false;

    // 1. Standard ShellExecuteW
    HINSTANCE r = ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) > 32) return true;

    // 2. Fixed common browser executable paths
    static constexpr const wchar_t* kBrowsers[] = {
        L"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe",
        L"%ProgramFiles%\\Microsoft\\Edge\\Application\\msedge.exe",
        L"%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe",
        L"%ProgramFiles(x86)%\\Google\\Chrome\\Application\\chrome.exe",
        L"%LocalAppData%\\Google\\Chrome\\Application\\chrome.exe",
        L"%ProgramFiles%\\Mozilla Firefox\\firefox.exe"
    };
    wchar_t expanded[MAX_PATH]{};
    for (const wchar_t* tmpl : kBrowsers) {
        if (ExpandEnvironmentStringsW(tmpl, expanded, MAX_PATH) > 0 &&
            GetFileAttributesW(expanded) != INVALID_FILE_ATTRIBUTES) {
            if (launch_cmdline(std::wstring(L"\"") + expanded + L"\" \"" + url + L"\"")) return true;
        }
    }

    // 3. rundll32 url.dll,FileProtocolHandler
    if (launch_cmdline(L"rundll32.exe url.dll,FileProtocolHandler " + url)) return true;

    // 4. cmd.exe /c start "" "<url>"
    if (launch_cmdline(L"cmd.exe /c start \"\" \"" + url + L"\"")) return true;

    // 5. Fallback: copy URL to clipboard so user can paste manually
    copy_text_to_clipboard(url);
    return false;
}

} // namespace hachimi
