// Reconstructed from HachimiLoader.exe @ RVA 0x002770 (theme) & 0x0073d0 (loader.cfg)
#include "hachimi/subsystems.hpp"
#include <fstream>
#include <sstream>

namespace hachimi {

bool is_system_light_theme() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return true;
    }
    DWORD val = 1, sz = sizeof(val), type = 0;
    if (RegQueryValueExW(hKey, L"AppsUseLightTheme", nullptr, &type,
                         reinterpret_cast<LPBYTE>(&val), &sz) != ERROR_SUCCESS) {
        val = 1;
    }
    RegCloseKey(hKey);
    return val != 0;
}

LoaderConfig load_loader_config(const std::wstring& exe_dir) {
    LoaderConfig cfg;
    std::wstring path = exe_dir + L"\\loader.cfg";
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return cfg;

    char buf[1024]{};
    DWORD rd = 0;
    if (ReadFile(hFile, buf, sizeof(buf) - 1, &rd, nullptr) && rd > 0) {
        std::istringstream iss(std::string(buf, rd));
        std::string line;
        while (std::getline(iss, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (line.rfind("log=", 0) == 0) {
                cfg.logging_enabled = (line.substr(4) == "1" || line.substr(4) == "true");
            } else if (line.rfind("theme=", 0) == 0) {
                int t = std::atoi(line.substr(6).c_str());
                if (t >= 0 && t <= 2) cfg.theme = static_cast<ThemeMode>(t);
            }
        }
    }
    CloseHandle(hFile);
    return cfg;
}

bool save_loader_config(const std::wstring& exe_dir, const LoaderConfig& cfg) {
    std::wstring path = exe_dir + L"\\loader.cfg";
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    std::string text = "log=" + std::string(cfg.logging_enabled ? "1" : "0") + "\r\n"
                     + "theme=" + std::to_string(static_cast<int>(cfg.theme)) + "\r\n";
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    CloseHandle(hFile);
    return ok && written == text.size();
}

} // namespace hachimi
