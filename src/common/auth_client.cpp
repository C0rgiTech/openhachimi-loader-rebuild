// Reconstructed from HachimiLoader.exe @ RVA 0x095040 & .py< 0x1e575d/0x1fe68c
// DPAPI-encrypted session persistence in HKCU\Software\Hachimi\State (value: "state").

#include "hachimi/subsystems.hpp"
#include <wincrypt.h>
#include <cstdlib>
#include <vector>

namespace hachimi {

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

static std::string json_extract_str(const std::string& json, const char* key) {
    std::string pat = std::string("\"") + key + "\":\"";
    auto p = json.find(pat);
    if (p == std::string::npos) return {};
    p += pat.size();
    auto e = json.find('"', p);
    return (e == std::string::npos) ? std::string{} : json.substr(p, e - p);
}

static int64_t json_extract_i64(const std::string& json, const char* key) {
    std::string pat = std::string("\"") + key + "\":";
    auto p = json.find(pat);
    if (p == std::string::npos) return 0;
    return std::strtoll(json.c_str() + p + pat.size(), nullptr, 10);
}

bool save_dpapi_state(const SessionState& st) {
    std::string json = "{\"session\":\"" + json_escape(st.session)
        + "\",\"token\":\"" + json_escape(st.token)
        + "\",\"expires\":" + std::to_string(st.expires)
        + ",\"refreshed\":" + std::to_string(st.refreshed)
        + ",\"key\":\"" + json_escape(st.key) + "\"}";

    DATA_BLOB in_b{ static_cast<DWORD>(json.size()), reinterpret_cast<BYTE*>(json.data()) };
    DATA_BLOB out_b{};
    if (!CryptProtectData(&in_b, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_b)) {
        return false;
    }
    HKEY hKey = nullptr;
    bool ok = false;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Hachimi\\State", 0, nullptr, 0,
                        KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
        ok = (RegSetValueExW(hKey, L"state", 0, REG_BINARY, out_b.pbData, out_b.cbData) == ERROR_SUCCESS);
        RegCloseKey(hKey);
    }
    LocalFree(out_b.pbData);
    return ok;
}

bool load_dpapi_state(SessionState& out_st) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Hachimi\\State", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(hKey, L"state", nullptr, &type, nullptr, &sz) != ERROR_SUCCESS ||
        type != REG_BINARY || sz == 0 || sz > 65536) {
        RegCloseKey(hKey);
        return false;
    }
    std::vector<BYTE> enc(sz);
    bool rd_ok = (RegQueryValueExW(hKey, L"state", nullptr, &type, enc.data(), &sz) == ERROR_SUCCESS);
    RegCloseKey(hKey);
    if (!rd_ok) return false;

    DATA_BLOB in_b{ sz, enc.data() };
    DATA_BLOB out_b{};
    if (!CryptUnprotectData(&in_b, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_b)) {
        return false;
    }
    std::string json(reinterpret_cast<const char*>(out_b.pbData), out_b.cbData);
    LocalFree(out_b.pbData);

    out_st.session   = json_extract_str(json, "session");
    out_st.token     = json_extract_str(json, "token");
    out_st.key       = json_extract_str(json, "key");
    out_st.expires   = json_extract_i64(json, "expires");
    out_st.refreshed = json_extract_i64(json, "refreshed");
    out_st.valid     = !out_st.session.empty() && !out_st.token.empty();
    return out_st.valid;
}

bool clear_dpapi_state() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Hachimi\\State", 0, KEY_WRITE, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    LSTATUS st = RegDeleteValueW(hKey, L"state");
    RegCloseKey(hKey);
    return st == ERROR_SUCCESS;
}

} // namespace hachimi
