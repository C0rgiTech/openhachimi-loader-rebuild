// Reconstructed from HachimiLoader.exe
// - Token redaction:  RVA 0x0537cb .. 0x053938
// - JLG2 AES-256-GCM: RVA 0x04c940 .. 0x04f2e0, 0x050600 .. 0x051c11
// - EvtQuery 6h scan: RVA 0x04af70 .. 0x04bf4e

#include "hachimi/crypto.hpp"
#include "hachimi/subsystems.hpp"
#include <bcrypt.h>
#include <winevt.h>

#include <cstdio>
#include <cstring>
#include <vector>

namespace hachimi {

std::wstring redact_minecraft_cmdline(std::wstring cmdline) {
    static constexpr const wchar_t* kPrefixes[] = { L"--accessToken ", L"-DToken=" };
    for (const wchar_t* pfx : kPrefixes) {
        const size_t plen = wcslen(pfx);
        size_t pos = 0;
        while ((pos = cmdline.find(pfx, pos)) != std::wstring::npos) {
            size_t vs = pos + plen;
            if (vs >= cmdline.size()) break;
            size_t ve = vs;
            if (cmdline[vs] == L'"') {
                ve = cmdline.find(L'"', vs + 1);
                ve = (ve == std::wstring::npos) ? cmdline.size() : ve + 1;
            } else {
                ve = cmdline.find(L' ', vs);
                if (ve == std::wstring::npos) ve = cmdline.size();
            }
            cmdline.replace(vs, ve - vs, L"<redacted>");
            pos = vs + 10;
        }
    }
    return cmdline;
}

std::string read_machine_guid() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography",
                      0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return {};
    }
    wchar_t buf[128]{};
    DWORD sz = sizeof(buf), type = 0;
    std::string out;
    if (RegQueryValueExW(hKey, L"MachineGuid", nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS && type == REG_SZ) {
        int n = WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
        if (n > 1) {
            out.resize(static_cast<size_t>(n - 1));
            WideCharToMultiByte(CP_UTF8, 0, buf, -1, out.data(), n, nullptr, nullptr);
        }
    }
    RegCloseKey(hKey);
    return out;
}

bool derive_jlg2_key(const std::string& machine_guid, const std::string& file_salt, uint8_t out_key[32]) {
    std::string mat = std::string(crypto::kJlg2BuildKey) + "|" + machine_guid + "|" + file_salt;
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    bool ok = false;
    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
        if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(mat.data()),
                           static_cast<ULONG>(mat.size()), 0) == 0 &&
            BCryptFinishHash(hHash, out_key, 32, 0) == 0) {
            ok = true;
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

std::string collect_recent_event_logs(const wchar_t* channel, int max_events) {
    static constexpr const wchar_t* kQuery =
        L"*[System[TimeCreated[timediff(@SystemTime) <= 21600000]]]";
    EVT_HANDLE hRes = EvtQuery(nullptr, channel, kQuery, EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!hRes) return {};

    std::string out;
    EVT_HANDLE evs[16]{};
    DWORD returned = 0;
    int count = 0;
    while (count < max_events && EvtNext(hRes, 16, evs, 2000, 0, &returned)) {
        for (DWORD i = 0; i < returned && count < max_events; ++i, ++count) {
            DWORD needed = 0, props = 0;
            EvtRender(nullptr, evs[i], EvtRenderEventXml, 0, nullptr, &needed, &props);
            if (needed > 0 && needed < 32768) {
                std::vector<wchar_t> wxml(needed / sizeof(wchar_t) + 1);
                if (EvtRender(nullptr, evs[i], EvtRenderEventXml, needed, wxml.data(), &needed, &props)) {
                    int u8n = WideCharToMultiByte(CP_UTF8, 0, wxml.data(), -1, nullptr, 0, nullptr, nullptr);
                    if (u8n > 1) {
                        std::string s(static_cast<size_t>(u8n - 1), '\0');
                        WideCharToMultiByte(CP_UTF8, 0, wxml.data(), -1, s.data(), u8n, nullptr, nullptr);
                        out += s + "\n";
                    }
                }
            }
            EvtClose(evs[i]);
        }
    }
    EvtClose(hRes);
    return out;
}

bool write_jlg2_log(const std::wstring& out_dir, const std::string& plaintext_log, std::wstring& out_file) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t fname[128]{};
    std::swprintf(fname, 128, L"inject-log-%04d%02d%02d-%02d%02d%02d.bin",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    out_file = out_dir + L"\\" + fname;

    uint8_t salt_raw[16]{}, iv[12]{}, tag[16]{};
    if (BCryptGenRandom(nullptr, salt_raw, sizeof(salt_raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;
    if (BCryptGenRandom(nullptr, iv, sizeof(iv), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;

    static constexpr char kHex[] = "0123456789abcdef";
    std::string salt_hex(32, '0');
    for (int i = 0; i < 16; ++i) {
        salt_hex[i * 2]     = kHex[salt_raw[i] >> 4];
        salt_hex[i * 2 + 1] = kHex[salt_raw[i] & 0x0F];
    }

    uint8_t key[32]{};
    if (!derive_jlg2_key(read_machine_guid(), salt_hex, key)) return false;

    BCRYPT_ALG_HANDLE hAes = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAes, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    BCryptSetProperty(hAes, BCRYPT_CHAINING_MODE,
                      reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                      static_cast<ULONG>((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(wchar_t)), 0);

    DWORD obj_len = 0, cb = 0;
    BCryptGetProperty(hAes, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0);
    std::vector<uint8_t> key_obj(obj_len);
    bool ok = false;
    if (BCryptGenerateSymmetricKey(hAes, &hKey, key_obj.data(), obj_len, key, 32, 0) == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth{};
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        auth.pbNonce = iv;
        auth.cbNonce = sizeof(iv);
        auth.pbTag   = tag;
        auth.cbTag   = sizeof(tag);

        std::vector<uint8_t> ct(plaintext_log.size());
        ULONG out_len = 0;
        if (BCryptEncrypt(hKey,
                          reinterpret_cast<PUCHAR>(const_cast<char*>(plaintext_log.data())),
                          static_cast<ULONG>(plaintext_log.size()),
                          &auth, nullptr, 0, ct.data(), static_cast<ULONG>(ct.size()), &out_len, 0) == 0) {
            HANDLE hFile = CreateFileW(out_file.c_str(), GENERIC_WRITE, 0, nullptr,
                                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hFile, "JLG2", 4, &wr, nullptr);
                WriteFile(hFile, salt_raw, sizeof(salt_raw), &wr, nullptr);
                WriteFile(hFile, iv, sizeof(iv), &wr, nullptr);
                WriteFile(hFile, tag, sizeof(tag), &wr, nullptr);
                WriteFile(hFile, ct.data(), out_len, &wr, nullptr);
                CloseHandle(hFile);
                ok = true;
            }
        }
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAes, 0);
    return ok;
}

} // namespace hachimi
