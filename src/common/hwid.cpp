// Reconstructed from HachimiLoader.exe @ RVA 0x072c50 .. 0x07c20a
// SMBIOS + PhysicalDrive/Volume serial HWID generator with OEM placeholder filtering and SHA-256.

#include "hachimi/subsystems.hpp"
#include <bcrypt.h>
#include <winioctl.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <vector>

namespace hachimi {

bool is_placeholder_serial(const std::string& raw) {
    std::string s;
    for (unsigned char c : raw) {
        if (c >= 0x20 && c <= 0x7E) s.push_back(static_cast<char>(std::tolower(c)));
    }
    while (!s.empty() && s.front() == ' ') s.erase(s.begin());
    while (!s.empty() && s.back() == ' ') s.pop_back();
    if (s.empty()) return true;

    static constexpr const char* kBad[] = {
        "to be filled by o.e.m.", "to be filled by oem", "default string",
        "system serial number", "base board serial number", "baseboard serial number",
        "chassis serial number", "unknown", "123456789", "0123456789",
        "not specified", "not available", "empty", "filled by oem",
        "invalid", "no serial", "serial", "system manufacturer",
        "system product name", "system version", "base board product name"
    };
    for (const char* b : kBad) {
        if (s == b) return true;
    }
    return false;
}

static std::string smbios_string(const uint8_t* str_start, const uint8_t* end, uint8_t idx) {
    if (idx == 0) return {};
    const uint8_t* p = str_start;
    uint8_t cur = 1;
    while (p < end && *p != 0) {
        const uint8_t* z = p;
        while (z < end && *z != 0) ++z;
        if (cur == idx) {
            std::string s(reinterpret_cast<const char*>(p), static_cast<size_t>(z - p));
            return is_placeholder_serial(s) ? std::string{} : s;
        }
        p = (z < end) ? z + 1 : end;
        ++cur;
    }
    return {};
}

static void parse_smbios(HwidInfo& info) {
    const DWORD sig = 0x52534D42u; // 'RSMB'
    UINT needed = GetSystemFirmwareTable(sig, 0, nullptr, 0);
    if (needed < 8 || needed > 4 * 1024 * 1024) return;

    std::vector<uint8_t> buf(needed);
    if (GetSystemFirmwareTable(sig, 0, buf.data(), needed) != needed) return;

    uint32_t table_len = 0;
    std::memcpy(&table_len, buf.data() + 4, 4);
    if (8u + table_len > needed) table_len = needed - 8u;

    const uint8_t* p = buf.data() + 8;
    const uint8_t* end = p + table_len;
    info.smbios_valid = true;

    while (p + 4 <= end) {
        uint8_t type = p[0];
        uint8_t len  = p[1];
        if (len < 4 || p + len > end) break;
        const uint8_t* strs = p + len;

        if (type == 0 && len >= 6) {
            info.bios_vendor  = smbios_string(strs, end, p[4]);
            info.bios_version = smbios_string(strs, end, p[5]);
        } else if (type == 1 && len >= 24) {
            info.sys_vendor  = smbios_string(strs, end, p[4]);
            info.sys_product = smbios_string(strs, end, p[5]);
            info.sys_serial  = smbios_string(strs, end, p[7]);
            char ubuf[64]{};
            std::snprintf(ubuf, sizeof(ubuf),
                "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                p[11], p[10], p[9], p[8], p[13], p[12], p[15], p[14],
                p[16], p[17], p[18], p[19], p[20], p[21], p[22], p[23]);
            info.uuid = ubuf;
        } else if (type == 2 && len >= 8) {
            info.board_vendor  = smbios_string(strs, end, p[4]);
            info.board_product = smbios_string(strs, end, p[5]);
            info.board_serial  = smbios_string(strs, end, p[7]);
        }

        // Advance past double-NUL string terminator
        const uint8_t* q = strs;
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) ++q;
        p = (q + 2 <= end) ? q + 2 : end;
    }
}

static std::string query_disk_serial() {
    for (int drive = 0; drive < 4; ++drive) {
        wchar_t path[64]{};
        std::swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", drive);
        HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;

        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType  = PropertyStandardQuery;
        std::vector<uint8_t> out(1024);
        DWORD ret = 0;
        std::string serial;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                            out.data(), static_cast<DWORD>(out.size()), &ret, nullptr) &&
            ret >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(out.data());
            if (desc->SerialNumberOffset > 0 && desc->SerialNumberOffset < ret) {
                serial = reinterpret_cast<const char*>(out.data() + desc->SerialNumberOffset);
            }
        }
        CloseHandle(h);
        if (!is_placeholder_serial(serial)) return serial;
    }
    return {};
}

static std::string sha256_hex(const std::string& input) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    uint8_t digest[32]{};
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            BCryptHashData(hHash,
                           reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                           static_cast<ULONG>(input.size()), 0);
            BCryptFinishHash(hHash, digest, sizeof(digest), 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out(64, '0');
    for (int i = 0; i < 32; ++i) {
        out[i * 2]     = kHex[digest[i] >> 4];
        out[i * 2 + 1] = kHex[digest[i] & 0x0F];
    }
    return out;
}

HwidInfo collect_hwid() {
    HwidInfo info;
    parse_smbios(info);
    info.disk_serial = query_disk_serial();

    DWORD vol_serial = 0;
    if (GetVolumeInformationW(L"C:\\", nullptr, 0, &vol_serial, nullptr, nullptr, nullptr, 0)) {
        char vb[32]{};
        std::snprintf(vb, sizeof(vb), "%08lX", vol_serial);
        info.volume_serial = vb;
    }

    std::string material = info.uuid + "|" + info.board_serial + "|" + info.sys_serial + "|"
                         + info.disk_serial + "|" + info.volume_serial;
    std::string h = sha256_hex(material);
    info.formatted_hwid = h.substr(0, 8) + "-" + h.substr(8, 8) + "-" + h.substr(16, 6);
    return info;
}

} // namespace hachimi
