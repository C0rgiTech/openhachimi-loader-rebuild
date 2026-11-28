// Reconstructed from HachimiLoader.exe @ RVA 0x0a5150 .. 0x0a6126
// WinHTTP JSON POST client (UA: "HachimiLoader/1.0", TLS, timeouts 5s/5s/10s/15s).

#include "hachimi/subsystems.hpp"
#include <winhttp.h>
#include <vector>

namespace hachimi {

HttpResponse winhttp_post_json(const std::wstring& host, uint16_t port,
                               const std::wstring& path, const std::string& json_body,
                               bool use_https) {
    HttpResponse resp;
    HINTERNET hSession = WinHttpOpen(L"HachimiLoader/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        resp.win32_err = GetLastError();
        resp.error_stage = "WinHttpOpen";
        return resp;
    }

    WinHttpSetTimeouts(hSession, 5000, 5000, 10000, 15000);

    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), port, 0);
    if (!hConnect) {
        resp.win32_err = GetLastError();
        resp.error_stage = "WinHttpConnect";
        WinHttpCloseHandle(hSession);
        return resp;
    }

    DWORD flags = use_https ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", path.c_str(),
                                            nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
        resp.win32_err = GetLastError();
        resp.error_stage = "WinHttpOpenRequest";
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    static constexpr const wchar_t* kHeaders =
        L"Content-Type: application/json\r\nAccept: application/json\r\n";

    if (!WinHttpSendRequest(hRequest, kHeaders, static_cast<DWORD>(-1L),
                            const_cast<char*>(json_body.data()),
                            static_cast<DWORD>(json_body.size()),
                            static_cast<DWORD>(json_body.size()), 0)) {
        resp.win32_err = GetLastError();
        resp.error_stage = "WinHttpSendRequest";
    } else if (!WinHttpReceiveResponse(hRequest, nullptr)) {
        resp.win32_err = GetLastError();
        resp.error_stage = "WinHttpReceiveResponse";
    } else {
        DWORD status = 0, ssz = sizeof(status);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &ssz, WINHTTP_NO_HEADER_INDEX);
        resp.status_code = static_cast<int>(status);

        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            std::vector<char> chunk(avail);
            DWORD read = 0;
            if (!WinHttpReadData(hRequest, chunk.data(), avail, &read) || read == 0) break;
            resp.body.append(chunk.data(), read);
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return resp;
}

bool winhttp_download_file(const std::wstring& url, const std::wstring& dest_path,
                           std::function<void(uint64_t, uint64_t)> progress_cb) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, path[2048]{};
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    uc.lpszUrlPath  = path; uc.dwUrlPathLength  = 2048;
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &uc)) return false;

    HINTERNET hSession = WinHttpOpen(L"HachimiLoader/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    WinHttpSetTimeouts(hSession, 5000, 10000, 15000, 30000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return false; }

    DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", path, nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    bool ok = false;
    if (hRequest && WinHttpSendRequest(hRequest, nullptr, 0, nullptr, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        wchar_t clen_buf[64]{};
        DWORD clen_sz = sizeof(clen_buf);
        uint64_t total = 0;
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CONTENT_LENGTH,
                                WINHTTP_HEADER_NAME_BY_INDEX, clen_buf, &clen_sz, nullptr)) {
            total = _wcstoui64(clen_buf, nullptr, 10);
        }

        HANDLE hFile = CreateFileW(dest_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            std::vector<uint8_t> buf(65536);
            uint64_t done = 0;
            DWORD avail = 0;
            ok = true;
            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
                DWORD to_read = (avail > buf.size()) ? static_cast<DWORD>(buf.size()) : avail;
                DWORD rd = 0;
                if (!WinHttpReadData(hRequest, buf.data(), to_read, &rd) || rd == 0) { ok = false; break; }
                DWORD wr = 0;
                if (!WriteFile(hFile, buf.data(), rd, &wr, nullptr) || wr != rd) { ok = false; break; }
                done += rd;
                if (progress_cb) progress_cb(done, total);
            }
            CloseHandle(hFile);
        }
    }
    if (hRequest) WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

} // namespace hachimi
