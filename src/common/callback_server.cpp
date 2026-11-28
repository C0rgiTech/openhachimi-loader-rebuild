// Reconstructed from HachimiLoader.exe @ RVA 0x0a0fa0 .. 0x0a3ef4
// Ephemeral localhost TCP HTTP server for OAuth browser verification callback.

#include <winsock2.h>
#include <ws2tcpip.h>
#include "hachimi/subsystems.hpp"
#include <cstdio>

namespace hachimi {

static constexpr const char* kSuccessHtml =
    "<!doctype html><meta charset=\"utf-8\"><title>Hachimi</title>"
    "<body style=\"margin:0;background:#0b0d10;color:#e6eaf0;"
    "font-family:-apple-system,'Segoe UI','Microsoft YaHei UI',sans-serif;"
    "display:flex;align-items:center;justify-content:center;min-height:100vh\">"
    "<div style=\"max-width:420px;text-align:center;padding:34px;"
    "border:1px solid rgba(255,255,255,.07);border-radius:18px;background:#121519\">"
    "<div style=\"width:44px;height:44px;border-radius:12px;margin:0 auto 20px;"
    "background:linear-gradient(140deg,#ee8aa6,#a86fd0);display:grid;place-items:center;"
    "font-weight:700;font-size:20px;color:#fff\">H</div>"
    "<h1 style=\"font-size:20px;margin:0 0 8px\">验证成功</h1>"
    "<p style=\"color:#7d8794;font-size:14px;margin:0\">"
    "授权已下发到客户端，现在可以关闭这个窗口</p></div>";

static std::string make_http_reply(int code, const char* reason, const std::string& body) {
    char hdr[512]{};
    std::snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        code, reason, body.size());
    return std::string(hdr) + body;
}

LocalCallbackServer::LocalCallbackServer() : listen_sock_(static_cast<uintptr_t>(INVALID_SOCKET)) {}
LocalCallbackServer::~LocalCallbackServer() { stop(); }

bool LocalCallbackServer::start(std::string& out_callback_url) {
    stop();
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(s, 4) != 0) {
        closesocket(s);
        return false;
    }

    sockaddr_in bound{};
    int blen = sizeof(bound);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &blen) != 0) {
        closesocket(s);
        return false;
    }
    listen_sock_ = static_cast<uintptr_t>(s);
    port_ = ntohs(bound.sin_port);
    out_callback_url = "http://127.0.0.1:" + std::to_string(port_) + "/callback";
    return true;
}

bool LocalCallbackServer::wait_for_token(std::string& out_token, int timeout_ms) {
    SOCKET s = static_cast<SOCKET>(listen_sock_);
    if (s == INVALID_SOCKET) return false;

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    timeval tv{};
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(0, &rfds, nullptr, nullptr, &tv) <= 0) return false;

    SOCKET cli = accept(s, nullptr, nullptr);
    if (cli == INVALID_SOCKET) return false;

    DWORD rto = 5000;
    setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));

    char buf[4096]{};
    int n = recv(cli, buf, sizeof(buf) - 1, 0);
    bool got = false;
    if (n > 0) {
        std::string req(buf, static_cast<size_t>(n));
        std::string rep;
        if (req.find("GET /callback") != 0) {
            rep = make_http_reply(404, "Not Found", "<!doctype html><meta charset=\"utf-8\"><p>not found");
        } else {
            auto p = req.find("token=");
            if (p == std::string::npos) {
                rep = make_http_reply(400, "Bad Request", "<!doctype html><meta charset=\"utf-8\"><p>missing token");
            } else {
                p += 6;
                auto e = req.find_first_of("& \r\n", p);
                out_token = req.substr(p, e == std::string::npos ? std::string::npos : e - p);
                rep = make_http_reply(200, "OK", kSuccessHtml);
                got = true;
            }
        }
        send(cli, rep.data(), static_cast<int>(rep.size()), 0);
    }
    closesocket(cli);
    return got;
}

void LocalCallbackServer::stop() {
    SOCKET s = static_cast<SOCKET>(listen_sock_);
    if (s != INVALID_SOCKET) {
        closesocket(s);
        listen_sock_ = static_cast<uintptr_t>(INVALID_SOCKET);
    }
    port_ = 0;
}

} // namespace hachimi
