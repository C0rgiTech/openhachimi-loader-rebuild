// Reconstructed from HachimiLoader.exe @ RVA 0x0028d0, 0x00a500, 0x016aa0 .. 0x01b740
// GDI+ / DWM 3-tab Win32 UI matching HachimiLoader 1.4.2 ("注入" / "授权" / "设置").

#include "hachimi/subsystems.hpp"
#include <dwmapi.h>
#include <gdiplus.h>

#include <algorithm>
#include <cstdio>
#include <memory>
#include <thread>

namespace hachimi {

static Gdiplus::PrivateFontCollection* g_font_collection = nullptr;
static AppState* g_app = nullptr;

// Reconstructed from ui_load_memory_font @ 0x0028d0
static bool load_memory_font_resource(int res_id) {
    if (!g_font_collection) g_font_collection = new Gdiplus::PrivateFontCollection();
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(res_id), RT_RCDATA);
    if (!hRes) return false;
    DWORD sz = SizeofResource(nullptr, hRes);
    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem || sz == 0) return false;
    void* ptr = LockResource(hMem);
    if (!ptr) return false;
    return g_font_collection->AddMemoryFont(ptr, static_cast<INT>(sz)) == Gdiplus::Ok;
}

static bool use_light_palette(const LoaderConfig& cfg) {
    if (cfg.theme == ThemeMode::Light) return true;
    if (cfg.theme == ThemeMode::Dark)  return false;
    return is_system_light_theme();
}

static void add_round_rect(Gdiplus::GraphicsPath& path, Gdiplus::RectF r, float radius) {
    float d = radius * 2.0f;
    path.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
    path.AddArc(r.X + r.Width - d, r.Y, d, d, 270.0f, 90.0f);
    path.AddArc(r.X + r.Width - d, r.Y + r.Height - d, d, d, 0.0f, 90.0f);
    path.AddArc(r.X, r.Y + r.Height - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

static void paint_loader_ui(HWND hwnd, HDC hdc, int w, int h) {
    if (!g_app) return;
    const bool light = use_light_palette(g_app->config);

    Gdiplus::Bitmap backbuf(w, h, PixelFormat32bppARGB);
    Gdiplus::Graphics g(&backbuf);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

    const Gdiplus::Color cBg      = light ? Gdiplus::Color(255, 224, 227, 231) : Gdiplus::Color(255, 16, 18, 22);
    const Gdiplus::Color cSide    = light ? Gdiplus::Color(255, 238, 241, 245) : Gdiplus::Color(255, 22, 25, 31);
    const Gdiplus::Color cCard    = light ? Gdiplus::Color(255, 244, 246, 249) : Gdiplus::Color(255, 28, 32, 39);
    const Gdiplus::Color cText    = light ? Gdiplus::Color(255, 24, 28, 34)    : Gdiplus::Color(255, 234, 238, 244);
    const Gdiplus::Color cSub     = light ? Gdiplus::Color(255, 118, 126, 138) : Gdiplus::Color(255, 136, 145, 158);
    const Gdiplus::Color cAccent  = Gdiplus::Color(255, 38, 148, 178);
    const Gdiplus::Color cTabSel  = light ? Gdiplus::Color(255, 206, 229, 236) : Gdiplus::Color(255, 32, 58, 70);

    g.Clear(cBg);

    // Sidebar
    const float side_w = 240.0f;
    Gdiplus::SolidBrush bSide(cSide);
    g.FillRectangle(&bSide, 0.0f, 0.0f, side_w, static_cast<float>(h));

    // Brand badge ("H" gradient rounded square)
    {
        Gdiplus::GraphicsPath logo;
        add_round_rect(logo, Gdiplus::RectF(24, 28, 44, 44), 11);
        Gdiplus::LinearGradientBrush lgb(Gdiplus::PointF(24, 28), Gdiplus::PointF(68, 72),
                                         Gdiplus::Color(255, 76, 108, 235), Gdiplus::Color(255, 32, 166, 205));
        g.FillPath(&lgb, &logo);
    }

    Gdiplus::FontFamily ff(L"Microsoft YaHei UI");
    Gdiplus::Font fLogo(&ff, 20.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
    Gdiplus::Font fTitle(&ff, 22.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
    Gdiplus::Font fH2(&ff, 15.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
    Gdiplus::Font fBody(&ff, 13.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
    Gdiplus::Font fSmall(&ff, 11.5f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);

    Gdiplus::SolidBrush bWhite(Gdiplus::Color(255, 255, 255, 255));
    Gdiplus::SolidBrush bText(cText);
    Gdiplus::SolidBrush bSub(cSub);
    Gdiplus::SolidBrush bAccent(cAccent);

    g.DrawString(L"H", -1, &fLogo, Gdiplus::PointF(37, 36), &bWhite);
    g.DrawString(L"Hachimi", -1, &fTitle, Gdiplus::PointF(80, 28), &bText);
    g.DrawString(L"LOADER 1.4.2", -1, &fSmall, Gdiplus::PointF(81, 56), &bSub);

    // Sidebar navigation buttons
    static constexpr const wchar_t* kTabs[] = { L"注入", L"授权", L"设置" };
    for (int i = 0; i < 3; ++i) {
        Gdiplus::RectF r(16.0f, 128.0f + i * 56.0f, side_w - 32.0f, 44.0f);
        if (g_app->active_tab == i) {
            Gdiplus::GraphicsPath p;
            add_round_rect(p, r, 10.0f);
            Gdiplus::SolidBrush bSel(cTabSel);
            g.FillPath(&bSel, &p);
        }
        g.DrawString(kTabs[i], -1, &fH2, Gdiplus::PointF(r.X + 24.0f, r.Y + 12.0f),
                     g_app->active_tab == i ? &bAccent : &bText);
    }

    // Main content area
    const float cx = side_w + 28.0f;
    const float cw = static_cast<float>(w) - cx - 28.0f;
    Gdiplus::SolidBrush bCard(cCard);

    if (g_app->active_tab == 0) {
        g.DrawString(L"注入游戏", -1, &fTitle, Gdiplus::PointF(cx, 26), &bText);
        g.DrawString(L"选择一个正在运行的 Minecraft 进程", -1, &fBody, Gdiplus::PointF(cx, 58), &bSub);

        Gdiplus::GraphicsPath card;
        add_round_rect(card, Gdiplus::RectF(cx, 96, cw, static_cast<float>(h) - 180.0f), 14.0f);
        g.FillPath(&bCard, &card);

        if (g_app->targets.empty()) {
            g.DrawString(L"未检测到正在运行的 Minecraft（点击此处刷新列表）", -1, &fBody,
                         Gdiplus::PointF(cx + 24, 140), &bSub);
        } else {
            for (size_t i = 0; i < g_app->targets.size() && i < 8; ++i) {
                const auto& t = g_app->targets[i];
                std::wstring row = t.exe_name + L"  ·  PID " + std::to_wstring(t.pid)
                                 + (t.is_64bit ? L"  ·  64 位" : L"  ·  32 位")
                                 + (t.mc_version.empty() ? L"" : (L"  ·  " + t.mc_version));
                g.DrawString(row.c_str(), -1, &fBody,
                             Gdiplus::PointF(cx + 24, 124.0f + i * 36.0f), &bText);
            }
        }
        g.DrawString((L"状态: " + g_app->status_text).c_str(), -1, &fBody,
                     Gdiplus::PointF(cx, static_cast<float>(h) - 56.0f), &bSub);
    } else if (g_app->active_tab == 1) {
        g.DrawString(L"授权验证", -1, &fTitle, Gdiplus::PointF(cx, 26), &bText);
        g.DrawString(L"输入许可密钥或通过浏览器完成授权", -1, &fBody, Gdiplus::PointF(cx, 58), &bSub);

        Gdiplus::GraphicsPath card;
        add_round_rect(card, Gdiplus::RectF(cx, 96, std::min(cw, 540.0f), 320.0f), 14.0f);
        g.FillPath(&bCard, &card);

        std::wstring hwid_w(g_app->hwid.formatted_hwid.begin(), g_app->hwid.formatted_hwid.end());
        g.DrawString(g_app->session.valid ? L"已激活" : L"未激活", -1, &fH2,
                     Gdiplus::PointF(cx + 28, 124), &bAccent);
        g.DrawString(g_app->status_text.c_str(), -1, &fBody, Gdiplus::PointF(cx + 28, 160), &bText);
        g.DrawString((L"HWID  " + hwid_w).c_str(), -1, &fBody, Gdiplus::PointF(cx + 28, 210), &bSub);

        // Browser verify button
        Gdiplus::GraphicsPath btn;
        add_round_rect(btn, Gdiplus::RectF(cx + 28, 330, std::min(cw - 56.0f, 480.0f), 46.0f), 10.0f);
        Gdiplus::LinearGradientBrush btnBrush(Gdiplus::PointF(cx + 28, 330), Gdiplus::PointF(cx + 500, 376),
                                              Gdiplus::Color(255, 62, 108, 218), Gdiplus::Color(255, 22, 148, 178));
        g.FillPath(&btnBrush, &btn);
        g.DrawString(L"浏览器验证", -1, &fH2, Gdiplus::PointF(cx + 220, 342), &bWhite);
    } else {
        g.DrawString(L"设置", -1, &fTitle, Gdiplus::PointF(cx, 26), &bText);
        g.DrawString(L"客户端行为与日志选项", -1, &fBody, Gdiplus::PointF(cx, 58), &bSub);

        Gdiplus::GraphicsPath card;
        add_round_rect(card, Gdiplus::RectF(cx, 96, cw, 120.0f), 14.0f);
        g.FillPath(&bCard, &card);

        g.DrawString(L"日志记录", -1, &fH2, Gdiplus::PointF(cx + 24, 122), &bText);
        g.DrawString(g_app->config.logging_enabled ? L"已开启（写入 AES-256-GCM 加密 JLG2 日志）"
                                                   : L"不写入任何日志文件",
                     -1, &fBody, Gdiplus::PointF(cx + 24, 152), &bSub);
    }

    Gdiplus::Graphics screen(hdc);
    screen.DrawImage(&backbuf, 0, 0);
}

static LRESULT CALLBACK loader_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        paint_loader_ui(hwnd, hdc, rc.right - rc.left, rc.bottom - rc.top);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_LBUTTONDOWN: {
        int x = static_cast<short>(LOWORD(lp));
        int y = static_cast<short>(HIWORD(lp));
        if (g_app && x >= 16 && x <= 224) {
            for (int i = 0; i < 3; ++i) {
                if (y >= 128 + i * 56 && y <= 172 + i * 56) {
                    g_app->active_tab = i;
                    if (i == 0) g_app->targets = scan_minecraft_targets();
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
            }
        }
        if (g_app && g_app->active_tab == 0 && x > 260) {
            g_app->targets = scan_minecraft_targets();
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (g_app && g_app->active_tab == 2 && x > 260 && y >= 96 && y <= 216) {
            g_app->config.logging_enabled = !g_app->config.logging_enabled;
            save_loader_config(g_app->exe_dir, g_app->config);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int run_loader_gui(HINSTANCE hInstance, AppState& state) {
    g_app = &state;
    Gdiplus::GdiplusStartupInput gsi;
    ULONG_PTR gdiToken = 0;
    Gdiplus::GdiplusStartup(&gdiToken, &gsi, nullptr);

    load_memory_font_resource(103);
    load_memory_font_resource(104);

    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.style         = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc   = loader_wndproc;
    wc.hInstance     = hInstance;
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"HachimiLoader";
    RegisterClassExW(&wc);

    const int w = 960, h = 620;
    const int sx = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
    const int sy = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;
    HWND hwnd = CreateWindowExW(0, L"HachimiLoader", L"Hachimi Loader",
                                WS_OVERLAPPEDWINDOW & ~WS_THICKFRAME & ~WS_MAXIMIZEBOX,
                                sx, sy, w, h, nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) {
        Gdiplus::GdiplusShutdown(gdiToken);
        return 1;
    }

    BOOL dark = !use_light_palette(state.config);
    DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));

    state.targets = scan_minecraft_targets();
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    delete g_font_collection;
    g_font_collection = nullptr;
    Gdiplus::GdiplusShutdown(gdiToken);
    return static_cast<int>(msg.wParam);
}

} // namespace hachimi
