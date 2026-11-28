// Reconstructed from assets/hachimi/native/hachimi.dll (SHA256=32c9f86d...)
// Clean-room JNI native library implementing ALL 13 native methods:
//   - ClassHelper:       registerNative, registerCrypt, registerGuard, nRegisterOverlay, nHash64, nGuardCheck
//   - EnvironmentHelper: supported, create, attach, blit, hide, destroy, isExcluded
// Imports strictly limited to GDI32, USER32, KERNEL32 (zero networking/registry/file I/O).

#include <jni.h>
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <string>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

namespace {

struct OverlayContext {
    HWND     hwnd      = nullptr;
    HDC      mem_dc    = nullptr;
    HBITMAP  dib       = nullptr;
    HGDIOBJ  old_bmp   = nullptr;
    uint32_t* pixels   = nullptr;
    int      width     = 0;
    int      height    = 0;
    bool     excluded  = false;
};

static ATOM g_overlay_atom = 0;

static LRESULT CALLBACK overlay_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_NCHITTEST) return HTTRANSPARENT;
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static bool ensure_overlay_class() {
    if (g_overlay_atom) return true;
    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = overlay_wndproc;
    wc.hInstance     = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"HachimiObsOverlay";
    g_overlay_atom   = RegisterClassExW(&wc);
    return g_overlay_atom != 0;
}

static bool resize_dib(OverlayContext* ctx, int w, int h) {
    if (ctx->width == w && ctx->height == h && ctx->dib) return true;
    if (ctx->mem_dc) {
        if (ctx->old_bmp) SelectObject(ctx->mem_dc, ctx->old_bmp);
        if (ctx->dib) DeleteObject(ctx->dib);
        DeleteDC(ctx->mem_dc);
        ctx->mem_dc = nullptr; ctx->dib = nullptr; ctx->old_bmp = nullptr; ctx->pixels = nullptr;
    }
    if (w <= 0 || h <= 0) return false;

    HDC screen_dc = GetDC(nullptr);
    ctx->mem_dc = CreateCompatibleDC(screen_dc);
    ReleaseDC(nullptr, screen_dc);
    if (!ctx->mem_dc) return false;

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth       = w;
    bmi.bmiHeader.biHeight      = -h; // top-down
    bmi.bmiHeader.biPlanes      = 1;
    bmi.bmiHeader.biBitCount    = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    ctx->dib = CreateDIBSection(ctx->mem_dc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!ctx->dib || !bits) return false;
    ctx->old_bmp = SelectObject(ctx->mem_dc, ctx->dib);
    ctx->pixels  = static_cast<uint32_t*>(bits);
    ctx->width   = w;
    ctx->height  = h;
    return true;
}

static int scan_debugger_processes() {
    int score = 0;
    if (IsDebuggerPresent()) score |= 1;
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) score |= 2;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return score;

    static constexpr const wchar_t* kBlacklist[] = {
        L"x64dbg.exe", L"x32dbg.exe", L"ollydbg.exe", L"idaq.exe", L"idaq64.exe",
        L"ida.exe", L"ida64.exe", L"windbg.exe", L"cdb.exe", L"ntsd.exe",
        L"dnspy.exe", L"cheatengine-x86_64.exe", L"processhacker.exe",
        L"procmon.exe", L"procmon64.exe", L"api_monitor.exe", L"apimonitor-x64.exe",
        L"frida-server.exe"
    };

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring nm(pe.szExeFile);
            std::transform(nm.begin(), nm.end(), nm.begin(),
                           [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
            for (const wchar_t* b : kBlacklist) {
                if (nm == b) { score |= 4; break; }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return score;
}

} // namespace

extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    return JNI_VERSION_1_8;
}

JNIEXPORT void JNICALL HachimiBindCore() {}

// --- ClassHelper JNI exports ---
JNIEXPORT void JNICALL
Java_net_minecraftforge_common_internal_util_ClassHelper_registerNative(JNIEnv*, jclass, jclass) {}

JNIEXPORT void JNICALL
Java_net_minecraftforge_common_internal_util_ClassHelper_registerCrypt(JNIEnv*, jclass, jclass) {}

JNIEXPORT void JNICALL
Java_net_minecraftforge_common_internal_util_ClassHelper_registerGuard(JNIEnv*, jclass, jclass) {}

JNIEXPORT void JNICALL
Java_net_minecraftforge_common_internal_util_ClassHelper_nRegisterOverlay(JNIEnv*, jclass, jclass) {}

JNIEXPORT jlong JNICALL
Java_net_minecraftforge_common_internal_util_ClassHelper_nHash64(JNIEnv* env, jclass, jbyteArray data, jlong seed) {
    if (!data) return seed;
    jsize len = env->GetArrayLength(data);
    jbyte* elems = env->GetByteArrayElements(data, nullptr);
    if (!elems) return seed;
    uint64_t h = static_cast<uint64_t>(seed) ^ 0x14650fb0739d0383ULL;
    for (jsize i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(elems[i]);
        h *= 0x00000100000001b3ULL;
    }
    env->ReleaseByteArrayElements(data, elems, JNI_ABORT);
    return static_cast<jlong>(h);
}

JNIEXPORT jint JNICALL
Java_net_minecraftforge_common_internal_util_ClassHelper_nGuardCheck(JNIEnv*, jclass) {
    return static_cast<jint>(scan_debugger_processes());
}

// --- EnvironmentHelper (OBS Overlay) JNI exports ---
JNIEXPORT jboolean JNICALL
Java_net_minecraftforge_common_internal_util_EnvironmentHelper_supported(JNIEnv*, jclass) {
    HMODULE hUser = GetModuleHandleW(L"user32.dll");
    return (hUser && GetProcAddress(hUser, "SetWindowDisplayAffinity")) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL
Java_net_minecraftforge_common_internal_util_EnvironmentHelper_create(JNIEnv*, jclass, jint w, jint h) {
    if (!ensure_overlay_class()) return 0;
    auto* ctx = new OverlayContext();
    ctx->hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
        L"HachimiObsOverlay", L"", WS_POPUP, 0, 0, w > 0 ? w : 1, h > 0 ? h : 1,
        nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!ctx->hwnd) { delete ctx; return 0; }
    ctx->excluded = (SetWindowDisplayAffinity(ctx->hwnd, WDA_EXCLUDEFROMCAPTURE) != FALSE);
    resize_dib(ctx, w > 0 ? w : 1, h > 0 ? h : 1);
    return reinterpret_cast<jlong>(ctx);
}

JNIEXPORT jboolean JNICALL
Java_net_minecraftforge_common_internal_util_EnvironmentHelper_attach(JNIEnv*, jclass, jlong handle, jlong parent_hwnd, jint w, jint h) {
    auto* ctx = reinterpret_cast<OverlayContext*>(handle);
    if (!ctx || !ctx->hwnd) return JNI_FALSE;
    HWND target = reinterpret_cast<HWND>(parent_hwnd);
    POINT pt{ 0, 0 };
    if (target && IsWindow(target)) {
        ClientToScreen(target, &pt);
        RECT rc{};
        if (GetClientRect(target, &rc)) {
            if (w <= 0) w = rc.right - rc.left;
            if (h <= 0) h = rc.bottom - rc.top;
        }
    }
    resize_dib(ctx, w, h);
    SetWindowPos(ctx->hwnd, HWND_TOPMOST, pt.x, pt.y, w, h, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_net_minecraftforge_common_internal_util_EnvironmentHelper_blit(JNIEnv* env, jclass, jlong handle, jintArray argb, jint w, jint h) {
    auto* ctx = reinterpret_cast<OverlayContext*>(handle);
    if (!ctx || !ctx->hwnd || !argb || w <= 0 || h <= 0) return JNI_FALSE;
    if (!resize_dib(ctx, w, h)) return JNI_FALSE;

    const jsize count = w * h;
    if (env->GetArrayLength(argb) < count) return JNI_FALSE;
    env->GetIntArrayRegion(argb, 0, count, reinterpret_cast<jint*>(ctx->pixels));

    POINT src_pt{ 0, 0 };
    SIZE  sz{ w, h };
    BLENDFUNCTION bf{ AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    BOOL ok = UpdateLayeredWindow(ctx->hwnd, nullptr, nullptr, &sz, ctx->mem_dc, &src_pt, 0, &bf, ULW_ALPHA);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_net_minecraftforge_common_internal_util_EnvironmentHelper_hide(JNIEnv*, jclass, jlong handle) {
    auto* ctx = reinterpret_cast<OverlayContext*>(handle);
    if (!ctx || !ctx->hwnd) return JNI_FALSE;
    ShowWindow(ctx->hwnd, SW_HIDE);
    return JNI_TRUE;
}

JNIEXPORT void JNICALL
Java_net_minecraftforge_common_internal_util_EnvironmentHelper_destroy(JNIEnv*, jclass, jlong handle) {
    auto* ctx = reinterpret_cast<OverlayContext*>(handle);
    if (!ctx) return;
    if (ctx->hwnd) DestroyWindow(ctx->hwnd);
    if (ctx->mem_dc) {
        if (ctx->old_bmp) SelectObject(ctx->mem_dc, ctx->old_bmp);
        if (ctx->dib) DeleteObject(ctx->dib);
        DeleteDC(ctx->mem_dc);
    }
    delete ctx;
}

JNIEXPORT jboolean JNICALL
Java_net_minecraftforge_common_internal_util_EnvironmentHelper_isExcluded(JNIEnv*, jclass, jlong handle) {
    auto* ctx = reinterpret_cast<OverlayContext*>(handle);
    return (ctx && ctx->excluded) ? JNI_TRUE : JNI_FALSE;
}

} // extern "C"
