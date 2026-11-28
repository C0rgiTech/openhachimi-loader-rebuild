#pragma once
// Core subsystem interfaces for reconstructed HachimiLoader 1.4.2

#include <windows.h>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace hachimi {

// --- config.hpp ---
enum class ThemeMode : int { Dark = 0, Light = 1, System = 2 };

struct LoaderConfig {
    bool logging_enabled = false;
    ThemeMode theme = ThemeMode::System;
};

LoaderConfig load_loader_config(const std::wstring& exe_dir);
bool save_loader_config(const std::wstring& exe_dir, const LoaderConfig& cfg);
bool is_system_light_theme();

// --- hwid.hpp ---
struct HwidInfo {
    bool smbios_valid = false;
    std::string uuid;
    std::string sys_vendor;
    std::string sys_product;
    std::string sys_serial;
    std::string board_vendor;
    std::string board_product;
    std::string board_serial;
    std::string bios_vendor;
    std::string bios_version;
    std::string volume_serial;
    std::string disk_serial;
    std::string formatted_hwid; // e.g. XXXXXXXX-XXXXXXXX-XXXXXX
};

bool is_placeholder_serial(const std::string& raw);
HwidInfo collect_hwid();

// --- envgate.hpp ---
bool check_self_environment(std::wstring& out_reason);
bool check_target_environment(DWORD pid, std::wstring& out_reason);
bool is_vm_bios_manufacturer();
std::string collect_tamper_flags(); // returns "clean" or comma-separated flags

// --- http_client.hpp ---
struct HttpResponse {
    int status_code = 0;
    DWORD win32_err = 0;
    std::string body;
    std::string error_stage;
};

HttpResponse winhttp_post_json(const std::wstring& host, uint16_t port,
                               const std::wstring& path, const std::string& json_body,
                               bool use_https = true);
bool winhttp_download_file(const std::wstring& url, const std::wstring& dest_path,
                           std::function<void(uint64_t, uint64_t)> progress_cb = nullptr);

// --- callback_server.hpp ---
class LocalCallbackServer {
public:
    LocalCallbackServer();
    ~LocalCallbackServer();
    bool start(std::string& out_callback_url);
    bool wait_for_token(std::string& out_token, int timeout_ms = 120000);
    void stop();
    uint16_t port() const noexcept { return port_; }
private:
    uintptr_t listen_sock_ = ~uintptr_t(0);
    uint16_t port_ = 0;
};

// --- auth_client.hpp ---
struct SessionState {
    std::string session;
    std::string token;
    int64_t expires = 0;
    int64_t refreshed = 0;
    std::string key;
    int days_left = 0;
    bool valid = false;
};

enum class CloudStatus : int {
    Idle = 0,
    Ready = 1,
    Busy = 2,
    Error = 3
};

bool load_dpapi_state(SessionState& out_state);
bool save_dpapi_state(const SessionState& state);
bool clear_dpapi_state();
bool open_url_in_browser(const std::wstring& url);

// --- logger_jlg2.hpp ---
std::wstring redact_minecraft_cmdline(std::wstring cmdline);
std::string read_machine_guid();
bool derive_jlg2_key(const std::string& machine_guid, const std::string& file_salt, uint8_t out_key[32]);
std::string collect_recent_event_logs(const wchar_t* channel, int max_events = 20);
bool write_jlg2_log(const std::wstring& out_dir, const std::string& plaintext_log, std::wstring& out_file);

// --- mc_scanner.hpp ---
struct MinecraftTarget {
    DWORD pid = 0;
    HWND hwnd = nullptr;
    std::wstring exe_name;
    std::wstring image_path;
    std::wstring window_title;
    std::wstring mc_version;
    std::wstring game_dir;
    std::wstring cmdline_redacted;
    bool is_64bit = true;
};

std::vector<MinecraftTarget> scan_minecraft_targets();
std::vector<std::wstring> scan_local_mc_versions();

// --- injector.hpp ---
struct InjectOptions {
    DWORD target_pid = 0;
    std::wstring jar_path;
    bool watch = true;
    int watch_seconds = 30;
    bool pause_on_exit = false;
    bool list_only = false;
    bool dry_run = false;
};

bool load_embedded_libloader(std::vector<uint8_t>& out_dll);
bool run_injection_pipeline(const InjectOptions& opts,
                            const std::vector<uint8_t>& cloud_hkc2,
                            std::function<void(const std::wstring&)> status_cb);

// --- updater.hpp ---
bool check_update_guard(const std::wstring& exe_dir);
bool write_update_guard(const std::wstring& exe_dir, uint8_t value);
bool extract_embedded_updater(const std::wstring& out_upd_exe);
bool launch_updater_and_exit(const std::wstring& new_exe_path, const std::wstring& target_exe_path);

// --- ui_window.hpp ---
struct AppState {
    std::wstring exe_dir;
    LoaderConfig config;
    HwidInfo hwid;
    SessionState session;
    CloudStatus cloud_status = CloudStatus::Idle;
    std::wstring status_text = L"请输入卡密";
    std::vector<uint8_t> cloud_hkc2;
    std::vector<MinecraftTarget> targets;
    int selected_target = -1;
    int active_tab = 0; // 0=注入, 1=授权, 2=设置
    bool skip_update = false;
};

int run_loader_gui(HINSTANCE hInstance, AppState& state);

} // namespace hachimi
