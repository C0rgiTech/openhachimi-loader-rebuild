// Reconstructed from HachimiLoader.exe @ RVA 0x025180 (wWinMain)
// Entry point supporting both GUI mode and CLI flags:
//   --updated, --pid <N>, --jar <path>, --list, --watch, --no-watch, --no-pause, --check

#include "hachimi/subsystems.hpp"
#include <shellapi.h>
#include <cstdio>
#include <cstdlib>

static std::wstring get_exe_dir() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring s(buf, n);
    auto sep = s.find_last_of(L"\\/");
    return (sep == std::wstring::npos) ? L"." : s.substr(0, sep);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    SetProcessDPIAware();

    hachimi::AppState state;
    state.exe_dir = get_exe_dir();
    state.config  = hachimi::load_loader_config(state.exe_dir);
    state.hwid    = hachimi::collect_hwid();
    hachimi::load_dpapi_state(state.session);
    if (state.session.valid) {
        state.status_text = L"已激活（本地会话已恢复）";
    }

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    hachimi::InjectOptions cli;
    bool cli_mode = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring a(argv[i]);
        if (a == L"--updated") {
            state.skip_update = true;
        } else if (a == L"--list") {
            cli.list_only = true; cli_mode = true;
        } else if (a == L"--check") {
            cli.dry_run = true; cli_mode = true;
        } else if (a == L"--watch") {
            cli.watch = true;
        } else if (a == L"--no-watch") {
            cli.watch = false;
        } else if (a == L"--no-pause") {
            cli.pause_on_exit = false;
        } else if (a == L"--pid" && i + 1 < argc) {
            cli.target_pid = static_cast<DWORD>(_wtoi(argv[++i]));
            cli_mode = true;
        } else if (a == L"--jar" && i + 1 < argc) {
            cli.jar_path = argv[++i];
            cli_mode = true;
        }
    }
    if (argv) LocalFree(argv);

    if (cli_mode) {
        if (cli.list_only) {
            auto targets = hachimi::scan_minecraft_targets();
            std::wprintf(L"Found %zu Minecraft target(s)\n", targets.size());
            for (const auto& t : targets) {
                std::wprintf(L"  PID=%lu  %ls  ver=%ls\n", t.pid, t.exe_name.c_str(), t.mc_version.c_str());
            }
            return 0;
        }
        bool ok = hachimi::run_injection_pipeline(cli, state.cloud_hkc2, [](const std::wstring& msg) {
            std::wprintf(L"%ls\n", msg.c_str());
        });
        if (cli.pause_on_exit) std::system("pause");
        return ok ? 0 : 1;
    }

    return hachimi::run_loader_gui(hInstance, state);
}
