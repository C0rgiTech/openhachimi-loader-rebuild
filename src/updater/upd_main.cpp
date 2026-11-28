// Reconstructed from RCDATA_102_upd.exe (EP=0x1420, SHA256=49bb9ff5...)
// Self-updater helper: waits for parent PID, replaces target exe, relaunches with --updated, self-deletes.

#include <windows.h>
#include <shellapi.h>
#include <string>

static void schedule_self_delete() {
    wchar_t self_path[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, self_path, MAX_PATH) == 0) return;

    std::wstring cmd = L"cmd.exe /c ping -n 3 127.0.0.1 >nul & del /f /q \"";
    cmd += self_path;
    cmd += L"\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv || argc < 4) {
        if (argv) LocalFree(argv);
        return 1;
    }

    const DWORD parent_pid = static_cast<DWORD>(_wtoi(argv[1]));
    const std::wstring new_exe    = argv[2];
    const std::wstring target_exe = argv[3];
    LocalFree(argv);

    if (parent_pid != 0) {
        HANDLE hParent = OpenProcess(SYNCHRONIZE, FALSE, parent_pid);
        if (hParent) {
            WaitForSingleObject(hParent, 15000);
            CloseHandle(hParent);
        }
    }

    bool moved = false;
    for (int attempt = 0; attempt < 30; ++attempt) {
        if (MoveFileExW(new_exe.c_str(), target_exe.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
            moved = true;
            break;
        }
        Sleep(200);
    }

    if (moved) {
        std::wstring relaunch = L"\"" + target_exe + L"\" --updated";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, relaunch.data(), nullptr, nullptr, FALSE,
                           0, nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    schedule_self_delete();
    return moved ? 0 : 2;
}
