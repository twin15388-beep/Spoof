// Single-window front end. One exe, nine buttons, no .bat files.
//
// Design note: every button does nothing but re-launch this same exe with
// `--cli <command>` and capture its output into the log box. The work itself
// stays in the CLI paths, which are the ones that get tested by the reports, so
// the GUI cannot drift away from the real behaviour by having its own copy of
// the logic.
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>

#include <cstdio>
#include <string>
#include <vector>

#include "hwid/win/util.hpp"

// Implemented in main.cpp; runs the command line as if it were a console build.
int run_cli(int argc, wchar_t** argv);

namespace {

constexpr int IDC_LOG = 1000;
constexpr int IDC_SPOOF = 1001;
constexpr int IDC_REPORT = 1002;
constexpr int IDC_RESTORE = 1003;
constexpr int IDC_DRV_INSTALL = 1004;
constexpr int IDC_DRV_STATUS = 1005;
constexpr int IDC_SMBIOS_PUSH = 1006;
constexpr int IDC_TESTSIGN = 1007;
constexpr int IDC_CLEAN = 1008;
constexpr int IDC_GAME = 1010;
constexpr int IDC_SELFTEST = 1011;
constexpr int IDC_HINT = 1009;

HWND g_log = nullptr;
HWND g_hint = nullptr;
bool g_busy = false;

std::wstring self_path() {
    wchar_t buf[MAX_PATH] = {};
    ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return buf;
}

std::wstring self_dir() {
    std::wstring p = self_path();
    const size_t slash = p.find_last_of(L'\\');
    return slash == std::wstring::npos ? std::wstring(L".") : p.substr(0, slash);
}

void append(const std::wstring& text) {
    if (g_log == nullptr) return;
    const int len = ::GetWindowTextLengthW(g_log);
    ::SendMessageW(g_log, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    std::wstring t = text;
    for (auto& ch : t) {
        if (ch == L'\n') ch = L'\r';
    }
    // CRLF: the edit control wants both, so every LF is doubled up.
    std::wstring crlf;
    crlf.reserve(t.size() * 2);
    for (const wchar_t ch : t) {
        if (ch == L'\r') {
            crlf += L"\r\n";
        } else {
            crlf += ch;
        }
    }
    ::SendMessageW(g_log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(crlf.c_str()));
    ::SendMessageW(g_log, EM_SCROLLCARET, 0, 0);
    // Let the window repaint while a long step is running.
    MSG msg;
    while (::PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }
}

struct StepResult {
    unsigned long code = 1;
    long long ms = 0;
    size_t bytes = 0;
    bool started = false;
};

// Runs `args` against this exe with stdout+stderr redirected to a temp file, then
// prints that file into the log. Returns the child's exit code.
unsigned long run_step(const std::wstring& args) {
    wchar_t temp_dir[MAX_PATH] = {};
    ::GetTempPathW(MAX_PATH, temp_dir);
    const std::wstring out_file = std::wstring(temp_dir) + L"rob_run_gui_out.txt";
    ::DeleteFileW(out_file.c_str());

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE h = ::CreateFileW(out_file.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        append(L"[не открывается временный файл]\r\n");
        return 1;
    }

    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = h;
    si.hStdError = h;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};
    std::wstring cmdline = L"\"" + self_path() + L"\" " + args;
    // CreateProcessW may write into the buffer, so it has to be mutable storage.
    std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(L'\0');

    unsigned long code = 1;
    const auto t0 = ::GetTickCount64();
    if (::CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                         nullptr, nullptr, &si, &pi)) {
        ::WaitForSingleObject(pi.hProcess, INFINITE);
        ::GetExitCodeProcess(pi.hProcess, &code);
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);
    } else {
        append(L"[не запускается дочерний процесс]\r\n");
    }
    ::CloseHandle(h);
    const auto elapsed = static_cast<long long>(::GetTickCount64() - t0);

    size_t bytes_read = 0;
    HANDLE rd = ::CreateFileW(out_file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (rd != INVALID_HANDLE_VALUE) {
        std::string data;
        char buf[4096];
        DWORD got = 0;
        while (::ReadFile(rd, buf, sizeof buf, &got, nullptr) && got > 0) {
            data.append(buf, got);
        }
        ::CloseHandle(rd);
        bytes_read = data.size();
        append(hwid::win::to_wide(data));
        if (data.empty() || data.back() != '\n') append(L"\r\n");
    }
    ::DeleteFileW(out_file.c_str());

    // The line below is the whole point: it turns "it was instant" into a number.
    const double kb = static_cast<double>(bytes_read) / 1024.0;
    wchar_t line[256];
    std::swprintf(line, 256, L"[%s] %lld мс, код %lu, вывод %.1f КБ\r\n",
                  (code == 0 && bytes_read > 0) ? L"ок" : L"!!", elapsed, code, kb);
    append(line);
    return code;
}

void set_busy(bool busy) {
    g_busy = busy;
    ::EnableWindow(::GetDlgItem(::GetActiveWindow(), IDC_SPOOF), !busy);
    ::SetWindowTextW(g_hint, busy ? L"работаю, не закрывай окно..." : L"готов");
}

void on_spoof() {
    append(L"=== СПУФ ===\r\n");
    const std::wstring sys = self_dir() + L"\\hwid_filter.sys";
    const DWORD attr = ::GetFileAttributesW(sys.c_str());
    const bool have_driver = attr != INVALID_FILE_ATTRIBUTES;

    run_step(L"--cli stop-ac");
    run_step(L"--cli apply");
    run_step(L"--cli rename");
    run_step(L"--cli clean");
    run_step(L"--cli netreset");
    if (have_driver) {
        run_step(L"--cli driver push");
    } else {
        append(L"драйвер не найден рядом с exe: SMBIOS останется оригинальным\r\n");
    }
    append(L"\r\n=== ГОТОВО. ПЕРЕЗАГРУЗИ ПК, ПОТОМ ЖМИ \"ОТЧЁТ\" ===\r\n");
}

void on_report() {
    append(L"=== ОТЧЁТ ===\r\n");
    const unsigned long code = run_step(L"--cli collect");
    if (code == 0) {
        append(L"zip лежит рядом с exe. Его и отправляй.\r\n");
    } else {
        append(L"сборка отчёта завершилась с ошибкой, смотри вывод выше\r\n");
    }
}

void on_button(int id) {
    if (g_busy) return;
    switch (id) {
        case IDC_SPOOF:
            set_busy(true);
            on_spoof();
            set_busy(false);
            break;
        case IDC_REPORT:
            set_busy(true);
            on_report();
            set_busy(false);
            break;
        case IDC_RESTORE:
            set_busy(true);
            append(L"=== ОТКАТ ===\r\n");
            run_step(L"--cli restore");
            set_busy(false);
            break;
        case IDC_DRV_INSTALL:
            set_busy(true);
            append(L"=== ЗАГРУЗКА ДРАЙВЕРА ===\r\n");
            run_step(L"--cli svc-install");
            set_busy(false);
            break;
        case IDC_DRV_STATUS:
            set_busy(true);
            append(L"=== СТАТУС ДРАЙВЕРА ===\r\n");
            run_step(L"--cli driver status");
            set_busy(false);
            break;
        case IDC_SMBIOS_PUSH:
            set_busy(true);
            append(L"=== SMBIOS -> ДРАЙВЕР ===\r\n");
            run_step(L"--cli driver push");
            set_busy(false);
            break;
        case IDC_TESTSIGN:
            set_busy(true);
            append(L"=== ТЕСТОВЫЙ РЕЖИМ ===\r\n");
            run_step(L"--cli testsigning on");
            set_busy(false);
            break;
        case IDC_GAME: {
            set_busy(true);
            append(L"=== ОСТАТКИ ИГРЫ ===\r\n");
            run_step(L"--cli gameclean");
            append(L"\r\n");
            const int answer = ::MessageBoxW(
                ::GetActiveWindow(),
                L"Удалить всё найденное?\n\nПосле этого надо будет проверить файлы игры в Steam\n"
                L"(свойства → установленные файлы → проверить целостность).",
                L"Подтверждение", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2);
            if (answer == IDYES) {
                run_step(L"--cli gameclean --yes");
            } else {
                append(L"удаление отменено\r\n");
            }
            set_busy(false);
            break;
        }
        case IDC_SELFTEST:
            set_busy(true);
            append(L"=== САМОПРОВЕРКА ===\r\n");
            run_step(L"--cli selftest");
            append(L"\r\nЕсли ниже каждой строки видно [ок], значит кнопки реально работают,\r\n"
                   L"а скорость - это просто скорость.\r\n");
            set_busy(false);
            break;
        case IDC_CLEAN:
            set_busy(true);
            append(L"=== ОЧИСТКА ===\r\n");
            run_step(L"--cli clean");
            set_busy(false);
            break;
        default:
            break;
    }
}

HFONT ui_font() {
    static HFONT font = nullptr;
    if (font == nullptr) {
        font = ::CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                             OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    }
    return font;
}

void layout(HWND hwnd) {
    RECT rc{};
    ::GetClientRect(hwnd, &rc);
    const int pad = 12;
    const int btn_w = 168;
    const int btn_h = 34;
    const int gap = 8;

    int x = pad;
    int y = pad;
    struct Item {
        int id;
        const wchar_t* text;
    };
    const Item buttons[] = {
        {IDC_SPOOF, L"1. СПУФНУТЬ"},
        {IDC_DRV_STATUS, L"2. СТАТУС ДРАЙВЕРА"},
        {IDC_REPORT, L"3. ОТЧЁТ (zip)"},
        {IDC_DRV_INSTALL, L"4. ЗАГРУЗИТЬ ДРАЙВЕР"},
        {IDC_SMBIOS_PUSH, L"5. SMBIOS В ДРАЙВЕР"},
        {IDC_TESTSIGN, L"6. ТЕСТ. РЕЖИМ ON"},
        {IDC_RESTORE, L"7. ОТКАТ"},
        {IDC_CLEAN, L"8. ОЧИСТКА"},
        {IDC_GAME, L"9. ОСТАТКИ ИГРЫ"},
        {IDC_SELFTEST, L"10. САМОПРОВЕРКА"},
    };
    for (const auto& b : buttons) {
        HWND h = ::GetDlgItem(hwnd, b.id);
        if (h == nullptr) {
            h = ::CreateWindowExW(0, L"BUTTON", b.text,
                                  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP, x, y, btn_w,
                                  btn_h, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(b.id)),
                                  nullptr, nullptr);
            ::SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(ui_font()), TRUE);
        } else {
            ::MoveWindow(h, x, y, btn_w, btn_h, TRUE);
        }
        y += btn_h + gap;
    }

    // Reboot hint under the buttons.
    if (g_hint == nullptr) {
        g_hint = ::CreateWindowExW(0, L"STATIC", L"готов",
                                   WS_CHILD | WS_VISIBLE | SS_LEFT, x, y + 4, btn_w * 2, 40,
                                   hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_HINT)),
                                   nullptr, nullptr);
        ::SendMessageW(g_hint, WM_SETFONT, reinterpret_cast<WPARAM>(ui_font()), TRUE);
    }
    ::MoveWindow(g_hint, x, y + 4, btn_w, 48, TRUE);

    const int log_x = pad + btn_w + pad * 2;
    const int log_w = rc.right - log_x - pad;
    const int log_h = rc.bottom - pad * 2;
    if (g_log == nullptr) {
        g_log = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                  WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY |
                                      ES_AUTOVSCROLL,
                                  log_x, pad, log_w, log_h, hwnd,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LOG)), nullptr,
                                  nullptr);
        ::SendMessageW(g_log, WM_SETFONT, reinterpret_cast<WPARAM>(ui_font()), TRUE);
    } else {
        ::MoveWindow(g_log, log_x, pad, log_w, log_h, TRUE);
    }
}

LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            layout(hwnd);
            append(L"ROB RUN spoofer\r\n");
            append(L"Порядок: 1) тестовый режим 2) перезагрузка 3) загрузить драйвер\r\n");
            append(L"4) СПУФНУТЬ 5) перезагрузка 6) ОТЧЁТ и прислать zip\r\n");
            append(L"Кнопка 9 ищет остатки игры: покажет список, спросит, потом удалит.\r\n");
            append(L"Кнопка 10 - самопроверка: админ, служба, пути, время. Начинай с неё.\r\n");
            append(L"----------------------------------------\r\n");
            return 0;
        case WM_SIZE:
            layout(hwnd);
            return 0;
        case WM_COMMAND:
            if (HIWORD(wp) == BN_CLICKED) {
                const int id = LOWORD(wp);
                if (id == IDCANCEL) {
                    ::DestroyWindow(hwnd);
                    return 0;
                }
                on_button(id);
                return 0;
            }
            return 0;
        case WM_CLOSE:
            if (g_busy) return 0;  // do not close in the middle of a step
            ::DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            ::PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return ::DefWindowProcW(hwnd, msg, wp, lp);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    int argc = 0;
    wchar_t** argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
    if (argv == nullptr) return 1;

    // Console mode: the GUI re-launches itself this way for every button.
    for (int i = 1; i < argc; ++i) {
        if (std::wstring(argv[i]) == L"--cli") {
            const int rc = run_cli(argc, argv);
            ::LocalFree(argv);
            return rc;
        }
    }

    // Everything here needs administrator rights, so ask once at startup.
    if (!hwid::win::is_elevated()) {
        const std::wstring exe = self_path();
        const HINSTANCE res =
            ::ShellExecuteW(nullptr, L"runas", exe.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        ::LocalFree(argv);
        return reinterpret_cast<INT_PTR>(res) > 32 ? 0 : 1;
    }
    ::LocalFree(argv);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = instance;
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"RobRunSpooferWindow";
    wc.hIcon = ::LoadIconW(nullptr, IDI_APPLICATION);
    if (::RegisterClassExW(&wc) == 0) return 1;

    HWND hwnd = ::CreateWindowExW(0, wc.lpszClassName, L"ROB RUN spoofer",
                                  WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 900, 560,
                                  nullptr, nullptr, instance, nullptr);
    if (hwnd == nullptr) return 1;

    ::ShowWindow(hwnd, show == 0 ? SW_SHOWNORMAL : show);
    ::UpdateWindow(hwnd);

    MSG msg{};
    while (::GetMessageW(&msg, nullptr, 0, 0) > 0) {
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }
    return 0;
}
