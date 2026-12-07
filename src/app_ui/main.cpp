#include "D3D11Context.hpp"
#include "MenuWindow.hpp"

#include "../win/Privileges.hpp"
#include "../win/WinError.hpp"
#include "backends/imgui_impl_win32.h"

#include <shellapi.h>
#include <cstring>
#include <filesystem>

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    using namespace spoof;
    using namespace spoof::ui;

    if (!win::IsProcessElevated()) {
        ::MessageBoxW(nullptr,
            L"Spoof нужно запускать от имени администратора\n"
            L"(чтение SMBIOS/UEFI, запись в HKLM, блокировка томов и защищённое хранилище бэкапов).\n\n"
            L"Нажмите правой кнопкой по SpoofUi.exe -> «Запуск от имени администратора».",
            L"Spoof — требуются права администратора", MB_ICONERROR | MB_OK);
        return 1;
    }

    win::ComApartmentGuard com(true);
    if (!com.Ok()) {
        const auto err = win::MakeHresult("CoInitializeEx(STA)", com.Result());
        const auto msg = win::Utf8ToWide(err.Describe()).value_or(L"COM initialization failed");
        ::MessageBoxW(nullptr, msg.c_str(), L"Spoof - Initialization error", MB_ICONERROR | MB_OK);
        return 1;
    }

    std::filesystem::path configOverride;
    int argc = 0;
    LPWSTR* argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
    if (argv != nullptr) {
        for (int i = 1; i + 1 < argc; ++i) {
            if (std::wcscmp(argv[i], L"--config-dir") == 0) {
                configOverride = argv[i + 1];
                break;
            }
        }
        ::LocalFree(argv);
    }

    ImGui_ImplWin32_EnableDpiAwareness();
    D3D11Context d3d;
    win::WinError err;
    if (!d3d.Initialize(hInstance, 1040, 760, L"Spoof — Hardware Identifier Manager (Administrator)", err)) {
        const auto msg = win::Utf8ToWide(err.Describe()).value_or(L"D3D11 initialization failed");
        ::MessageBoxW(nullptr, msg.c_str(), L"Spoof - D3D11 error", MB_ICONERROR | MB_OK);
        return 1;
    }

    MenuWindow menu;
    if (!menu.Initialize(d3d, configOverride, err)) {
        const auto msg = win::Utf8ToWide(err.Describe()).value_or(L"ImGui initialization failed");
        ::MessageBoxW(nullptr, msg.c_str(), L"Spoof - UI error", MB_ICONERROR | MB_OK);
        return 1;
    }

    MSG msg{};
    while (msg.message != WM_QUIT) {
        if (::PeekMessageW(&msg, nullptr, 0u, 0u, PM_REMOVE)) {
            ::TranslateMessage(&msg);
            ::DispatchMessageW(&msg);
            continue;
        }
        if (d3d.Occluded()) {
            ::Sleep(20);
            continue;
        }
        menu.RenderFrame();
        d3d.Present();
    }

    menu.Shutdown();
    d3d.Shutdown();
    return static_cast<int>(msg.wParam);
}
