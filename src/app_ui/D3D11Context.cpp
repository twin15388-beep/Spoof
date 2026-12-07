#include "D3D11Context.hpp"

#include "backends/imgui_impl_win32.h"

#include <iterator>

// imgui_impl_win32.h intentionally wraps this declaration in `#if 0` and instructs callers to copy it.
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace spoof::ui {

// Set by MenuWindow while a transaction worker is active so WM_CLOSE cannot kill an in-flight apply.
static bool s_transactionBusy = false;
void SetWindowCloseBlocked(bool blocked) { s_transactionBusy = blocked; }

LRESULT CALLBACK D3D11Context::WndProcThunk(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_NCCREATE) {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        auto* self = static_cast<D3D11Context*>(cs->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
    }
    auto* self = reinterpret_cast<D3D11Context*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (self != nullptr) {
        return self->WndProc(hwnd, msg, wParam, lParam);
    }
    return ::DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT D3D11Context::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wParam, lParam)) {
        return 1;
    }
    switch (msg) {
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        mmi->ptMinTrackSize.x = 920;
        mmi->ptMinTrackSize.y = 680;
        return 0;
    }
    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED && device_ && swapChain_) {
            const uint32_t w = static_cast<uint32_t>(LOWORD(lParam));
            const uint32_t h = static_cast<uint32_t>(HIWORD(lParam));
            if (w > 0 && h > 0 && (w != width_ || h != height_)) {
                width_ = w;
                height_ = h;
                resizePending_ = true;
            }
        }
        return 0;
    case WM_DPICHANGED: {
        const auto* suggested = reinterpret_cast<const RECT*>(lParam);
        ::SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                       suggested->right - suggested->left, suggested->bottom - suggested->top,
                       SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_SYSCOMMAND:
        if ((wParam & 0xFFF0u) == SC_KEYMENU) {
            return 0; // Disable ALT application menu beep
        }
        break;
    case WM_CLOSE:
        if (s_transactionBusy) {
            ::MessageBoxW(hwnd,
                L"Сейчас выполняется операция (Применение / Откат / Восстановление).\n\n"
                L"Дождитесь её завершения, чтобы журнал и проверка значений записались корректно.",
                L"Spoof — идёт операция", MB_ICONWARNING | MB_OK);
            return 0;
        }
        ::DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        ::PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool D3D11Context::Initialize(HINSTANCE instance, int width, int height, const wchar_t* title, win::WinError& err) {
    instance_ = instance;
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = &D3D11Context::WndProcThunk;
    wc.hInstance = instance;
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = ::LoadIconW(nullptr, IDI_APPLICATION);
    wc.hIconSm = ::LoadIconW(nullptr, IDI_APPLICATION);
    wc.lpszClassName = className_.c_str();
    if (::RegisterClassExW(&wc) == 0 && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        err = win::MakeLastError("RegisterClassExW", ::GetLastError());
        return false;
    }

    hwnd_ = ::CreateWindowExW(0, className_.c_str(), title, WS_OVERLAPPEDWINDOW,
                              CW_USEDEFAULT, CW_USEDEFAULT, width, height,
                              nullptr, nullptr, instance, this);
    if (hwnd_ == nullptr) {
        err = win::MakeLastError("CreateWindowExW", ::GetLastError());
        return false;
    }
    if (!CreateDeviceD3D(hwnd_, err)) {
        return false;
    }

    ::ShowWindow(hwnd_, SW_SHOWDEFAULT);
    ::UpdateWindow(hwnd_);
    return true;
}

bool D3D11Context::CreateDeviceD3D(HWND hwnd, win::WinError& err) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT createFlags = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
#if defined(_DEBUG) && !defined(__MINGW32__)
    createFlags |= D3D11_CREATE_DEVICE_DEBUG;
#endif
    constexpr D3D_FEATURE_LEVEL kLevels[] = {
        D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0
    };
    D3D_FEATURE_LEVEL achieved{};
    HRESULT hr = E_FAIL;
    for (size_t i = 0; i < 2; ++i) {
        hr = ::D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createFlags,
            kLevels, static_cast<UINT>(std::size(kLevels)), D3D11_SDK_VERSION,
            &sd, swapChain_.Put(), device_.Put(), &achieved, context_.Put());
        if (SUCCEEDED(hr)) break;
#if defined(_DEBUG) && !defined(__MINGW32__)
        if (hr == DXGI_ERROR_SDK_COMPONENT_MISSING) {
            createFlags &= ~D3D11_CREATE_DEVICE_DEBUG;
            continue;
        }
#endif
        break;
    }
    if (FAILED(hr)) {
        err = win::MakeHresult("D3D11CreateDeviceAndSwapChain", hr);
        return false;
    }
    CreateRenderTarget();
    RECT rc{};
    ::GetClientRect(hwnd, &rc);
    width_ = static_cast<uint32_t>(rc.right - rc.left);
    height_ = static_cast<uint32_t>(rc.bottom - rc.top);
    return true;
}

void D3D11Context::CreateRenderTarget() {
    win::ComPtr<ID3D11Texture2D> backBuffer;
    if (swapChain_ && SUCCEEDED(swapChain_->GetBuffer(0, IID_PPV_ARGS(backBuffer.Put())))) {
        device_->CreateRenderTargetView(backBuffer.Get(), nullptr, renderTarget_.Put());
    }
}

void D3D11Context::CleanupRenderTarget() {
    renderTarget_.Reset();
}

void D3D11Context::ResizeSwapChain(uint32_t width, uint32_t height) {
    if (!swapChain_) return;
    CleanupRenderTarget();
    swapChain_->ResizeBuffers(0, width, height, DXGI_FORMAT_UNKNOWN, 0);
    CreateRenderTarget();
}

void D3D11Context::Present() {
    if (resizePending_) {
        resizePending_ = false;
        ResizeSwapChain(width_, height_);
    }
    const HRESULT hr = swapChain_->Present(1, 0);
    occluded_ = (hr == DXGI_STATUS_OCCLUDED);
}

void D3D11Context::Shutdown() {
    CleanupRenderTarget();
    swapChain_.Reset();
    if (context_) context_->ClearState();
    context_.Reset();
    device_.Reset();
    if (hwnd_ != nullptr) {
        ::DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
    if (instance_ != nullptr) {
        ::UnregisterClassW(className_.c_str(), instance_);
        instance_ = nullptr;
    }
}

D3D11Context::~D3D11Context() {
    Shutdown();
}

} // namespace spoof::ui
