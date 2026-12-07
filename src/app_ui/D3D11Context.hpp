#pragma once

#include "../win/WinPrelude.hpp"
#include "../win/WinError.hpp"
#include "../win/WinHandles.hpp"

#include <d3d11.h>
#include <dxgi.h>

#include <cstdint>

namespace spoof::ui {

class D3D11Context {
public:
    D3D11Context() = default;
    ~D3D11Context();

    D3D11Context(const D3D11Context&) = delete;
    D3D11Context& operator=(const D3D11Context&) = delete;

    bool Initialize(HINSTANCE instance, int width, int height, const wchar_t* title, win::WinError& err);
    void Shutdown();

    HWND Hwnd() const { return hwnd_; }
    ID3D11Device* Device() const { return device_.Get(); }
    ID3D11DeviceContext* DeviceContext() { return context_.Get(); }
    IDXGISwapChain* SwapChain() { return swapChain_.Get(); }
    ID3D11RenderTargetView* RenderTarget() const { return renderTarget_.Get(); }
    bool Occluded() const { return occluded_; }

    // Presents one rendered frame; recreates render target on resize and handles occlusion.
    void Present();

private:
    static LRESULT CALLBACK WndProcThunk(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    bool CreateDeviceD3D(HWND hwnd, win::WinError& err);
    void CreateRenderTarget();
    void CleanupRenderTarget();
    void ResizeSwapChain(uint32_t width, uint32_t height);

    HINSTANCE instance_ = nullptr;
    HWND hwnd_ = nullptr;
    std::wstring className_ = L"SpoofUiMainWindowClass";

    win::ComPtr<ID3D11Device> device_;
    win::ComPtr<ID3D11DeviceContext> context_;
    win::ComPtr<IDXGISwapChain> swapChain_;
    win::ComPtr<ID3D11RenderTargetView> renderTarget_;

    uint32_t width_ = 0;
    uint32_t height_ = 0;
    bool resizePending_ = false;
    bool occluded_ = false;
};

} // namespace spoof::ui
