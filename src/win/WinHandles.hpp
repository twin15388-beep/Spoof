#pragma once

#include "WinPrelude.hpp"

#include <setupapi.h>
#include <wtypes.h>

#include <utility>

namespace spoof::win {

class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(Normalize(h)) {}
    ~UniqueHandle() { Reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : h_(other.Release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HANDLE Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }
    HANDLE* Put() {
        Reset();
        return &h_;
    }
    HANDLE Release() {
        HANDLE h = h_;
        h_ = nullptr;
        return h;
    }
    void Reset(HANDLE h = nullptr) {
        h = Normalize(h);
        if (h_ != nullptr) {
            ::CloseHandle(h_);
        }
        h_ = h;
    }

private:
    static HANDLE Normalize(HANDLE h) { return h == INVALID_HANDLE_VALUE ? nullptr : h; }
    HANDLE h_ = nullptr;
};

class UniqueHKey {
public:
    UniqueHKey() = default;
    explicit UniqueHKey(HKEY k) : k_(k) {}
    ~UniqueHKey() { Reset(); }

    UniqueHKey(const UniqueHKey&) = delete;
    UniqueHKey& operator=(const UniqueHKey&) = delete;
    UniqueHKey(UniqueHKey&& other) noexcept : k_(other.Release()) {}
    UniqueHKey& operator=(UniqueHKey&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HKEY Get() const { return k_; }
    explicit operator bool() const { return k_ != nullptr; }
    HKEY* Put() {
        Reset();
        return &k_;
    }
    HKEY Release() {
        HKEY k = k_;
        k_ = nullptr;
        return k;
    }
    void Reset(HKEY k = nullptr) {
        if (k_ != nullptr) {
            ::RegCloseKey(k_);
        }
        k_ = k;
    }

private:
    HKEY k_ = nullptr;
};

class UniqueHDevInfo {
public:
    UniqueHDevInfo() = default;
    explicit UniqueHDevInfo(HDEVINFO h) : h_(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
    ~UniqueHDevInfo() { Reset(); }

    UniqueHDevInfo(const UniqueHDevInfo&) = delete;
    UniqueHDevInfo& operator=(const UniqueHDevInfo&) = delete;
    UniqueHDevInfo(UniqueHDevInfo&& other) noexcept : h_(other.Release()) {}
    UniqueHDevInfo& operator=(UniqueHDevInfo&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HDEVINFO Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }
    HDEVINFO Release() {
        HDEVINFO h = h_;
        h_ = nullptr;
        return h;
    }
    void Reset(HDEVINFO h = nullptr) {
        if (h_ != nullptr) {
            ::SetupDiDestroyDeviceInfoList(h_);
        }
        h_ = (h == INVALID_HANDLE_VALUE) ? nullptr : h;
    }

private:
    HDEVINFO h_ = nullptr;
};

class UniqueMutex {
public:
    UniqueMutex() = default;
    explicit UniqueMutex(HANDLE h, bool owned) : h_(h), owned_(owned) {}
    ~UniqueMutex() { Reset(); }

    UniqueMutex(const UniqueMutex&) = delete;
    UniqueMutex& operator=(const UniqueMutex&) = delete;
    UniqueMutex(UniqueMutex&& other) noexcept : h_(other.h_), owned_(other.owned_) {
        other.h_ = nullptr;
        other.owned_ = false;
    }
    UniqueMutex& operator=(UniqueMutex&& other) noexcept {
        if (this != &other) {
            Reset();
            h_ = other.h_;
            owned_ = other.owned_;
            other.h_ = nullptr;
            other.owned_ = false;
        }
        return *this;
    }

    explicit operator bool() const { return h_ != nullptr && owned_; }
    bool OwnsLock() const { return owned_; }
    void Reset() {
        if (h_ != nullptr) {
            if (owned_) {
                ::ReleaseMutex(h_);
            }
            ::CloseHandle(h_);
        }
        h_ = nullptr;
        owned_ = false;
    }

private:
    HANDLE h_ = nullptr;
    bool owned_ = false;
};

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    ~ComPtr() { Reset(); }

    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ComPtr(ComPtr&& other) noexcept : p_(other.p_) { other.p_ = nullptr; }
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            Reset();
            p_ = other.p_;
            other.p_ = nullptr;
        }
        return *this;
    }

    T* Get() const { return p_; }
    T* operator->() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
    T** Put() {
        Reset();
        return &p_;
    }
    void** PutVoid() {
        Reset();
        return reinterpret_cast<void**>(&p_);
    }
    void Reset(T* p = nullptr) {
        if (p_ != nullptr) {
            p_->Release();
        }
        p_ = p;
    }

private:
    T* p_ = nullptr;
};

class CoTaskMemBuffer {
public:
    CoTaskMemBuffer() = default;
    explicit CoTaskMemBuffer(void* p) : p_(p) {}
    ~CoTaskMemBuffer() { Reset(); }
    CoTaskMemBuffer(const CoTaskMemBuffer&) = delete;
    CoTaskMemBuffer& operator=(const CoTaskMemBuffer&) = delete;
    CoTaskMemBuffer(CoTaskMemBuffer&& other) noexcept : p_(other.p_) { other.p_ = nullptr; }
    CoTaskMemBuffer& operator=(CoTaskMemBuffer&& other) noexcept {
        if (this != &other) {
            Reset();
            p_ = other.p_;
            other.p_ = nullptr;
        }
        return *this;
    }
    void** Put() {
        Reset();
        return &p_;
    }
    void* Get() const { return p_; }
    void Reset(void* p = nullptr) {
        if (p_ != nullptr) ::CoTaskMemFree(p_);
        p_ = p;
    }

private:
    void* p_ = nullptr;
};

class LocalFreeBuffer {
public:
    LocalFreeBuffer() = default;
    explicit LocalFreeBuffer(HLOCAL p) : p_(p) {}
    ~LocalFreeBuffer() { Reset(); }
    LocalFreeBuffer(const LocalFreeBuffer&) = delete;
    LocalFreeBuffer& operator=(const LocalFreeBuffer&) = delete;
    LocalFreeBuffer(LocalFreeBuffer&& other) noexcept : p_(other.p_) { other.p_ = nullptr; }
    LocalFreeBuffer& operator=(LocalFreeBuffer&& other) noexcept {
        if (this != &other) {
            Reset();
            p_ = other.p_;
            other.p_ = nullptr;
        }
        return *this;
    }
    HLOCAL* Put() {
        Reset();
        return &p_;
    }
    HLOCAL Get() const { return p_; }
    void Reset(HLOCAL p = nullptr) {
        if (p_ != nullptr) ::LocalFree(p_);
        p_ = p;
    }

private:
    HLOCAL p_ = nullptr;
};

class UniqueScHandle {
public:
    UniqueScHandle() = default;
    explicit UniqueScHandle(SC_HANDLE h) : h_(h) {}
    ~UniqueScHandle() { Reset(); }
    UniqueScHandle(const UniqueScHandle&) = delete;
    UniqueScHandle& operator=(const UniqueScHandle&) = delete;
    UniqueScHandle(UniqueScHandle&& other) noexcept : h_(other.h_) { other.h_ = nullptr; }
    UniqueScHandle& operator=(UniqueScHandle&& other) noexcept {
        if (this != &other) {
            Reset();
            h_ = other.h_;
            other.h_ = nullptr;
        }
        return *this;
    }
    SC_HANDLE Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }
    void Reset() {
        if (h_ != nullptr) ::CloseServiceHandle(h_);
        h_ = nullptr;
    }

private:
    SC_HANDLE h_ = nullptr;
};

class UniqueFindHandle {
public:
    UniqueFindHandle() = default;
    explicit UniqueFindHandle(HANDLE h) : h_(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
    ~UniqueFindHandle() { Reset(); }
    UniqueFindHandle(const UniqueFindHandle&) = delete;
    UniqueFindHandle& operator=(const UniqueFindHandle&) = delete;
    UniqueFindHandle(UniqueFindHandle&& other) noexcept : h_(other.h_) { other.h_ = nullptr; }
    UniqueFindHandle& operator=(UniqueFindHandle&& other) noexcept {
        if (this != &other) {
            Reset();
            h_ = other.h_;
            other.h_ = nullptr;
        }
        return *this;
    }
    HANDLE Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }
    void Reset() {
        if (h_ != nullptr) ::FindClose(h_);
        h_ = nullptr;
    }

private:
    HANDLE h_ = nullptr;
};

class VariantGuard {
public:
    VariantGuard() { ::VariantInit(&v_); }
    ~VariantGuard() { ::VariantClear(&v_); }
    VariantGuard(const VariantGuard&) = delete;
    VariantGuard& operator=(const VariantGuard&) = delete;
    VARIANT* Put() {
        ::VariantClear(&v_);
        ::VariantInit(&v_);
        return &v_;
    }
    const VARIANT& Get() const { return v_; }

private:
    VARIANT v_{};
};

} // namespace spoof::win
