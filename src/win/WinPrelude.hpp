#pragma once

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

// winsock2.h must precede windows.h so iphlpapi.h / iptypes.h do not pull in winsock.h (Microsoft Learn).
#include <winsock2.h>
#include <windows.h>
// Under WIN32_LEAN_AND_MEAN the MSVC SDK omits OLE/COM declarations from windows.h
// (CoTaskMemFree, CoInitializeEx, VARIANT/VariantInit/VariantClear, SafeArray*). Include explicitly.
#include <objbase.h>
#include <combaseapi.h>
#include <oleauto.h>
