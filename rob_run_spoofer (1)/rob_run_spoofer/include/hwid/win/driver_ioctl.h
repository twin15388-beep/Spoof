// Wire protocol between the user-mode tool and driver/hwid_filter.
//
// Shared by C and C++ builds, so plain types only and no C++ constructs. The
// same file is meant to be included from the WDM driver.
#pragma once

// TARGET_OS is picked up from the Windows headers; this guard only keeps an
// accidental include on a non-Windows build from exploding.
// windows.h first: winioctl.h uses DWORD/ULONG and friends without pulling them
// in itself, so including it alone is a wall of errors.
//
// _KERNEL_MODE matters: a kernel build also defines _WIN32, and pulling the
// user-mode windows.h into a driver is a wall of redefinitions. WDK defines
// _KERNEL_MODE and ntddk.h has everything else (CTL_CODE, FILE_*_ACCESS,
// METHOD_BUFFERED) already.
#if defined(_WIN32) && !defined(_KERNEL_MODE)
#include <windows.h>
#include <winioctl.h>
#endif

#define HWID_DEVICE_NAME L"\\Device\\RobRunHwid"
#define HWID_SYMLINK_NAME L"\\DosDevices\\RobRunHwid"
#define HWID_SYMLINK_PATH L"\\\\.\\RobRunHwid"

#define HWID_MAX_TABLE (64 * 1024)
#define HWID_MAX_PROLOGUE 64

// Input: HWID_SET_TABLE_HEADER followed by original_size bytes of the table as
// the firmware has it, then patched_size bytes of the replacement. Both sizes
// must be equal: the driver overwrites the cached copy in place.
typedef struct _HWID_SET_TABLE_HEADER {
    unsigned long original_size;
    unsigned long patched_size;
    unsigned long reserved;
    unsigned long reserved2;
} HWID_SET_TABLE_HEADER;

typedef struct _HWID_STATUS {
    unsigned long table_loaded;      // patched table accepted
    unsigned long hook_installed;    // detour is live
    unsigned long signature_match;   // a known prologue pattern matched
    unsigned long copies_patched;    // cached table copies overwritten
    unsigned long build;             // ntoskrnl build reported by the driver
    unsigned long prologue_first;    // first 4 bytes of NtQuerySystemInformation
} HWID_STATUS;

// Output: HWID_MAX_PROLOGUE raw bytes of NtQuerySystemInformation's entry, no
// header. This is what the signature table has to be extended with per build.
#define HWID_IOCTL_SET_TABLE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_WRITE_DATA)
#define HWID_IOCTL_PATCH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define HWID_IOCTL_CLEAR \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define HWID_IOCTL_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define HWID_IOCTL_PROLOGUE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
