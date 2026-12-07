/* Minimal WDM stub: only what hwid_filter.c touches. Not a WDK replacement,
   just enough surface for the compiler to catch real mistakes. */
#pragma once
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

typedef unsigned char UCHAR, *PUCHAR, BOOLEAN;
typedef unsigned long ULONG, *PULONG;
typedef unsigned long long ULONGLONG;
typedef long NTSTATUS;
typedef void VOID;
typedef uint64_t ULONG_PTR;
typedef void *PVOID;
typedef size_t SIZE_T;
typedef unsigned char KIRQL;
typedef uint32_t POOL_FLAGS;
typedef struct _MDL *PMDL;
typedef struct _KSPIN_LOCK { unsigned char x; } KSPIN_LOCK;
typedef struct _UNICODE_STRING { unsigned short Length, MaximumLength; wchar_t *Buffer; } UNICODE_STRING, *PUNICODE_STRING;
typedef struct _RTL_OSVERSIONINFOW { unsigned long dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; wchar_t szCSDVersion[128]; } RTL_OSVERSIONINFOW, *PRTL_OSVERSIONINFOW;
typedef struct _IO_STATUS_BLOCK { NTSTATUS Status; ULONG_PTR Information; } IO_STATUS_BLOCK;
typedef struct _DEVICE_OBJECT { unsigned long Flags; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _IRP {
    struct { PVOID SystemBuffer; } AssociatedIrp;
    IO_STATUS_BLOCK IoStatus;
    char *Tail;
} IRP, *PIRP;
typedef struct _IO_STACK_LOCATION {
    union {
        struct { ULONG OutputBufferLength; ULONG InputBufferLength; ULONG IoControlCode; } DeviceIoControl;
    } Parameters;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;
typedef NTSTATUS (*PDRIVER_DISPATCH)(PDEVICE_OBJECT, PIRP);
typedef struct _DRIVER_OBJECT {
    PDEVICE_OBJECT DeviceObject;
    PDRIVER_DISPATCH MajorFunction[28];
    void (*DriverUnload)(struct _DRIVER_OBJECT *);
} DRIVER_OBJECT, *PDRIVER_OBJECT;

#define FILE_ANY_ACCESS 0
#define FILE_READ_DATA 1
#define FILE_WRITE_DATA 2
#define METHOD_BUFFERED 0
#define METHOD_NEITHER 3
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define STATUS_INVALID_DEVICE_STATE ((NTSTATUS)0xC0000184)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009A)
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)
#define STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007A)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001)
#define POOL_FLAG_NON_PAGED 0x40ull
#define POOL_FLAG_NON_PAGED_EXECUTE 0x80ull
#define FILE_DEVICE_UNKNOWN 0x22
#define IRP_MJ_CREATE 0
#define IRP_MJ_CLOSE 2
#define IRP_MJ_DEVICE_CONTROL 14
#define DO_BUFFERED_IO 0x04
#define DO_DEVICE_INITIALIZING 0x80
#define PAGE_SIZE 4096
#define KernelMode 0
#define IoReadAccess 0
#define MmCached 1
#define NormalPagePriority 0x20
#define MdlMappingNoExecute 0x40000000
#define IO_NO_INCREMENT 0
#define EXCEPTION_EXECUTE_HANDLER 1
#ifndef FALSE
#define FALSE 0
#define TRUE 1
#endif
#define NULL_PTR 0
#define UNREFERENCED_PARAMETER(p) ((void)(p))
#define __try
#define __except(x) if (0)

void RtlZeroMemory(void *, SIZE_T);
void RtlCopyMemory(void *, const void *, SIZE_T);
BOOLEAN RtlEqualMemory(const void *, const void *, SIZE_T);
void RtlInitUnicodeString(PUNICODE_STRING, const wchar_t *);
NTSTATUS RtlGetVersion(PRTL_OSVERSIONINFOW);
void KeInitializeSpinLock(KSPIN_LOCK *);
void KeAcquireSpinLock(KSPIN_LOCK *, KIRQL *);
void KeReleaseSpinLock(KSPIN_LOCK *, KIRQL);
void KeMemoryBarrier(void);
PVOID MmGetSystemRoutineAddress(PUNICODE_STRING);
NTSTATUS IoCreateDevice(PDRIVER_OBJECT, ULONG, PUNICODE_STRING, ULONG, ULONG, BOOLEAN, PDEVICE_OBJECT *);
NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING, PUNICODE_STRING);
NTSTATUS IoDeleteSymbolicLink(PUNICODE_STRING);
void IoDeleteDevice(PDEVICE_OBJECT);
void IoCompleteRequest(PIRP, unsigned char);
PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP);
PMDL IoAllocateMdl(PVOID, ULONG, BOOLEAN, BOOLEAN, void *);
void IoFreeMdl(PMDL);
void MmProbeAndLockPages(PMDL, unsigned char, unsigned char);
void MmUnlockPages(PMDL);
PVOID MmMapLockedPagesSpecifyCache(PMDL, unsigned char, unsigned char, PVOID, BOOLEAN, ULONG);
void MmUnmapLockedPages(PVOID, PMDL);
PVOID ExAllocatePool2(POOL_FLAGS, SIZE_T, ULONG);
void ExFreePoolWithTag(PVOID, ULONG);
