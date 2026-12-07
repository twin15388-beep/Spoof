/*
 * Minimal kernel declarations for building hwid_filter.c without the WDK.
 *
 * Why this file exists: the WDK brings ntddk.h plus ntoskrnl.lib. Neither is
 * strictly required to produce a working .sys - what is required is correct
 * declarations and an import library for the kernel exports. The import library
 * is generated from driver/ntoskrnl.def with dlltool, and this header supplies
 * the types and prototypes for exactly the functions that are imported.
 *
 * Rules that keep this honest:
 *  - Only what hwid_filter.c actually calls is declared. Anything missing shows
 *    up as a compile error, not as a silent ABI mismatch.
 *  - Structures whose layout matters (UNICODE_STRING, DEVICE_OBJECT, IRP) are
 *    declared with explicit padding so a wrong field offset cannot hide.
 *  - Spinlock entry points are the real exported ones: KeAcquireSpinLock is a
 *    WDM macro over KeAcquireSpinLockRaiseToDpc, and KeReleaseSpinLock is a
 *    macro over KeReleaseSpinLockFromDpcLevel + KeLowerIrql.
 *
 * Built with: x86_64-w64-mingw32-gcc -mno-red-zone -fno-stack-protector
 * NOT compiled against the real WDK. If the WDK is available, prefer
 * driver/hwid_filter.vcxproj: that path is the supported one.
 */
#pragma once

#include <stddef.h>  /* wchar_t */

/* ---------------------------------------------------------------- types --- */

typedef void VOID, *PVOID;
typedef unsigned char UCHAR, *PUCHAR, BOOLEAN, *PBOOLEAN;
typedef unsigned short USHORT, *PUSHORT;
typedef short SHORT, *PSHORT;
typedef unsigned long ULONG, *PULONG;
typedef long LONG, *PLONG;
typedef long long LONGLONG;
typedef unsigned long long ULONGLONG, *PULONGLONG;
typedef unsigned long long ULONG_PTR;
typedef unsigned long long SIZE_T;
typedef long NTSTATUS, *PNTSTATUS;
typedef unsigned char KIRQL, *PKIRQL;
typedef wchar_t WCHAR, *PWCHAR, *PWSTR, *PCWSTR;

#ifndef TRUE
#define TRUE 1
#define FALSE 0
#endif

#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001L)
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#define STATUS_END_OF_FILE ((NTSTATUS)0xC0000011L)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#define STATUS_INVALID_DEVICE_STATE ((NTSTATUS)0xC0000184L)
#define STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007AL)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)

/* ----------------------------------------------------------------- mdl ---- */

typedef struct _MDL {
    struct _MDL* Next;
    SHORT Size;
    SHORT MdlFlags;
    struct _EPROCESS* Process;
    PVOID MappedSystemVa;
    PVOID StartVa;
    ULONG ByteCount;
    ULONG ByteOffset;
} MDL, *PMDL;

#define MDL_MAPPED_TO_SYSTEM_VA 0x0001
#define MDL_PAGES_LOCKED 0x0002
#define MDL_SOURCE_IS_NONPAGED_POOL 0x0004
#define MDL_ALLOCATED_FIXED_SIZE 0x0008

#define MmGetMdlVirtualAddress(m) ((PVOID)((PUCHAR)((m)->StartVa) + (m)->ByteOffset))
#define MmGetMdlByteCount(m) ((m)->ByteCount)

typedef enum _MODE { KernelMode, UserMode } MODE;
typedef enum _LOCK_OPERATION { IoReadAccess, IoWriteAccess, IoModifyAccess } LOCK_OPERATION;
typedef enum _MEMORY_CACHING_TYPE { MmNonCached, MmCached, MmWriteCombined } MEMORY_CACHING_TYPE;
typedef enum _MM_PAGE_PRIORITY { LowPagePriority, NormalPagePriority = 16, HighPagePriority = 32 } MM_PAGE_PRIORITY;

#define MdlMappingNoExecute 0x40000000

/* --------------------------------------------------------- unicode str ---- */

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING* PCUNICODE_STRING;

/* ------------------------------------------------------------ spinlock ---- */

typedef struct _KSPIN_LOCK {
    ULONG_PTR Lock;
} KSPIN_LOCK, *PKSPIN_LOCK;

/* ------------------------------------------------------------- objects ---- */

typedef struct _DEVICE_OBJECT {
    SHORT Type;
    USHORT Size;
    LONG ReferenceCount;
    struct _DRIVER_OBJECT* DriverObject;
    struct _DEVICE_OBJECT* NextDevice;
    struct _DEVICE_OBJECT* AttachedDevice;
    struct _IRP* CurrentIrp;
    struct _IO_TIMER* Timer;
    ULONG Flags;
    ULONG Characteristics;
    PVOID Vpb;
    PVOID DeviceExtension;
    ULONG DeviceType;
    /* The rest of the structure is irrelevant here; nothing past this point is
       read by this driver. */
} DEVICE_OBJECT, *PDEVICE_OBJECT;

#define DO_BUFFERED_IO 0x00000004
#define DO_DEVICE_INITIALIZING 0x00000080
#define FILE_DEVICE_UNKNOWN 0x00000022
#define FILE_ANY_ACCESS 0
#define FILE_READ_DATA 0x0001
#define FILE_WRITE_DATA 0x0002
#define METHOD_BUFFERED 0
#define METHOD_NEITHER 3
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))

typedef struct _IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef struct _IRP {
    SHORT Type;
    USHORT Size;
    PMDL MdlAddress;
    ULONG Flags;
    union {
        struct _IRP* MasterIrp;
        LONG IrpCount;
        PVOID SystemBuffer;
    } AssociatedIrp;
    /* LIST_ENTRY ThreadListEntry, IoStatus, RequestorMode and the rest follow in
       the real structure. IoStatus is reached through the offsets below only. */
    struct {
        ULONG_PTR Reserved1;
        ULONG_PTR Reserved2;
    } Reserved;
    IO_STATUS_BLOCK IoStatus;
    char RequestorMode;
    BOOLEAN PendingReturned;
    char StackCount;
    char CurrentLocation;
    BOOLEAN Cancel;
    KIRQL CancelIrql;
    char ApcEnvironment;
    UCHAR AllocationFlags;
    PIO_STATUS_BLOCK UserIosb;
    PVOID UserEvent;
    PVOID Overlay;
    PVOID CancelRoutine;
    PVOID UserBuffer;
} IRP, *PIRP;

typedef struct _IO_STACK_LOCATION {
    UCHAR MajorFunction;
    UCHAR MinorFunction;
    UCHAR Flags;
    UCHAR Control;
    union {
        struct {
            ULONG OutputBufferLength;
            ULONG InputBufferLength;
            ULONG IoControlCode;
            PVOID Type3InputBuffer;
        } DeviceIoControl;
        struct {
            ULONG Length;
            ULONG Key;
            ULONGLONG ByteOffset;
        } Read;
    } Parameters;
    PDEVICE_OBJECT DeviceObject;
    PVOID FileObject;
    PVOID CompletionRoutine;
    PVOID Context;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

#define IRP_MJ_CREATE 0x00
#define IRP_MJ_CLOSE 0x02
#define IRP_MJ_DEVICE_CONTROL 0x0e

#define IO_NO_INCREMENT 0

typedef NTSTATUS (*PDRIVER_DISPATCH)(PDEVICE_OBJECT, PIRP);

typedef struct _DRIVER_OBJECT {
    SHORT Type;
    SHORT Size;
    PDEVICE_OBJECT DeviceObject;
    ULONG Flags;
    PVOID DriverStart;
    ULONG DriverSize;
    PVOID DriverSection;
    PVOID DriverExtension;
    UNICODE_STRING DriverName;
    PUNICODE_STRING HardwareDatabase;
    PVOID FastIoDispatch;
    PVOID DriverInit;
    PVOID DriverStartIo;
    VOID (*DriverUnload)(struct _DRIVER_OBJECT*);
    PDRIVER_DISPATCH MajorFunction[28];
} DRIVER_OBJECT, *PDRIVER_OBJECT;

typedef struct _RTL_OSVERSIONINFOW {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW, *PRTL_OSVERSIONINFOW;

#define PAGE_SIZE 0x1000

/* ---------------------------------------------------------- prototypes ---- */

void RtlZeroMemory(void* Destination, SIZE_T Length);
void RtlCopyMemory(void* Destination, const void* Source, SIZE_T Length);
BOOLEAN RtlEqualMemory(const void* Source1, const void* Source2, SIZE_T Length);
void RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);
NTSTATUS RtlGetVersion(PRTL_OSVERSIONINFOW VersionInformation);

PVOID MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);

KIRQL KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock);
void KeReleaseSpinLockFromDpcLevel(PKSPIN_LOCK SpinLock);
void KeLowerIrql(KIRQL NewIrql);
void KeMemoryBarrier(VOID);

PVOID ExAllocatePoolWithTag(int PoolType, SIZE_T NumberOfBytes, ULONG Tag);
void ExFreePoolWithTag(PVOID P, ULONG Tag);
#define NonPagedPool 0

NTSTATUS IoCreateDevice(PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize,
                        PUNICODE_STRING DeviceName, ULONG DeviceType, ULONG DeviceCharacteristics,
                        BOOLEAN Exclusive, PDEVICE_OBJECT* DeviceObject);
NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName);
NTSTATUS IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName);
void IoDeleteDevice(PDEVICE_OBJECT DeviceObject);
void IoCompleteRequest(PIRP Irp, KIRQL PriorityBoost);
PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP Irp);

PMDL IoAllocateMdl(PVOID VirtualAddress, ULONG Length, BOOLEAN SecondaryBuffer,
                   BOOLEAN ChargeQuota, PIRP Irp);
void IoFreeMdl(PMDL Mdl);
void MmProbeAndLockPages(PMDL MemoryDescriptorList, MODE AccessMode, LOCK_OPERATION Operation);
void MmUnlockPages(PMDL MemoryDescriptorList);
PVOID MmMapLockedPagesSpecifyCache(PMDL MemoryDescriptorList, MODE AccessMode,
                                   MEMORY_CACHING_TYPE CacheType, PVOID RequestedAddress,
                                   BOOLEAN BugCheckOnFailure, ULONG Priority);
void MmUnmapLockedPages(PVOID BaseAddress, PMDL MemoryDescriptorList);

void ProbeForWrite(PVOID Address, SIZE_T Length, ULONG Alignment);
void ProbeForRead(const VOID* Address, SIZE_T Length, ULONG Alignment);
void ExRaiseStatus(NTSTATUS Status);

/* WDM treats these as macros; the exported entry points have different names. */
#define KeInitializeSpinLock(l) ((l)->Lock = 0)
#define KeAcquireSpinLock(l, p) (*(p) = KeAcquireSpinLockRaiseToDpc(l))
#define KeReleaseSpinLock(l, newirql)   \
    do {                                \
        KeReleaseSpinLockFromDpcLevel(l); \
        KeLowerIrql(newirql);           \
    } while (0)

#define UNREFERENCED_PARAMETER(p) ((void)(p))
