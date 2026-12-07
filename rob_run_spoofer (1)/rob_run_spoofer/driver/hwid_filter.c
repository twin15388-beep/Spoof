/*
 * hwid_filter - kernel half of rob_run_spoofer.
 *
 * STATUS: NOT COMPILED, NOT LOADED, NOT TESTED. There is no WDK in the
 * environment this was written in. Treat it as a reviewed draft: build it, then
 * run it in a VM snapshot before it touches a working machine.
 *
 * Shape of the thing, and why:
 *
 *   The user-mode tool produces two buffers of identical byte length: the SMBIOS
 *   data exactly as the firmware published it (RawSMBIOSData: 8-byte header plus
 *   the structure table) and a spoofed one where every replaced string occupies
 *   the same number of bytes as the value it replaced. Equal length is the whole
 *   trick - it means nothing about sizes has to change anywhere downstream.
 *
 *   Delivery is a detour on NtQuerySystemInformation (exported by ntoskrnl, found
 *   through MmGetSystemRoutineAddress). For SystemFirmwareTableInformation with
 *   provider 'RSMB' the handler answers from the spoofed buffer instead of the
 *   cached firmware copy. Every other class and provider goes to the original
 *   through a trampoline.
 *
 *   PrologueLength is NOT guessed. It comes from g_Signatures, which is empty on
 *   purpose and only gets a row after the real bytes were dumped from a target
 *   build (HWID_IOCTL_PROLOGUE returns them) and the instruction boundary was
 *   confirmed. A guessed length corrupts the next instruction and bugchecks the
 *   machine. With no match the driver accepts the table, reports
 *   signature_match = 0, and installs nothing - failing closed is the point.
 *
 * Build: WDK 10.0.22621+, VS2022, Empty WDM Driver, km/x64. Loading an unsigned
 * driver needs test signing (bcdedit /set setsigning... see driver/README.md) or a
 * properly attested signature.
 */
#if defined(HWID_BUILD_MINGW)
// No WDK: driver/ntddk_min.h declares exactly what this file calls, and the
// import library is generated from driver/ntoskrnl.def.
#include "ntddk_min.h"
#else
#include <ntddk.h>
#endif

#include "../include/hwid/win/driver_ioctl.h"

#define HWID_TAG 'dHwH'
#define HWID_RSMB 0x52534D42  // 'RSMB' as MSVC packs the multichar literal
#define HWID_SYSTEM_FIRMWARE_TABLE_INFORMATION 0x4C

// SYSTEM_FIRMWARE_TABLE_INFORMATION as ntddk defines it: provider, action, table
// id, buffer pointer, buffer length. Offsets matter to the handler, so it is
// spelled out rather than trusted from a header the driver may not get.
typedef struct _HWID_FIRMWARE_TABLE_INFORMATION {
    ULONG ProviderSignature;  // 0x00
    ULONG Action;             // 0x04
    ULONG TableID;            // 0x08
    ULONG Padding;            // 0x0C
    PVOID TableBuffer;        // 0x10
    ULONG TableBufferLength;  // 0x18
} HWID_FIRMWARE_TABLE_INFORMATION, *PHWID_FIRMWARE_TABLE_INFORMATION;

typedef struct _HWID_SIGNATURE {
    ULONG Build;           // ntoskrnl build this row was measured on
    UCHAR Pattern[16];     // first 16 bytes of NtQuerySystemInformation
    ULONG PrologueLength;  // whole instructions to relocate, must be >= 14
} HWID_SIGNATURE;

// One measured row, nothing guessed.
//
// Measured on 2026-11-26 from the machine this was written for:
//   C:\Windows\System32\ntoskrnl.exe, 13172176 bytes, build 26300,
//   TimeDateStamp 0x6674BB5E, export NtQuerySystemInformation at RVA 0x00A57160
//   (file offset 0x009D4160), dumped by `spoofer prologue-file`.
//
// Instruction boundary, from objdump -D -b binary -mi386:x86-64 -M intel:
//   0x00  40 53                push rbx            2 bytes
//   0x02  48 83 EC 30          sub  rsp, 0x30      4 bytes
//   0x06  48 8B DA             mov  rbx, rdx       3 bytes
//   0x09  B8 8D 00 00 00       mov  eax, 0x8D      5 bytes
//   ---- 14 bytes, exactly the size of the absolute jump ----
//   0x0E  33 D2                xor  edx, edx       first byte the hook must not touch
//
// None of those four instructions is rip-relative or a branch, so relocating them
// into the trampoline is a plain byte copy with nothing to fix up.
//
// UNVERIFIED: the file on disk is the pre-relocation image. Whether the bytes in
// memory are identical is not known until the driver is loaded - `status` reports
// prologue_first, and it has to read 0x83485340 (40 53 48 83) before any hook is
// installed. If it does not, this row is wrong for the running kernel and the
// driver correctly refuses to hook.
static const HWID_SIGNATURE g_Signatures[] = {
    {26300, {0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xDA, 0xB8, 0x8D, 0x00, 0x00, 0x00,
             0x33, 0xD2},
     14},
};
static const ULONG g_SignatureCount = (ULONG)(sizeof(g_Signatures) / sizeof(g_Signatures[0]));

typedef NTSTATUS (*PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

typedef struct _HWID_STATE {
    PVOID PatchedData;   // RawSMBIOSData: header + structures
    ULONG DataSize;
    BOOLEAN DataLoaded;

    PVOID Target;        // NtQuerySystemInformation
    PUCHAR Trampoline;   // relocated prologue + jump back to Target+len
    ULONG PrologueLength;
    ULONG MatchedBuild;
    BOOLEAN HookInstalled;

    KSPIN_LOCK Lock;
} HWID_STATE;

static HWID_STATE g_State;
static PFN_NtQuerySystemInformation g_Original = NULL;

static NTSTATUS hwid_handler(ULONG, PVOID, ULONG, PULONG);
static NTSTATUS hwid_install_detour(VOID);
static NTSTATUS hwid_patch_start(VOID);
static NTSTATUS hwid_clear(VOID);

/* ------------------------------------------------------------------ helpers */

static ULONG current_build(VOID) {
    RTL_OSVERSIONINFOW vi;
    RtlZeroMemory(&vi, sizeof vi);
    vi.dwOSVersionInfoSize = sizeof vi;
    if (NT_SUCCESS(RtlGetVersion(&vi))) return vi.dwBuildNumber;
    return 0;
}

static PVOID find_target(VOID) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"NtQuerySystemInformation");
    return MmGetSystemRoutineAddress(&name);
}

// Absolute jump, 14 bytes: jmp [rip+0] with the target right behind it.
static VOID write_absolute_jump(PUCHAR at, PVOID target) {
    at[0] = 0xFF;
    at[1] = 0x25;
    *(ULONG*)(at + 2) = 0;
    *(PVOID*)(at + 6) = target;
}

// Maps an existing code page writable through a second mapping of the same pages.
static NTSTATUS map_writable(PVOID address, SIZE_T len, PVOID* mapped, PMDL* out_mdl) {
    PMDL mdl = IoAllocateMdl(address, (ULONG)len, FALSE, FALSE, NULL);
    if (mdl == NULL) return STATUS_INSUFFICIENT_RESOURCES;

    // No __try/__except: the mingw path has no MSVC SEH. The address is an
    // exported kernel function, so the probe is a formality that would only fail
    // on a bug in this file.
    MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);

    PVOID view = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached, NULL, FALSE,
                                              NormalPagePriority | MdlMappingNoExecute);
    if (view == NULL) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    *mapped = view;
    *out_mdl = mdl;
    return STATUS_SUCCESS;
}

static VOID unmap_writable(PVOID mapped, PMDL mdl) {
    if (mdl == NULL) return;
    MmUnmapLockedPages(mapped, mdl);
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
}

/* ------------------------------------------------------------------- detour */

static NTSTATUS hwid_handler(ULONG system_information_class, PVOID system_information,
                             ULONG system_information_length, PULONG return_length) {
    if (system_information_class == HWID_SYSTEM_FIRMWARE_TABLE_INFORMATION &&
        system_information != NULL &&
        system_information_length >= sizeof(HWID_FIRMWARE_TABLE_INFORMATION)) {
        PHWID_FIRMWARE_TABLE_INFORMATION t =
            (PHWID_FIRMWARE_TABLE_INFORMATION)system_information;

        BOOLEAN serve = FALSE;
        KIRQL irql;
        KeAcquireSpinLock(&g_State.Lock, &irql);
        serve = (t->ProviderSignature == HWID_RSMB && g_State.DataLoaded &&
                 g_State.PatchedData != NULL);
        KeReleaseSpinLock(&g_State.Lock, irql);

        if (serve) {
            const ULONG need = g_State.DataSize;
            if (t->TableBuffer == NULL || t->TableBufferLength < need) {
                // Same contract as the real call: report the size it needs.
                t->TableBufferLength = need;
                if (return_length != NULL) *return_length = sizeof(*t);
                return STATUS_BUFFER_TOO_SMALL;
            }
            // Paged pool may be the caller's buffer, so probe before writing to
            // it instead of relying on SEH to catch a bad pointer.
            ProbeForWrite(t->TableBuffer, need, 1);
            RtlCopyMemory(t->TableBuffer, g_State.PatchedData, need);
            t->TableBufferLength = need;
            if (return_length != NULL) *return_length = sizeof(*t);
            return STATUS_SUCCESS;
        }
    }

    if (g_Original == NULL) return STATUS_PROCEDURE_NOT_FOUND;
    return g_Original(system_information_class, system_information, system_information_length,
                      return_length);
}

static NTSTATUS hwid_install_detour(VOID) {
    if (g_State.HookInstalled) return STATUS_SUCCESS;
    if (g_State.Target == NULL) return STATUS_PROCEDURE_NOT_FOUND;

    const ULONG build = current_build();
    const HWID_SIGNATURE* match = NULL;
    for (ULONG i = 0; i < g_SignatureCount; ++i) {
        if (g_Signatures[i].Build == build &&
            RtlEqualMemory(g_State.Target, g_Signatures[i].Pattern, 16)) {
            match = &g_Signatures[i];
            break;
        }
    }
    if (match == NULL) return STATUS_NOT_SUPPORTED;
    // 14 is the size of the absolute jump being written over the entry; anything
    // shorter would leave half an instruction behind.
    if (match->PrologueLength < 14 || match->PrologueLength > 32) {
        return STATUS_INVALID_PARAMETER;
    }

    // Trampoline: executable, non-paged, one page is plenty.
    // ExAllocatePoolWithTag instead of ExAllocatePool2: it is exported by every
    // kernel this can run on, and it is the one name the import library is
    // guaranteed to resolve. NX on the trampoline page is not set here; the page
    // is non-paged and the entry is reachable only through the jump.
    PUCHAR tramp = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, PAGE_SIZE, HWID_TAG);
    if (tramp == NULL) return STATUS_INSUFFICIENT_RESOURCES;

    PMDL mdl = NULL;
    PVOID view = NULL;
    NTSTATUS status = map_writable(g_State.Target, match->PrologueLength, &view, &mdl);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(tramp, HWID_TAG);
        return status;
    }

    // Relocate the prologue. Patterns in g_Signatures are position independent
    // instructions only - that is a condition for adding a row, not an
    // assumption made here.
    RtlCopyMemory(tramp, view, match->PrologueLength);
    write_absolute_jump(tramp + match->PrologueLength,
                        (PUCHAR)g_State.Target + match->PrologueLength);

    // Publish only after every piece is ready.
    g_State.Trampoline = tramp;
    g_State.PrologueLength = match->PrologueLength;
    g_State.MatchedBuild = build;
    g_Original = (PFN_NtQuerySystemInformation)tramp;

    // NOTE on the race: another CPU can be executing inside the prologue at this
    // instant. Patching the entry is not atomic. The practical mitigation is to
    // install the detour at driver load, before anything queries SMBIOS, and not
    // to reinstall it while the game runs. A belt-and-braces version would stop
    // the other processors around this write.
    write_absolute_jump((PUCHAR)view, (PVOID)hwid_handler);
    KeMemoryBarrier();

    unmap_writable(view, mdl);
    g_State.HookInstalled = TRUE;
    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------------- state */

static NTSTATUS hwid_set_table(PVOID buffer, ULONG in_len) {
    if (buffer == NULL || in_len < sizeof(HWID_SET_TABLE_HEADER)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    const HWID_SET_TABLE_HEADER* header = (const HWID_SET_TABLE_HEADER*)buffer;
    if (header->original_size == 0 || header->original_size != header->patched_size) {
        return STATUS_INVALID_PARAMETER;
    }
    if (header->original_size > HWID_MAX_TABLE) return STATUS_INVALID_PARAMETER;
    if (in_len < sizeof(*header) + header->original_size * 2) return STATUS_BUFFER_TOO_SMALL;

    const UCHAR* patched = (const UCHAR*)buffer + sizeof(*header) + header->original_size;

    // The buffer has to look like RawSMBIOSData before it is trusted: SMBIOS
    // major 2 or 3, a length field that matches what was sent, and a first
    // structure whose type is BIOS or System.
    if (header->original_size < 16 + 4) return STATUS_INVALID_PARAMETER;
    if (patched[1] != 2 && patched[1] != 3) return STATUS_INVALID_PARAMETER;
    const ULONG declared = (ULONG)patched[4] | ((ULONG)patched[5] << 8) |
                           ((ULONG)patched[6] << 16) | ((ULONG)patched[7] << 24);
    if (declared + 8 != header->patched_size) return STATUS_INVALID_PARAMETER;
    if (patched[8] != 0x00 && patched[8] != 0x01) return STATUS_INVALID_PARAMETER;

    PVOID copy = ExAllocatePoolWithTag(NonPagedPool, header->patched_size, HWID_TAG);
    if (copy == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlCopyMemory(copy, patched, header->patched_size);

    KIRQL irql;
    KeAcquireSpinLock(&g_State.Lock, &irql);
    PVOID old = g_State.PatchedData;
    g_State.PatchedData = copy;
    g_State.DataSize = header->patched_size;
    g_State.DataLoaded = TRUE;
    KeReleaseSpinLock(&g_State.Lock, irql);
    if (old != NULL) ExFreePoolWithTag(old, HWID_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS hwid_patch_start(VOID) {
    if (!g_State.DataLoaded) return STATUS_INVALID_DEVICE_STATE;
    return hwid_install_detour();
}

static NTSTATUS hwid_clear(VOID) {
    // The detour itself stays: removing it while another thread may be inside the
    // trampoline is how machines die. Only the served data is dropped, so the
    // original firmware table answers again.
    KIRQL irql;
    KeAcquireSpinLock(&g_State.Lock, &irql);
    PVOID old = g_State.PatchedData;
    g_State.PatchedData = NULL;
    g_State.DataLoaded = FALSE;
    KeReleaseSpinLock(&g_State.Lock, irql);
    if (old != NULL) ExFreePoolWithTag(old, HWID_TAG);
    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------------- ioctl */

static NTSTATUS hwid_ioctl(PDEVICE_OBJECT device, PIRP irp) {
    UNREFERENCED_PARAMETER(device);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;
    const ULONG in_len = stack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG out_max = stack->Parameters.DeviceIoControl.OutputBufferLength;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG out_len = 0;

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
        case HWID_IOCTL_SET_TABLE:
            status = hwid_set_table(buffer, in_len);
            break;

        case HWID_IOCTL_PATCH:
            status = hwid_patch_start();
            break;

        case HWID_IOCTL_CLEAR:
            status = hwid_clear();
            break;

        case HWID_IOCTL_STATUS: {
            if (buffer == NULL || out_max < sizeof(HWID_STATUS)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            HWID_STATUS* st = (HWID_STATUS*)buffer;
            RtlZeroMemory(st, sizeof(*st));
            st->table_loaded = g_State.DataLoaded ? 1u : 0u;
            st->hook_installed = g_State.HookInstalled ? 1u : 0u;
            st->signature_match = g_State.MatchedBuild != 0 ? 1u : 0u;
            st->copies_patched = 0;
            st->build = current_build();
            if (g_State.Target != NULL) {
                RtlCopyMemory(&st->prologue_first, g_State.Target, sizeof(ULONG));
            }
            out_len = sizeof(*st);
            status = STATUS_SUCCESS;
            break;
        }

        case HWID_IOCTL_PROLOGUE: {
            if (buffer == NULL || out_max < HWID_MAX_PROLOGUE) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            if (g_State.Target == NULL) {
                status = STATUS_PROCEDURE_NOT_FOUND;
                break;
            }
            RtlCopyMemory(buffer, g_State.Target, HWID_MAX_PROLOGUE);
            out_len = HWID_MAX_PROLOGUE;
            status = STATUS_SUCCESS;
            break;
        }

        default:
            break;
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = out_len;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS hwid_dispatch(PDEVICE_OBJECT device, PIRP irp) {
    UNREFERENCED_PARAMETER(device);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

VOID hwid_unload(PDRIVER_OBJECT driver) {
    if (g_State.HookInstalled) return;  // see hwid_clear

    UNICODE_STRING link;
    RtlInitUnicodeString(&link, HWID_SYMLINK_NAME);
    IoDeleteSymbolicLink(&link);
    if (driver->DeviceObject != NULL) IoDeleteDevice(driver->DeviceObject);
    if (g_State.PatchedData != NULL) {
        ExFreePoolWithTag(g_State.PatchedData, HWID_TAG);
        g_State.PatchedData = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path) {
    UNREFERENCED_PARAMETER(registry_path);

    RtlZeroMemory(&g_State, sizeof g_State);
    KeInitializeSpinLock(&g_State.Lock);

    g_State.Target = find_target();
    if (g_State.Target == NULL) return STATUS_PROCEDURE_NOT_FOUND;

    UNICODE_STRING device_name;
    RtlInitUnicodeString(&device_name, HWID_DEVICE_NAME);
    PDEVICE_OBJECT device = NULL;
    NTSTATUS status =
        IoCreateDevice(driver, 0, &device_name, FILE_DEVICE_UNKNOWN, 0, FALSE, &device);
    if (!NT_SUCCESS(status)) return status;

    UNICODE_STRING link;
    RtlInitUnicodeString(&link, HWID_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&link, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }

    driver->MajorFunction[IRP_MJ_CREATE] = hwid_dispatch;
    driver->MajorFunction[IRP_MJ_CLOSE] = hwid_dispatch;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = hwid_ioctl;
    driver->DriverUnload = hwid_unload;

    device->Flags |= DO_BUFFERED_IO;
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
