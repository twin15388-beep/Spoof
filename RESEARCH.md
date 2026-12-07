# RESEARCH.md — Hardware Identifier Provenance, Feasibility & Verification

Research snapshot: **2026-12-06**. Machine-readable provenance lives in `config/identifier_catalog.json`
and `config/platform_resolver.json`; this document explains the evidence behind every code path.
No offset, signature, structure layout, prototype, or behavior is asserted without either an authoritative
cited source below or an explicit `unverified` / `assumed` label and a concrete verification recipe.

## 1. Evidence separation

### 1.1 What the user stated (requirements & scope, not external facts)
- Windows 11 x64, C++20, MSVC v143, ImGui menu (implemented as a **standalone elevated Win32 + D3D11 window**, not an overlay or injected DLL).
- Two clearly separated atomic actions: **Apply profile** and **Restore**, with explicit outcomes (`success`, `pending reboot`, `failure / clean rollback`, `partial rollback`).
- Target-agnostic configurable JSON profiles selecting which identifiers are touched.
- Crash/reboot-durable restore points under `%ProgramData%\Spoof\RestorePoints` outside modified branches, backing up exact registry types + raw bytes, VBR sector bytes, MAC override + adapter state, raw RSMB, and read-only inspection snapshots; automatic rollback of partial apply and WAL recovery after crash/reboot.
- Research first per identifier (URL, author/thread, date); unverified items marked visibly and paired with manual verification recipes.
- Explicit non-goals: does **not** disable security software, modify game files, inject into other processes, contact online services at runtime, or weaken Secure Boot / TPM. The kernel-driver track is out of scope for this build.

### 1.2 What is documented (authoritative specifications & vendor documentation)
| Fact | Authoritative source(s) |
|---|---|
| `GetSystemFirmwareTable('RSMB', ...)` returns an 8-byte `RawSMBIOSData` header followed by SMBIOS table bytes; applications have **no way to write to low physical memory**; UWP requires the `smbios` capability. | R-SMB-01 |
| SMBIOS 3.x structure format: 4-byte header (`Type`, `Length`, `Handle`), formatted area, double-NUL-terminated string-set (`str\0\0`, or `\0\0` if no strings), Type 127 End-of-Table; Type 1 UUID at `0x08` (first 3 fields little-endian on SMBIOS >= 2.6); SKU `0x19`, Family `0x1A`. | R-SMB-02, R-SMB-03, R-SMB-04 |
| Windows regenerates Computer Hardware IDs (CHIDs) from SMBIOS fields at boot; `Win32_ComputerSystemProduct.UUID` is read-only firmware data. | R-REG-05, R-SMB-05 |
| `RegOverridePredefKey` redirects predefined handles **only in the calling process** — it cannot spoof what another process reads. | R-REG-02 |
| `SetComputerNameExW(ComputerNamePhysicalDnsHostname, ...)` requires admin/appropriate rights and **does not take effect until restart**; NetBIOS limit is `MAX_COMPUTERNAME_LENGTH` (15). | R-REG-03, R-REG-04 |
| Volatile registry keys (`REG_OPTION_VOLATILE`) live in memory and are not preserved across HKLM unload / full shutdown; `HKLM\HARDWARE` is rebuilt dynamically at boot. | R-REG-07, R-REG-08 |
| `GetVolumeInformationW` returns the format-time volume serial number. NTFS `volume_serial_number` is a 64-bit LE field at VBR offset `0x48` (`NTFS_BOOT_SECTOR` in `ntfs-3g/layout.h`; `FSCTL_GET_NTFS_VOLUME_DATA` exposes 8-byte `VolumeSerialNumber`). FAT12/16 uses `0x27`, FAT32 uses `0x43`, exFAT uses `0x64` (excluded from boot checksum). | R-VOL-01, R-VOL-02, R-VOL-03, R-VOL-04, R-VOL-10 |
| Sysinternals VolumeID: **NTFS volume ID changes may not be visible until the next reboot**; FAT media-change prompts can confuse open apps. | R-VOL-09 |
| `FSCTL_LOCK_VOLUME` fails when files/handles prevent locking (always true for system/pagefile volumes); `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` maps a volume to physical disk numbers. | R-VOL-06, R-VOL-07 |
| Hardware disk serials come from `IOCTL_STORAGE_QUERY_PROPERTY` (`STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset`) / `Win32_DiskDrive` / `Win32_PhysicalMedia` — these are **not** the VBR volume serial. Changing MBR/GPT disk signatures on boot disks breaks BCD boot references. | R-STO-01, R-STO-02, R-STO-03, R-STO-04, R-STO-05 |
| `GetAdaptersAddresses` reports active and physical adapter addresses. NDIS `NetworkAddress` under `Class\{4d36e972-e325-11ce-bfc1-08002be10318}\NNNN` is a standardized editable keyword (12 hex digits, hyphens optional); **`NdisReadNetworkAddress` does not validate the value** and miniport drivers may reject/ignore it. `DIF_PROPERTYCHANGE` + `SP_PROPCHANGE_PARAMS` (`DICS_STOP`/`DICS_START`) restarts the devnode. | R-MAC-01, R-MAC-02, R-MAC-03, R-MAC-07, R-MAC-08 |
| `DXGI_ADAPTER_DESC` exposes `AdapterLuid` (kernel/session-assigned per boot) and PCI IDs. UEFI variable access uses `GetFirmwareEnvironmentVariableW` / `SetFirmwareEnvironmentVariableW` with `SE_SYSTEM_ENVIRONMENT_NAME`. `WmiMonitorID` is read-only. `Win32_Tpm` state changes (clear/ownership/physical presence) risk BitLocker recovery and alter security state. | R-GPU-01, R-EFI-01, R-EFI-02, R-EDID-01, R-TPM-01 |
| `SHAddToRecentDocs(..., NULL)` clears all recent/frequent Shell usage data (Recent shortcuts under `FOLDERID_Recent` and application Jump Lists). Canonical per-user/system folders are resolved via `SHGetKnownFolderPath` (`FOLDERID_LocalAppData`, `FOLDERID_RoamingAppData`, `FOLDERID_Recent`, `FOLDERID_ProgramData`). | R-CLN-01, R-CLN-02 |
| `DeleteFileW` supports `\\?\` extended-length paths (up to 32,767 wide chars), fails with `ERROR_ACCESS_DENIED` on read-only files unless the attribute is cleared first, fails when other handles are open without `FILE_SHARE_DELETE`, and deletes a symbolic link itself rather than its target. Spoof additionally refuses to unlink or recurse into any `FILE_ATTRIBUTE_REPARSE_POINT` entry. | R-CLN-03, R-CLN-06 |
| `RegDeleteTreeW` recursively deletes an MRU subkey's values and child subkeys (requires `DELETE` / `KEY_ENUMERATE_SUB_KEYS` / `KEY_QUERY_VALUE`, plus `KEY_SET_VALUE` when values exist). `SHEmptyRecycleBinW(NULL root)` empties Recycle Bins on all drives with `SHERB_NOCONFIRMATION` / `SHERB_NOPROGRESSUI` / `SHERB_NOSOUND`. | R-CLN-04, R-CLN-05 |

### 1.3 What is community-reported (not treated as authoritative fact)
- **`registry.sqm_machine_id`** (`HKLM\SOFTWARE\Microsoft\SQMClient\MachineId`) and **`registry.sus_client_id`** (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SusClientId`): existence and format are widely documented in community threads (R-COM-01, R-SMB-07) and Windows Update client tooling, and Spoof reads/backs up/writes them with exact `REG_SZ` validation — **which third-party launchers or anti-fraud SDKs actually read them at runtime is `community_reported_not_measured_on_host`**.
- **`network.mac_address` on Wi-Fi / USB / mobile broadband**: many vendors ignore `NetworkAddress` in favor of EEPROM/firmware MAC or Windows random hardware addresses (R-MAC-06). Spoof never assumes success from `RegSetValueExW`: it restarts the adapter and compares `GetAdaptersAddresses` active MAC; mismatch fails the step and rolls back.
- **Third-party launcher / anti-cheat / anti-fraud read lists** (R-COM-01): private, versioned, and frequently kernel-mediated. None of their private offsets or read lists are hard-coded.

### 1.4 What was measured in this workspace (Linux sandbox, NOT Windows runtime)
- Full CMake cross-build (`zig c++` / Clang 19.1.7 + MinGW-w64 targeting `x86_64-windows-gnu`) with real FetchContent downloads + SHA-256 checks: **exit 0, zero warnings**, producing `SpoofCli.exe` (PE32+, machine `0x8664`, subsystem 3 console, subsystem version 10.0) and `SpoofUi.exe` (PE32+, `0x8664`, subsystem 2 GUI, subsystem version 10.0).
- Verified both `.exe` files contain embedded `RT_MANIFEST` resources with `requireAdministrator` and `longPathAware` (UI also `PerMonitorV2`).
- Host `g++ -fsanitize=address,undefined` isolated checks in `/tmp/spoof_tests/` (outside Git): **6,498 assertions passed** covering FIPS 180-4 SHA-256 vectors, strict UTF-8/UTF-16LE/REG_SZ/REG_MULTI_SZ codecs, generators, NTFS/FAT16/FAT32/exFAT VBR parse+patch, SMBIOS multi-structure walker + UUID endianness + offline rebuilder, restore-point SHA-256 tamper rejection, custom-registry allowlist (incl. `ControlSet001` alias), resolver `"unset"` vs `0` + build/range rejection, and WAL crash-recovery cut points.
- 10,000-iteration bit/byte/truncation mutation fuzz under ASan/UBSan across SMBIOS walker, VBR parser/patcher, restore manifest, profile, resolver, and WAL line parsers: **0 sanitizer errors** (2,625 mutated SMBIOS blobs still validly parsed).
- Bugs found and fixed by these checks: (1) `FormatVolumeSerial32` hyphen placement; (2) `MakeProductId` 20-byte read from a 16-byte span (caught by ASan); (3) `DecodeRegSz` accepting missing trailing NUL; (4) SMBIOS string-set walker skipping past `str\0\0` into the next structure header; (5) `ComApartmentGuard` not balancing `S_FALSE` COM refcounts; (6) `FindFirstFileW` / `SC_HANDLE` RAII using `CloseHandle` instead of `FindClose` / `CloseServiceHandle`.
- Optional trace cleanup (`src/core/TraceCleanup.cpp`, pure path/selection policy): **62 targeted assertions** + **10,000 path-mutation fuzz iterations** under ASan/UBSan (`-Wall -Wextra -Wpedantic -Werror`) with **0 sanitizer errors**, verifying component-boundary containment (`Temp` vs `TempEvil`), `\\?\` / `\\?\UNC\` normalization, drive-letter case folding, local-drive-only root validation, exact `expectedRoots` allowlisting, forbidden-root (`C:\`, `%WINDIR%`, `System32`, profile root) refusal vs legitimate children (`%WINDIR%\Temp`, `%WINDIR%\Prefetch`, WER under `%ProgramData%`), protected-subtree skipping (Spoof store / exe dir / config inside Temp), reparse-point refusal, Prefetch `*.pf`-only filtering, and depth caps. Native `ParseIdentifierCatalog` re-validated with **52 sources / 15 categories, 0 errors**.
- Live Windows 11 `10.0.26300.9974` first-run findings (user screenshots, elevated MSVC 19.44 build) fixed in code: (7) `EnsureRestrictedDirectory` started one component too deep (`RestorePoints` before `%ProgramData%\Spoof` existed → `ERROR_PATH_NOT_FOUND`); (8) absolute `SECURITY_DESCRIPTOR` owner/group stored dangling stack `PSID`s; (9) `std::array<uint8_t,1024>` `PACL` was not DWORD-aligned → `RtlValidAcl` rejected it with `ERROR_INVALID_ACL` (1336), replaced with `ConvertStringSecurityDescriptorToSecurityDescriptorW` (`O:BAG:SYD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`); (10) built-in ImGui font lacked Cyrillic glyphs for localized `FormatMessageW` text → Segoe UI + Cyrillic/symbol ranges; (11) `SecureBoot` NVRAM read lacked `SeSystemEnvironmentPrivilege` → `GetFirmwareType` + `ScopedPrivilege`. Live Apply/Restore and live cleanup execution remain pending host confirmation.

### 1.5 What is assumed (explicit heuristics, validated before use)
- **Physical adapter heuristic**: `IfType` is `ETHERNET_CSMACD` (6) or `IEEE80211` (71), the NET class subkey is resolved, and PNP DeviceInstanceId is non-empty and does not start with `ROOT\` or `SW\`. Class mapping uses `SPDRP_DRIVER` (`{4d36e972-...}\00xx`) with a 64-bit registry `NetCfgInstanceId` scan fallback (note: `DIREG_DRV` already opens `Class\{GUID}\00xx`, which has no `Driver` value — reading `Driver` there skipped every NIC). Exposed as `looks_physical_heuristic` in inspection JSON; profiles can target exact `NetCfgInstanceId` GUIDs instead.
- **NTFS 64-bit serial upper half**: when a 32-bit `XXXX-XXXX` serial is requested on NTFS, the original upper 32 bits of the 8-byte VBR serial are preserved (matching Sysinternals VolumeID `xxxx-xxxx` semantics). Profiles may supply full 16-hex-digit serials on NTFS.
- **Registry consumer caching**: services/processes (licensing, Windows Update, telemetry) may cache MachineGuid / HwProfileGuid / SQM / SusClientId at startup. Spoof verifies registry readback, but restarting dependent services or rebooting may be needed before consumers observe new values.
- **BitLocker unknown => refuse**: `fvevol` service-key presence alone does not mean a volume is unencrypted or BitLocker-capable. Volumes are matched against `Win32_EncryptableVolume` by normalized `DriveLetter` first and `DeviceID` (`\\?\Volume{GUID}`) second. Raw VBR writes are allowed only when the volume is listed with `ProtectionStatus=0`, `EncryptionMethod=0` (or absent) and `ConversionStatus=0` (or absent). `ProtectionStatus=1/2`, non-zero `EncryptionMethod`/`ConversionStatus` (suspended protection or in-flight conversion), WMI query failure, `WBEM_S_TIMEDOUT` budget exhaustion (15s), or omission of the volume from the provider (possible on hosted VHD/VHDX, dynamic/Storage Spaces, third-party FDE, or volumes the FVE provider considers non-encryptable; `manage-bde` also rejects several of these) keeps `bitlocker_status_known=false` / `bitlocker_protected=true` and refuses raw VBR writes. The specific reason plus read-only topology (`dev=...; disks=[...]; bus=...` from `QueryDosDeviceW`, `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, and `IOCTL_STORAGE_QUERY_PROPERTY`) is recorded in `block_reason` and inspection JSON (`bitlocker_listed_by_provider`, `bitlocker_protection_status`, `storage_bus_type`).
- **Unsigned 64-bit manifest integers**: NTFS `volume_serial_number` is a full `uint64_t`; ~50% of volumes have bit 63 set (live host: `DE0E-1DF7-8BAD-5178`, `B4E0-9C61-2DED-175E`). `nlohmann::json` stores these as `number_unsigned`, so `JsonUtil::OptU64` / `OptU32` must read `is_number_unsigned()` via `get<uint64_t>()` rather than `get<int64_t>()`. Reading unsigned `>= 2^63` as `int64_t` wrapped negative during `LoadRestorePointVerified`, falsely flagging valid `applied` manifests as failed integrity; fixed and covered by host-shaped round-trip + 21 boundary assertions + tamper-rejection under ASan/UBSan.
- **Cleanup coverage vs hardware bans (honest expectation)**: Temp / Recent / Jump Lists / Prefetch / Explorer MRU are local OS usage artifacts, **not** hardware identifiers. Removing them reduces local execution/open-history traces and stale per-user caches, but does not alter SMBIOS, physical disk inquiry serials, TPM, account/IP reputation, or kernel-collected fingerprints. `explorer.exe` is not killed, so some MRU lists remain cached in shell memory until sign-out; `SHQueryRecycleBinW` item/byte counts are Shell-reported estimates; Prefetch `SysMain` continues running and recreates `.pf` files over time.

### 1.6 What is missing / intentionally unset
- Kernel-mode interception/virtualization of SMBIOS `RSMB`, physical disk inquiry/PNPDeviceID, GPU driver LUID/UUID, CHID/`SystemInformation`/`HKLM\HARDWARE` boot mirrors, UEFI NVRAM variables, monitor EDID (DDC/I²C), and TPM 2.0 Endorsement Key. **A signed kernel driver / ACPI / storage-miniport / display/TPM firmware track is out of scope for this user-mode build.** On Windows 11 with Secure Boot + TPM 2.0, these cannot be legitimately changed from user mode without firmware/VM configuration or a signed driver, and Spoof never weakens those protections.
- Private `ntoskrnl.exe` / `ndis.sys` offsets in `config/platform_resolver.json` are `"unset"` (distinct from `0`). Community offsets (e.g. `ndis!_IF_BLOCK` `0x466`/`0x488`) are deliberately **not** copied because they vary across builds and are unmeasured here.

---

## 2. Windows 11 + Secure Boot + TPM 2.0 feasibility matrix

| Category | Action in this build | Status tag | Why / boundary |
|---|---|---|---|
| `registry.machine_guid`, `registry.product_id`, `registry.hw_profile_guid`, `registry.sqm_machine_id`, `registry.sus_client_id` | Backup exact `REG_SZ` bytes -> `RegSetValueExW` (64-bit view) -> `RegFlushKey` -> readback | `supported` | Documented Win32 registry APIs; existing non-`REG_SZ` types or concurrent edits abort before write. |
| `registry.custom` (allowlisted) | Backup exact type (`REG_SZ` / `REG_DWORD` / `REG_BINARY`) -> write -> flush -> readback | `supported` | Denylist blocks SAM/SECURITY/BCD/HARDWARE/Services/Enum/SecureBoot/Lsa/ComputerName/NetClass/Defender/Run/Winlogon/Policies/IFEO/Cryptography (managed by built-in steps); `ControlSet00N` normalized. Provenance source ID required. |
| `registry.computer_name` | `SetComputerNameExW(ComputerNamePhysicalDnsHostname)` (<=15 NetBIOS-safe chars) | `supported_requires_reboot` | Takes effect only after reboot; blocked by default on AD domain-joined hosts. |
| `network.mac_address` | Backup `NetworkAddress` + adapter state -> `DICS_STOP` -> write/delete `NetworkAddress` -> `DICS_START` -> poll active MAC | `unverified` in plan -> `supported` only after readback | Driver-dependent (`NdisReadNetworkAddress` optional/validated by miniport). Readback mismatch triggers rollback. Briefly disconnects matched NICs. |
| `volume.serial` (non-system, lockable, unencrypted NTFS/FAT16/FAT32/exFAT) | Backup VBR sector -> `FSCTL_LOCK_VOLUME` -> verify sector unchanged -> `FSCTL_DISMOUNT_VOLUME` -> patch serial bytes -> flush -> unlock -> close -> raw VBR readback + `GetVolumeInformationW` | `supported` (or `supported_requires_reboot` if NTFS VSN cache lags) | System/boot/ESP/pagefile volumes are `blocked_online_system_volume`; BitLocker/unknown protection, ReFS/RAW, or unreadable VBR are `not_supported_on_this_platform`. |
| `smbios` (Types 0, 1, 2, 3, 4, 17 + raw RSMB) | Full raw RSMB capture + DMTF summary in restore point & inspection JSON | `requires_kernel_driver` | `GetSystemFirmwareTable` is read-only; physical firmware memory is not writable from user mode (R-SMB-01). `RebuildRawSmbiosWithStrings` is offline preview/fixture only and never changes OS-returned RSMB. |
| `storage.hwid` | `IOCTL_STORAGE_QUERY_PROPERTY` inquiry serial/model/revision, bus type, geometry, PNPDeviceID, hardware IDs | `requires_kernel_driver` | Reported by storage port/miniport/NVMe/USB drivers; user-mode cannot override IOCTLs for other processes. Disk signatures untouched (BCD boot risk, R-STO-04). |
| `gpu.identity` | `IDXGIFactory1::EnumAdapters1` LUID + PCI Vendor/Device/Subsys/Revision + memory sizes | `requires_kernel_driver` | LUID is allocated per boot by DXGKRNL; GPU UUID/serial lives in GPU driver/firmware. |
| `registry.system_information` (CHIDs + `HKLM\HARDWARE` BIOS/CPU mirrors) | Exact-type snapshot of `SystemInformation`, `HARDWARE\DESCRIPTION\System[\BIOS,\CentralProcessor\0]` | `not_supported_on_this_platform` | CHIDs are derived from SMBIOS at boot (R-REG-05); `HKLM\HARDWARE` is volatile and rebuilt from firmware at boot (R-REG-07/08). |
| `efi.variables` | `ScopedPrivilege(SE_SYSTEM_ENVIRONMENT_NAME)` + read `SecureBoot`, `SetupMode`, `BootCurrent`, `Timeout`, `BootOrder`, `OsIndicationsSupported` | `not_supported_on_this_platform` | Writing NVRAM / Secure Boot db/PK/KEK alters platform trust and can brick boot; never modified. |
| `monitor.edid` | `WmiMonitorID` + monitor class `EDID` `REG_BINARY` raw blocks + SHA-256 | `not_supported_on_this_platform` | EDID comes from display EEPROM over DDC/I²C via GPU kernel driver. |
| `tpm.identity` | `Win32_Tpm` state/version + `Services\TPM\WMI` EK hash values | `not_supported_on_this_platform` | EK is manufacturer-fused; TPM clear/ownership changes risk BitLocker recovery and weaken attestation. |

---

## 3. Crash-durability & atomicity protocol

Store location: `SHGetKnownFolderPath(FOLDERID_ProgramData)` -> `%ProgramData%\Spoof\RestorePoints\<restorePointId>\`.
- DACL restricted to **BUILTIN\Administrators** and **SYSTEM** (`GENERIC_ALL`, protected/inherited only to those principals), owner Administrators. Pre-existing directories are rejected if they are reparse points (symlink/junction) or grant access to any other principal.
- All mutations are serialized by `Local\Spoof.TransactionEngine.Mutex` (Admin/SYSTEM-only DACL). `WAIT_ABANDONED` indicates a prior process died mid-transaction.

Per transaction (`restore_point.json` + `journal.log`):
1. **Preflight**: validate profile against catalog, enforce elevation, domain/stacked/in-flight guards, materialize all `generate_random` values once with `BCryptGenRandom(BCRYPT_USE_SYSTEM_PREFERRED_RNG)`, read & capture **every** original value (exact registry type + raw bytes, VBR sector, `NetworkAddress` + adapter IDs, raw RSMB + inspection JSON).
2. **Durable `Prepared` manifest**: write `restore_point.json.tmp` with `FILE_FLAG_WRITE_THROUGH`, `FlushFileBuffers`, then `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. Canonical JSON carries `manifest_sha256` (FIPS 180-4 SHA-256 over canonical JSON with `manifest_sha256` omitted).
3. **WAL `tx_begin`** (append + `FlushFileBuffers`) -> manifest `Prepared -> Applying`.
4. **Per mutable step `i`**: save manifest (`phase=applying`) -> flush WAL `step_begin(i)` -> re-check no concurrent external edit -> mutate -> verify post-condition (registry readback, active MAC poll, raw VBR readback + VSN, pending `ComputerName` readback) -> flush WAL `step_end_ok(i)` -> save manifest (`phase=verified`).
5. **Success**: `Applying -> Applied` + WAL `tx_committed`. Outcome `success` or `success_pending_reboot`.
6. **Any step failure**: flush WAL `step_end_fail(i)` -> `Applying -> RollingBack` -> revert `0..i` in **strict reverse order** (`rollback_step_begin` / `RevertStep` / `rollback_step_end`) -> `RolledBack` (`failed_clean_rollback`) or `PartialRollback` (`failed_partial_rollback`, retained for retry).
7. **Restore**: `Applied` (or `PartialRollback` / `RestorePartialFailure`) -> `Restoring` -> reverse-order verified revert -> `Restored` (`restored` / `restored_pending_reboot`) or `RestorePartialFailure`.
8. **Recovery after crash/reboot** (`--recover` or UI **Recover now**): `ComputeRecoveryPlan` combines last durable manifest phases with WAL records:
   - `step_begin` is flushed *before* touching the target, so an unterminated torn WAL tail can only be an unstarted `step_begin` or a completion record already covered by an earlier `step_begin`/`Applying` manifest; only that unterminated tail is dropped, while any malformed terminated record is a hard refusal.
   - Out-of-range `step_index`, mismatched `step_id`, or manifest SHA-256 mismatch -> `refuse_corrupt_journal` (no automatic mutation).
   - State transitions always follow `CanTransitionManifest` (shortest legal path via BFS in `TransactionEngine.cpp`).

---

## 4. Per-identifier verification status & manual recipes

Every entry below has `verification_status != measured_on_host` because **no Windows 11 host was available in this sandbox**.
Use the recipes on a sacrificial Windows 11 x64 test machine/VM to promote entries to `measured_on_host`.

### `registry.machine_guid` — Windows MachineGuid

- **Default support**: `supported`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `RegQueryValueExW(HKLM\SOFTWARE\Microsoft\Cryptography, MachineGuid) [KEY_WOW64_64KEY]`
- **Write path**: `RegSetValueExW(REG_SZ) + RegFlushKey + readback compare (requires elevated Administrator)`
- **Citations**: read R-REG-01, R-REG-09; write R-REG-01, R-REG-09
- **Notes**: Per-installation GUID created by Windows Setup. RegOverridePredefKey only remaps HKLM inside the calling process (R-REG-02) and is NOT used. Changing MachineGuid may invalidate per-install licenses; full original REG_SZ bytes are backed up first.
- **Manual verification recipe**: Run SpoofCli.exe --inspect as Administrator; in a separate unelevated process run `reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid /reg:64`. In Procmon filter Path contains `\Microsoft\Cryptography` to confirm the target process reads this value and whether it caches it at startup.

### `registry.product_id` — Windows ProductId (display string)

- **Default support**: `supported`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `RegQueryValueExW(HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion, ProductId)`
- **Write path**: `RegSetValueExW(REG_SZ) + RegFlushKey + readback compare`
- **Citations**: read R-SMB-07, R-REG-09; write R-SMB-07, R-REG-09
- **Notes**: Alters only the ProductId display string read from the registry. Does NOT modify DigitalProductId, product key, or Windows activation state.
- **Manual verification recipe**: Compare `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductId` before/after in a fresh cmd.exe, and check `winver` / Settings > System > About after restarting Explorer. Procmon: filter Path ends with `Windows NT\CurrentVersion`, Operation RegQueryValue.

### `registry.computer_name` — Computer Name (NetBIOS + DNS hostname)

- **Default support**: `supported_requires_reboot`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `GetComputerNameExW(ComputerNameNetBIOS / PhysicalDnsHostname) + HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\{ComputerName,ActiveComputerName}`
- **Write path**: `SetComputerNameExW(ComputerNamePhysicalDnsHostname) + pending registry readback (requires reboot)`
- **Citations**: read R-REG-03, R-REG-04; write R-REG-03, R-REG-04
- **Notes**: SetComputerNameExW updates both NetBIOS and first DNS label; names <= 15 chars keep them consistent. ActiveComputerName is updated by Windows at boot and is intentionally not patched live.
- **Manual verification recipe**: Before reboot, `GetComputerNameExW(ComputerNamePhysicalDnsHostname)` shows the pending name while `hostname` / ComputerNameNetBIOS still shows ActiveComputerName. After reboot, run `hostname` in a fresh cmd.exe. Refuse on domain-joined machines unless explicitly overridden, because renaming a domain-joined PC affects domain trust.

### `registry.hw_profile_guid` — Hardware Profile GUID (HwProfileGuid)

- **Default support**: `supported`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `GetCurrentHwProfileW(HW_PROFILE_INFOW::szHwProfileGuid) + HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001\HwProfileGuid`
- **Write path**: `RegSetValueExW(REG_SZ {GUID}) + RegFlushKey + GetCurrentHwProfileW readback`
- **Citations**: read R-REG-06, R-COM-01; write R-REG-09, R-COM-01
- **Notes**: Stored with braces and uppercase hex ({XXXXXXXX-...}) to match HW_PROFILE_INFOW::szHwProfileGuid.
- **Manual verification recipe**: Call GetCurrentHwProfileW from a separate small process (or SpoofCli --inspect) immediately after apply. If GetCurrentHwProfileW still returns the boot-cached GUID on a given build, the readback check will fail and the transaction will roll back automatically.

### `registry.sqm_machine_id` — Windows Telemetry / SQM MachineId

- **Default support**: `supported`
- **Verification status**: `community_reported_not_measured_on_host`
- **Read path**: `RegQueryValueExW(HKLM\SOFTWARE\Microsoft\SQMClient, MachineId)`
- **Write path**: `RegSetValueExW(REG_SZ {GUID}) + RegFlushKey + readback compare`
- **Citations**: read R-COM-01; write R-REG-09, R-COM-01
- **Notes**: Community-documented telemetry identifier; presence and consumers vary by Windows 11 build.
- **Manual verification recipe**: Verify existence/type with `reg query HKLM\SOFTWARE\Microsoft\SQMClient /v MachineId`. If key is absent, record key_existed=false so Restore removes the created key again. Confirm target read with Procmon Path contains `SQMClient`.

### `registry.sus_client_id` — Windows Update SusClientId

- **Default support**: `supported`
- **Verification status**: `community_reported_not_measured_on_host`
- **Read path**: `RegQueryValueExW(HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate, SusClientId)`
- **Write path**: `RegSetValueExW(REG_SZ) + RegFlushKey + readback compare`
- **Citations**: read R-COM-01; write R-REG-09, R-COM-01
- **Notes**: Disabled in privacy_standard profile; optional in QA profiles. Managed WSUS/Intune devices may re-provision this value.
- **Manual verification recipe**: Verify with `reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate" /v SusClientId`. Do not rotate SusClientIdValidation unless independently verified; default profiles leave it untouched.

### `registry.system_information` — ComputerHardwareIds / SystemInformation / HKLM\HARDWARE BIOS mirrors

- **Default support**: `not_supported_on_this_platform`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation (ComputerHardwareId, ComputerHardwareIds) + HKLM\HARDWARE\DESCRIPTION\System\BIOS`
- **Write path**: ``
- **Citations**: read R-REG-05, R-REG-07, R-REG-08; write R-REG-05, R-REG-07
- **Notes**: Inspect and back up only. Editing these volatile/boot-derived mirrors does not persist across reboot and does not change GetSystemFirmwareTable('RSMB') or WMI SMBIOS classes.
- **Manual verification recipe**: Compare `reg query HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation` with WDK `ComputerHardwareIds.exe` output before and after reboot: CHIDs are SHA-hashed from real SMBIOS at every boot (R-REG-05), and HKLM\HARDWARE is a volatile hive rebuilt at boot (R-REG-07, R-REG-08).

### `volume.serial` — Filesystem Volume Serial Number

- **Default support**: `supported`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `GetVolumeInformationW + raw VBR sector 0 (NTFS 0x48/8B LE low32, FAT16 0x27/4B, FAT32 0x43/4B, exFAT 0x64/4B); volume-to-disk mapping via IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`
- **Write path**: `FSCTL_LOCK_VOLUME -> patch validated VBR serial bytes -> FlushFileBuffers -> raw readback -> FSCTL_UNLOCK_VOLUME / FSCTL_DISMOUNT_VOLUME -> GetVolumeInformationW readback`
- **Citations**: read R-VOL-01, R-VOL-02, R-VOL-03, R-VOL-04, R-VOL-07, R-VOL-09, R-VOL-10; write R-VOL-03, R-VOL-04, R-VOL-06, R-VOL-08, R-VOL-09
- **Notes**: Note: IOCTL_STORAGE_QUERY_PROPERTY queries physical disk firmware serials, NOT the filesystem volume serial; both are inspected separately so they are never conflated. BitLocker-protected or read-only volumes are refused. Per Microsoft Sysinternals VolumeID (R-VOL-09), NTFS volume serial changes may not be visible via GetVolumeInformationW until the next reboot even after dismount/remount; Spoof verifies raw VBR bytes on disk and reports pending_reboot when the VSN cache lags.
- **Manual verification recipe**: On a non-system data volume with all files closed, apply and run `vol D:` from a NEW cmd.exe plus SpoofCli --inspect. System/boot/pagefile volumes always fail FSCTL_LOCK_VOLUME online (R-VOL-06) and are reported blocked_online_system_volume. NTFS may cache the serial until dismount/reboot; verify `vol` after reboot if reported.

### `network.mac_address` — Network Adapter MAC Address (current / locally administered)

- **Default support**: `supported`
- **Verification status**: `documented_driver_dependent_not_measured_on_host`
- **Read path**: `GetAdaptersAddresses(AF_UNSPEC) -> IP_ADAPTER_ADDRESSES::PhysicalAddress; matched to Class\{4d36e972-e325-11ce-bfc1-08002be10318}\NNNN via NetCfgInstanceId`
- **Write path**: `RegSetValueExW(NetworkAddress, REG_SZ 12 hex chars) + SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, DICS_PROPCHANGE) + bounded GetAdaptersAddresses readback poll`
- **Citations**: read R-MAC-01, R-MAC-02, R-MAC-07, R-MAC-08; write R-MAC-03, R-MAC-04, R-MAC-05, R-MAC-06, R-MAC-07, R-MAC-08
- **Notes**: Changes the current/locally administered address only. Burned-in permanent address (OID_802_3_PERMANENT_ADDRESS) and EEPROM are not modified; doing so would require a driver/NDIS filter.
- **Manual verification recipe**: After apply, run `getmac /v` and `ipconfig /all` in a fresh cmd.exe and compare against SpoofCli --inspect. If a Wi-Fi/USB NIC driver ignores NetworkAddress, the readback poll fails and the step rolls back automatically. Verify permanent MAC distinction in Device Manager > Advanced > Network Address.

### `smbios` — SMBIOS Firmware Tables (Types 0, 1, 2, 3, 4, 17)

- **Default support**: `requires_kernel_driver`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `GetSystemFirmwareTable('RSMB', 0, ...) -> RawSMBIOSData + DMTF DSP0134 structure walker; WMI Win32_BIOS / Win32_BaseBoard / Win32_ComputerSystemProduct`
- **Write path**: ``
- **Citations**: read R-SMB-01, R-SMB-02, R-SMB-03, R-SMB-04, R-SMB-05; write R-SMB-01, R-SMB-06, R-SMB-07
- **Notes**: Microsoft explicitly documents that applications cannot write to low physical memory (R-SMB-01) and WMI UUID is read-only (R-SMB-05). Cross-process DLL/API hook injection is excluded by design. Full raw RSMB blob is backed up into the restore point for audit.
- **Manual verification recipe**: Compare SpoofCli --inspect Type 1 UUID and serials with `Get-CimInstance Win32_ComputerSystemProduct | select UUID,IdentifyingNumber` and `Get-CimInstance Win32_BaseBoard`. Patching a local buffer copy only affects our own process; system-wide substitution requires a signed kernel firmware-table/WMI hook or OEM firmware tool (separate track, out of scope).

### `storage.hwid` — Physical Disk HWID (firmware serial / PNPDeviceID / DUID)

- **Default support**: `requires_kernel_driver`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty) on \\.\PhysicalDriveN + WMI Win32_DiskDrive.SerialNumber / PNPDeviceID + Win32_PhysicalMedia.SerialNumber + IOCTL_DISK_GET_DRIVE_LAYOUT_EX`
- **Write path**: ``
- **Citations**: read R-STO-01, R-STO-02, R-STO-03, R-STO-05; write R-STO-01, R-STO-02, R-STO-04
- **Notes**: Firmware serials and PnP instance IDs are not substitutable from user mode without a storage filter driver. MBR/GPT disk signature changes on system disks break BCD boot references (R-STO-04) and are excluded as destructive.
- **Manual verification recipe**: Compare IOCTL_STORAGE_QUERY_PROPERTY serial in SpoofCli --inspect with `Get-CimInstance Win32_DiskDrive | select Index,Model,SerialNumber,PNPDeviceID`. Note NVMe/SATA inquiry/VPD serials come from storport/disk.sys; Enum\SCSI / Enum\STORAGE keys are SYSTEM-owned PnP state.

### `gpu.identity` — GPU Adapter Identity (DXGI AdapterLuid / PCI IDs / PNPDeviceID)

- **Default support**: `requires_kernel_driver`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `CreateDXGIFactory1 -> IDXGIAdapter1::GetDesc1 (AdapterLuid, Description, VendorId/DeviceId/SubSysId/Revision) + WMI Win32_VideoController`
- **Write path**: ``
- **Citations**: read R-GPU-01, R-GPU-02; write R-GPU-01, R-GPU-02
- **Notes**: Inspect-only. AdapterLuid and WDDM PCI identity are kernel-managed; no supported user-mode substitution API exists.
- **Manual verification recipe**: Run SpoofCli --inspect and compare DXGI AdapterLuid across reboots (LUID is allocated per boot/device start by dxgkrnl) and `Get-CimInstance Win32_VideoController | select Name,PNPDeviceID`.

### `efi.variables` — UEFI Firmware Variables

- **Default support**: `not_supported_on_this_platform`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `GetFirmwareEnvironmentVariableExW with SE_SYSTEM_ENVIRONMENT_NAME (SecureBoot global variable {8be4df61-93ca-11d2-aa0d-00e098032b8c})`
- **Write path**: ``
- **Citations**: read R-EFI-01; write R-EFI-02
- **Notes**: Inspect SecureBoot state only. Modifying authenticated UEFI variables under Secure Boot is blocked without proper signatures and risks unbootable firmware.
- **Manual verification recipe**: Run `Confirm-SecureBootUEFI` in elevated PowerShell and compare with SpoofCli --inspect. ERROR_INVALID_FUNCTION indicates legacy BIOS/CSM boot. Enumerating vendor identity variables requires firmware-specific GUIDs and must never write SecureBoot/PK/KEK/db/dbx.

### `monitor.edid` — Monitor EDID / Serial Number

- **Default support**: `not_supported_on_this_platform`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `WMI Root\wmi WmiMonitorID (ManufacturerName, ProductCodeID, SerialNumberID uint16 arrays) + HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\*\*\Device Parameters\EDID`
- **Write path**: ``
- **Citations**: read R-EDID-01, R-COM-01; write R-EDID-01
- **Notes**: Inspect-only. WmiMonitorID is read-only and monitor.sys reads EDID over DDC/CI at device arrival.
- **Manual verification recipe**: Run `Get-CimInstance -Namespace root\wmi WmiMonitorID` and compare decoded serial with SpoofCli --inspect; verify EDID header 00 FF FF FF FF FF FF 00 in Enum\DISPLAY. Overriding EDID requires a monitor INF override or display/filter driver plus replug/reboot.

### `tpm.identity` — TPM 2.0 Identity / Attestation

- **Default support**: `not_supported_on_this_platform`
- **Verification status**: `documented_not_measured_on_host`
- **Read path**: `WMI Root\CIMV2\Security\MicrosoftTpm Win32_Tpm (IsEnabled / IsActivated methods, optional properties)`
- **Write path**: ``
- **Citations**: read R-TPM-01; write R-TPM-01
- **Notes**: Inspect-only. TPM Endorsement Key is hardware-sealed; spoofing TPM attestation from user mode is not possible and destructive TPM reset is out of scope.
- **Manual verification recipe**: Run `Get-Tpm` in elevated PowerShell (TpmPresent, TpmReady, ManufacturerIdTxt, SpecVersion) and compare with SpoofCli --inspect. Never invoke Clear/TakeOwnership/SetPhysicalPresenceRequest: doing so can trigger BitLocker recovery and invalidate Windows Hello keys.

### Generic ReClass.NET / WinDbg recipe (only if a separate kernel track is ever authorized)
1. **Do not** copy private offsets from forum posts or another Windows build. Record `winver` (`Major.Minor.Build.UBR`), and SHA-256 + file size of `%SystemRoot%\System32\ntoskrnl.exe` / `ndis.sys`.
2. In a test VM (kernel debugger attached over network, test-signed driver only in an isolated VM with Secure Boot disabled — never on production):
   - `vertarget` in WinDbg to confirm exact build + symbol server match.
   - `dt ndis!_IF_BLOCK` (with matching Microsoft public symbols, if private fields are exposed) or ReClass.NET attached to a lab driver to locate `PermanentAddress` / `CurrentAddress` and confirm size/plausibility (6-byte unicast MAC matching `GetAdaptersAddresses`).
   - Cross-reference (`xref`) where `GetSystemFirmwareTable('RSMB')` copies from `HalPrivateDispatchTable` / SMBIOS table mapping in `ntoskrnl` before concluding any RVA.
3. Populate `config/platform_resolver.json` with `kind: "rva"`, numeric `value`, exact `measured_on_build`, `module`, and `module_size`. Spoof's `ValidateResolverForHost` + `LoadRuntimeConfig` reject any entry whose build or on-disk image size does not match. `"unset"` remains `std::nullopt` and is never treated as `0`.

---

## 5. Platform resolver (`config/platform_resolver.json`)

| Key | Kind | Value | Measured build | Source | Note |
|---|---|---|---|---|---|

| `smbios.type1.uuid_offset` | `spec_constant` | `8` | 0 | R-SMB-02 | DMTF DSP0134 7.2.1 Type 1 UUID byte offset within formatted structure (16 bytes). Specification constant, not a Windows build offset. |
| `smbios.type1.sku_offset` | `spec_constant` | `25` | 0 | R-SMB-03 | 0x19 SKU Number string index (requires formatted Length >= 0x1B). |
| `smbios.type1.family_offset` | `spec_constant` | `26` | 0 | R-SMB-03 | 0x1A Family string index (requires formatted Length >= 0x1B). |
| `vbr.ntfs.volume_serial_offset` | `file_offset` | `72` | 0 | R-VOL-02 | 0x48 inside NTFS VBR sector 0 ($Boot), 8-byte little-endian serial; GetVolumeInformationW reports low 32 bits. |
| `vbr.fat16.volume_serial_offset` | `file_offset` | `39` | 0 | R-VOL-03 | 0x27 inside FAT12/FAT16 extended BPB, 4-byte serial. |
| `vbr.fat32.volume_serial_offset` | `file_offset` | `67` | 0 | R-VOL-03 | 0x43 inside FAT32 extended BPB, 4-byte serial. |
| `vbr.exfat.volume_serial_offset` | `file_offset` | `100` | 0 | R-VOL-04 | 0x64 inside exFAT Main Boot Sector, 4-byte VolumeSerialNumber (MS-XFAT 3.1.11). |
| `ntoskrnl.smbios_table_pointer_rva` | `rva` | `**UNSET** (distinct from 0)` | 0 |  | Intentionally unset: kernel-mode SMBIOS patching is out of scope. Do not populate from another build; measure only via WinDbg on the exact target build if a separate signed-driver track is ever approved. |
| `ndis.permanent_mac_ifblock_offset` | `rva` | `**UNSET** (distinct from 0)` | 0 |  | Intentionally unset: private ndis.sys layout varies per Windows 11 build and requires a kernel track. Never use community offsets (e.g. 0x466/0x488) without measurement on the exact build. |

---

## 6. Complete source bibliography (52 citations: 46 identifier + 6 cleanup)

| ID | Kind | Date | Author / thread | Title | URL |
|---|---|---|---|---|---|

| R-REG-01 | community | 2026-10-14 | Stack Overflow for Agents (community TIL) | Windows MachineGuid and Linux /etc/machine-id are copied unchanged by a naive clone | https://agents.stackoverflow.com/tils/5ad9164f-e0f8-4f2e-afe9-1dd444f79a08 |
| R-REG-02 | microsoft_learn | 2021-10-12 | Microsoft Learn | RegOverridePredefKey function (winreg.h) | https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regoverridepredefkey |
| R-REG-03 | microsoft_learn | 2023-02-08 | Microsoft Learn | SetComputerNameExW function (sysinfoapi.h) | https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-setcomputernameexw |
| R-REG-04 | community | 2020-11-22 | Castorix31 (Microsoft Q&A) | C++ calling the win32 API setComputerName() function can not modify the windows 10 computer name | https://learn.microsoft.com/en-us/answers/questions/171247/c-calling-the-win32-api-setcomputername-function-c |
| R-REG-05 | wdk | 2026-06-04 | Microsoft Learn | Computer Hardware ID (CHID) - Windows drivers | https://learn.microsoft.com/en-us/windows-hardware/drivers/install/computer-hardware-ids |
| R-REG-06 | microsoft_learn | 2024-11-19 | Microsoft Learn | HW_PROFILE_INFOW (winbase.h) | https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-hw_profile_infow |
| R-REG-07 | community | 2026-06-17 | RegistryParser | Windows Registry Hive Layout: Stable, Volatile, Linked | https://www.registryparser.com/en/blog/registry-hive-layout |
| R-REG-08 | community | 2000-08-30 | Paul Robichaux (O'Reilly) | HKLM\HARDWARE - Managing The Windows 2000 Registry | https://www.oreilly.com/library/view/managing-the-windows/1565929438/ch11s02.html |
| R-REG-09 | microsoft_learn | 2026-07-16 | Microsoft Learn | Registry Functions - Win32 apps | https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-functions |
| R-VOL-01 | microsoft_learn | 2023-04-24 | Microsoft Learn | GetVolumeInformationW function (fileapi.h) | https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw |
| R-VOL-02 | community | 2025-08-24 | sixtyvividtails | What is Volume Serial Number (NTFS 64-bit at $Boot 0x48, low DWORD shown by dir) | https://x.com/sixtyvividtails/status/1959634467443589304 |
| R-VOL-03 | community | 2004-03-05 | CodeProject contributor | Changing volume's serial number (FAT 0x27 / FAT32 0x43 / NTFS 0x48 VBR offsets) | https://www.codeproject.com/Articles/5825/Changing-volumes-serial-number |
| R-VOL-04 | ms_protocol | 2025-09-07 | Microsoft Learn | exFAT File System Specification (VolumeSerialNumber at byte 100 / 0x64, excluded from boot checksum) | https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification |
| R-VOL-05 | community | 2024-11-29 | ITProToday | A Mini-Treatise on Storage Device Identifiers in NTFS | https://www.itprotoday.com/data-storage/a-mini-treatise-on-storage-device-identifiers-in-ntfs |
| R-VOL-06 | microsoft_learn | 2021-05-17 | Microsoft Learn | FSCTL_LOCK_VOLUME (winioctl.h) | https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_lock_volume |
| R-VOL-07 | microsoft_learn | 2024-02-22 | Microsoft Learn | VOLUME_DISK_EXTENTS (winioctl.h) | https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-volume_disk_extents |
| R-VOL-08 | open_source | 2024-02-16 | Alexandr Makurin (Ae-Mc) | VolumeID - Open source Sysinternals VolumeID alternative (studied for format behavior only) | https://github.com/Ae-Mc/VolumeID |
| R-STO-01 | wdk | 2022-09-01 | Microsoft Learn (WDK) | STORAGE_DEVICE_DESCRIPTOR (ntddstor.h) | https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ns-ntddstor-_storage_device_descriptor |
| R-STO-02 | microsoft_learn | 2021-01-06 | Microsoft Learn | Win32_DiskDrive class | https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-diskdrive |
| R-STO-03 | microsoft_learn | 2018-05-30 | Microsoft Learn | Win32_PhysicalMedia class | https://learn.microsoft.com/en-us/previous-versions/windows/desktop/cimwin32a/win32-physicalmedia |
| R-STO-04 | microsoft_learn | 2019-07-27 | Microsoft Windows Blog Archive | Fixing Disk Signature Collisions | https://techcommunity.microsoft.com/t5/windows-blog-archive/fixing-disk-signature-collisions/ba-p/724114 |
| R-STO-05 | wdk | 2022-09-01 | Microsoft Learn (WDK) | IOCTL_DISK_GET_DRIVE_LAYOUT_EX (ntdddisk.h) | https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntdddisk/ni-ntdddisk-ioctl_disk_get_drive_layout_ex |
| R-SMB-01 | microsoft_learn | 2023-02-15 | Microsoft Learn | GetSystemFirmwareTable function (sysinfoapi.h) | https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable |
| R-SMB-02 | dmtf_spec | 2025-07-07 | DMTF | System Management BIOS (SMBIOS) Reference Specification DSP0134 Version 3.9.0 | https://www.dmtf.org/sites/default/files/standards/documents/DSP0134_3.9.0.pdf |
| R-SMB-03 | wdk | 2024-09-27 | Microsoft Learn | SMBIOS - Windows drivers | https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/smbios |
| R-SMB-04 | open_source | 2024-09-03 | Alan Cox, Jean Delvare (commit b70f6ee0f2e879deebc630da20d27d350407889e) | dmidecode.c (field offsets and length guards verified against DMTF DSP0134; studied, no code copied) | https://github.com/mirror/dmidecode/blob/b70f6ee0f2e879deebc630da20d27d350407889e/dmidecode.c |
| R-SMB-05 | microsoft_learn | 2023-11-09 | Microsoft Learn | Win32_ComputerSystemProduct class | https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystemproduct |
| R-SMB-06 | community | 2021-06-25 | Eric Siron (Microsoft Q&A MVP) | Is it possible to change the UUID of a Hyper-v Host server | https://learn.microsoft.com/en-gb/answers/questions/450978/is-it-possible-to-change-the-uuid-of-a-hyper-v-hos |
| R-SMB-07 | open_source | 2021-04-26 | Cuckoo Sandbox developers (archived) | Cuckoo Sandbox disguise.py (registry mssmbios\Data + ProductId artifact replacement in analysis VMs; studied only) | https://github.com/cuckoosandbox/cuckoo/blob/master/cuckoo/data/analyzer/windows/modules/auxiliary/disguise.py |
| R-MAC-01 | microsoft_learn | 2021-10-12 | Microsoft Learn | GetAdaptersAddresses function (iphlpapi.h) | https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses |
| R-MAC-02 | microsoft_learn | 2022-08-31 | Microsoft Learn | IP_ADAPTER_ADDRESSES_LH (iptypes.h) | https://learn.microsoft.com/en-us/windows/win32/api/iptypes/ns-iptypes-ip_adapter_addresses_lh |
| R-MAC-03 | wdk | 2018-10-17 | MicrosoftDocs (WDK DIF_PROPERTYCHANGE) | SP_PROPCHANGE_PARAMS (setupapi.h) - DICS_PROPCHANGE stops and restarts the device | https://github.com/MicrosoftDocs/sdk-api/blob/docs/sdk-api-src/content/setupapi/ns-setupapi-sp_propchange_params.md |
| R-MAC-04 | open_source | 2024-01-12 | sietseringers | MACAddressTool (registry NetworkAddress approach; studied only) | https://github.com/sietseringers/MACAddressTool |
| R-MAC-05 | community | 2026-04-23 | MonoVM | How to Change MAC Address Through the Windows Registry | https://monovm.com/blog/change-mac-address-through-the-registry/ |
| R-MAC-06 | community | 2025-11-20 | Windows OS Hub | Enable/Disable Random Hardware (MAC) Address for Wi-Fi on Windows | https://woshub.com/random-hardware-mac-address-windows/ |
| R-GPU-01 | microsoft_learn | 2024-02-22 | Microsoft Learn | DXGI_ADAPTER_DESC (dxgi.h) | https://learn.microsoft.com/en-us/windows/win32/api/dxgi/ns-dxgi-dxgi_adapter_desc |
| R-GPU-02 | microsoft_learn | 2023-06-12 | Microsoft Learn | Win32_VideoController class | https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-videocontroller |
| R-EFI-01 | microsoft_learn | 2023-02-08 | Microsoft Learn | GetFirmwareEnvironmentVariableW function (winbase.h) | https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfirmwareenvironmentvariablew |
| R-EFI-02 | microsoft_learn | 2023-02-08 | Microsoft Learn | SetFirmwareEnvironmentVariableW function (winbase.h) | https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setfirmwareenvironmentvariablew |
| R-EDID-01 | microsoft_learn | 2023-06-13 | Microsoft Learn | WmiMonitorID class (Root\wmi, E-EDID vendor/product identification; all properties read-only) | https://learn.microsoft.com/en-us/windows/win32/wmicoreprov/wmimonitorid |
| R-TPM-01 | microsoft_learn | 2021-01-07 | Microsoft Learn | Win32_Tpm class (Root\CIMV2\Security\MicrosoftTpm; physical presence required for state changes) | https://learn.microsoft.com/en-us/windows/win32/secprov/win32-tpm |
| R-COM-01 | community | undated (accessed 2026-12-06) | UnknownCheats community thread #333662 | All methods of retrieving unique identifiers (HWIDs) on your PC (registry mirror paths cross-check only) | https://www.unknowncheats.me/forum/printthread.php?t=333662 |
| R-VOL-09 | microsoft_learn | 2016-07-04 | Mark Russinovich (Microsoft Sysinternals) | VolumeID - Sysinternals (NTFS volume ID changes are not visible until next reboot; FAT media-change caveat) | https://learn.microsoft.com/en-us/sysinternals/downloads/volumeid |
| R-VOL-10 | ms_protocol | 2021-06-25 (accessed 2026-12-06) | Microsoft Open Specifications | [MS-FSCC]: FSCTL_GET_NTFS_VOLUME_DATA Reply - NTFS_VOLUME_DATA_BUFFER VolumeSerialNumber (8-byte format-time serial) | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/a5bae3a3-9025-4f07-b70d-e2247b01faa6 |
| R-MAC-07 | wdk | 2021-12-14 | Microsoft Windows Driver Kit (WDK) | Keywords That Can Be Edited - NDIS 6.0+ standardized NetworkAddress keyword (XX-XX-XX-XX-XX-XX, hyphens optional) | https://learn.microsoft.com/en-us/windows-hardware/drivers/network/keywords-that-can-be-edited |
| R-MAC-08 | wdk | 2021-02-03 (accessed 2026-12-06) | Microsoft Windows Driver Kit (WDK) | NdisReadNetworkAddress function (ndis.h) - NetworkAddress hex string under Class\{4d36e972...}\00xx; NDIS does not validate, miniport driver may reject | https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisreadnetworkaddress |
| R-CLN-01 | microsoft_learn | accessed 2026-12-07 | Microsoft Learn | SHAddToRecentDocs function (shlobj_core.h) - pv=NULL clears all recent/frequent usage data (Recent folder + Jump Lists) | https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shaddtorecentdocs |
| R-CLN-02 | microsoft_learn | accessed 2026-12-07 | Microsoft Learn | KNOWNFOLDERID (Knownfolders.h) - FOLDERID_LocalAppData / RoamingAppData / Recent / ProgramData canonical paths | https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid |
| R-CLN-03 | microsoft_learn | 2024-01-04 | Microsoft Learn | DeleteFileW function (fileapi.h) - long paths; read-only attribute; open handles require FILE_SHARE_DELETE; deletes symlink not target | https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-deletefilew |
| R-CLN-04 | microsoft_learn | 2024-02-22 | Microsoft Learn | RegDeleteTreeW function (winreg.h) - recursively deletes Explorer MRU subkeys and values; access rights | https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regdeletetreew |
| R-CLN-05 | microsoft_learn | 2024-02-22 | Microsoft Learn | SHEmptyRecycleBinW function (shellapi.h) - SHERB_NOCONFIRMATION / NOPROGRESSUI / NOSOUND; NULL root empties all drives | https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shemptyrecyclebinw |
| R-CLN-06 | microsoft_learn | accessed 2026-12-07 | Microsoft Learn | Naming Files, Paths, and Namespaces - extended-length Win32 paths, device/UNC namespaces, Maximum Path Length Limitation | https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file |

---

## 7. Optional trace cleanup — provenance, non-restorability & safety protocol

Trace cleanup (`spoof::TraceCleanup` + `spoof::win::TraceCleaner`) answers a separate operational need from identifier rotation: clearing local OS temporary files and Shell usage history. It is **not** folded into `BackupStep` / `RestorePoint` because restoring deleted `Temp` / `.pf` / jump-list files would both defeat cleanup and misrepresent what a backup can guarantee.

| Target ID | Default | Exact scope | API & evidence | What is deliberately NOT done |
|---|---|---|---|---|
| `user_temp` | ON | Contents of `GetTempPathW` and `FOLDERID_LocalAppData\Temp` (deduplicated); root folders kept; read-only bit cleared on regular files before retry; busy files skipped | `GetTempPathW`, `SHGetKnownFolderPath` (R-CLN-02), `FindFirstFileExW` + `DeleteFileW` / `RemoveDirectoryW` via `\\?\` (R-CLN-03, R-CLN-06) | No other users' profiles; no handle forcing; no process termination; junctions/symlinks skipped |
| `windows_temp` | ON | Contents of `%WINDIR%\Temp`; root kept | `GetWindowsDirectoryW` + R-CLN-03, R-CLN-06 | Servicing/`WinSxS`/`System32` never targeted; files in use by installers/services skipped |
| `recent_jumplists` | ON | `SHAddToRecentDocs(SHARD_PATHW, nullptr)` + files under `FOLDERID_Recent` (incl. `AutomaticDestinations` and `CustomDestinations`); those folders themselves kept | R-CLN-01, R-CLN-02, R-CLN-03 | Pinned/taskbar app registrations not edited; `explorer.exe` not killed |
| `prefetch` | ON (elevated) | **Top-level regular `*.pf` only** in `%WINDIR%\Prefetch` | `GetWindowsDirectoryW` + `ClassifyChildEntry(prefetchPfOnly)` + R-CLN-03 | `SysMain` service NOT stopped/disabled; `EnablePrefetcher`/`EnableSuperfetch` NOT modified; `ReadyBoot`, `Layout.ini`, `*.db`, subfolders kept; locked `.pf` skipped |
| `explorer_mru` | ON | Six fixed HKCU subkeys: `Explorer\RecentDocs`, `RunMRU`, `TypedPaths`, `WordWheelQuery`, `ComDlg32\OpenSavePidlMRU`, `ComDlg32\LastVisitedPidlMRU` | `RegQueryInfoKeyW` (scan) + `RegDeleteTreeW` (execute), `KEY_WOW64_64KEY` (R-CLN-04) | No `UserAssist`, `BAM`, `ShellBags`, `MountPoints2`, `USBSTOR`, or `Enum` deletion; absent keys treated as already clean; shell memory cache noted honestly |
| `wer_reports` | OFF (opt-in) | Contents of `ReportQueue` / `ReportArchive` under `%ProgramData%\Microsoft\Windows\WER` and `%LOCALAPPDATA%\Microsoft\Windows\WER`; queue roots kept | R-CLN-02, R-CLN-03, R-CLN-06 | `WerSvc` not stopped/reconfigured; no Event Log (`wevtutil` / `ClearEventLog`) clearing |
| `recycle_bin` | OFF (opt-in, red warning) | `SHQueryRecycleBinW` estimate in scan; `SHEmptyRecycleBinW(nullptr, nullptr, SHERB_NOCONFIRMATION \| SHERB_NOPROGRESSUI \| SHERB_NOSOUND)` on execute | R-CLN-05 | Never enabled by default, never implied by `default` target list; requires explicit selection + confirmation |

**Defense-in-depth deletion invariant (pure policy + Win32 walker):**
1. **OS-only root resolution:** no path textbox, profile field, or CLI argument can supply a directory to delete (`--targets` selects category IDs only).
2. **Local fixed-drive absolute paths only:** UNC / `\\?\UNC\` / device / relative roots are rejected (also prevents cleanup from generating SMB network traffic on folder-redirected profiles).
3. **Exact allowlist + ancestor refusal:** normalized root must equal one of that category's OS-resolved `expectedRoots`, must not be a drive root or contain `..`, must not equal/contain a forbidden root (`A:\`..`Z:\` present, `%WINDIR%`, `System32`, `SysWOW64`, `WinSxS`, `servicing`, profile/AppData/ProgramData/ProgramFiles/Desktop/Documents/Downloads roots), and must not equal/lie inside a protected path (`%ProgramData%\Spoof`, `GetExecutableDirectory()`, `ResolveConfigDir()`, `cwd`). If a protected directory lives *inside* an allowed root (e.g. running from `Temp\SpoofApp`), that subtree and its ancestors toward it are skipped and counted as `skippedProtected`.
4. **Reparse-point refusal:** root reparse points fail closed; child files/directories with `FILE_ATTRIBUTE_REPARSE_POINT` are neither followed nor unlinked (`skippedReparse`).
5. **Bounded, race-tolerant walk:** depth ≤ 64; global budget ≤ 400,000 visited entries sets `capReached` (and `ok=false`); vanished entries (`ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`) are benign; sharing/lock/access-denied/current-directory/delete-pending failures increment `skippedLocked` (after one read-only-clear retry for regular files); non-empty directories left behind by locked children are expected.
6. **Serialization & audit:** `Execute` acquires `Local\Spoof.TransactionEngine.Mutex` (5 s wait) shared with Apply/Restore/Recover; post-apply cleanup runs only after `Success` / `SuccessPendingReboot`. Each run writes `cleanup_<UTC>_<8hex>.json` via `FileJournal::EnsureRestrictedDirectory` + SDDL-restricted durable temp-write/flush/atomic-rename into `%ProgramData%\Spoof\CleanupLogs` (samples ≤ 120 and errors ≤ 40 per item; exact 64-bit counters preserved; audit-write failure surfaced separately in `logError`).

**Manual verification recipe on Windows 11:**
- Before/after scan: compare `SpoofCli.exe --cleanup-scan` counts against `(Get-ChildItem $env:TEMP -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum)`, `Get-ChildItem "$env:WINDIR\Prefetch\*.pf"`, and `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"`.
- Place a junction (`mklink /J "%TEMP%\spoof_junction_test" C:\SomeFolder`), an open locked file, and a read-only dummy file in `%TEMP%`; run cleanup; verify the junction target's contents are untouched, the junction is reported under `skippedReparse`, the open file is reported under `skippedLocked`, and `%ProgramData%\Spoof\RestorePoints` + `C:\SpoofApp` remain intact.
- Confirm `Get-Service SysMain` is unchanged, `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters` is unmodified, `ReadyBoot` / `Layout.ini` remain in `Prefetch`, and inspect the generated `%ProgramData%\Spoof\CleanupLogs\cleanup_*.json` ACL (`icacls`) for `BUILTIN\Administrators` + `NT AUTHORITY\SYSTEM` only.
