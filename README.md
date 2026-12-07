# Spoof — Windows 11 x64 Hardware Identifier Manager (User-Mode)

A standalone, elevated C++20 utility for managing and auditing Windows hardware/software identifiers through documented Windows APIs and registry paths — intended for personal privacy, reverse-engineering and anti-fraud/launcher QA consistency testing, malware/forensics labs, and compatibility testing.

- **UI:** `SpoofUi.exe` — Dear ImGui on Win32 + D3D11 (**standalone desktop window**, never an overlay or injected DLL) with two visually and logically separated atomic actions: **Apply profile** and **Restore originals**.
- **CLI:** `SpoofCli.exe` — headless inspection, validation, apply, restore, export, and crash recovery for automation.
- **Durable backups:** every original value is captured with exact type/bytes under `%ProgramData%\Spoof\RestorePoints` (Administrators/SYSTEM-only DACL, SHA-256-verified manifest + write-ahead journal) **before** any mutation. Failed steps roll back automatically in strict reverse order with readback verification; interrupted transactions are recoverable after process crash or reboot.
- **Hard scope boundary:** kernel-gated / firmware / TPM identifiers are **inspected and backed up only**, marked `requires_kernel_driver` or `not_supported_on_this_platform` in the UI, preflight plan, and restore file. Spoof never installs a driver, disables security software, touches game files, injects into other processes, contacts online services at runtime, or weakens Secure Boot / TPM / BitLocker.

Full provenance, per-identifier evidence separation, 46 citations, and manual Procmon / ReClass.NET / WinDbg verification recipes: **[RESEARCH.md](RESEARCH.md)**.

---

## 1. Support matrix on Windows 11 (UEFI + Secure Boot + TPM 2.0)

| Identifier | Status in this build | Mechanism & verification |
|---|---|---|
| `registry.machine_guid` (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`) | `supported` | Exact `REG_SZ` backup (64-bit view) → write → `RegFlushKey` → byte readback. |
| `registry.product_id` (`...\Windows NT\CurrentVersion\ProductId`) | `supported` | Exact `REG_SZ` backup → write → flush → readback (display string only; never touches `DigitalProductId`). |
| `registry.hw_profile_guid` (`...\IDConfigDB\Hardware Profiles\0001\HwProfileGuid`) | `supported` | `{UPPER-BRACED}` UUIDv4 `REG_SZ`, verified by readback. |
| `registry.sqm_machine_id` (`...\SQMClient\MachineId`) | `supported` (consumer usage community-reported) | `{UPPER-BRACED}` UUIDv4 `REG_SZ`; if `SQMClient` key is absent, recorded `not_present_on_machine` (does not fabricate hive branches). |
| `registry.sus_client_id` (`...\WindowsUpdate\SusClientId`) | `supported` (consumer usage community-reported) | Lowercase UUIDv4 `REG_SZ`, verified by readback. |
| `registry.computer_name` | `supported_requires_reboot` | `SetComputerNameExW(ComputerNamePhysicalDnsHostname)`, ≤15 NetBIOS-safe chars; blocked by default on AD domain-joined machines. |
| `network.mac_address` | `unverified` in plan → `supported` **only** after readback | Match `NetCfgInstanceId` → `DICS_STOP` → write locally-administered unicast `NetworkAddress` → `DICS_START` → poll `GetAdaptersAddresses` active MAC (up to 15 s). Driver ignores override ⇒ step fails and rolls back. |
| `volume.serial` (non-system NTFS / FAT16 / FAT32 / exFAT) | `supported` (or `supported_requires_reboot` if NTFS VSN cache lags) | Backup full VBR sector → `FSCTL_LOCK_VOLUME` → confirm sector unchanged → `FSCTL_DISMOUNT_VOLUME` → patch serial offset → flush → unlock → raw VBR readback + `GetVolumeInformationW`. |
| `volume.serial` on system/boot/ESP/pagefile volumes | `blocked_online_system_volume` | Never locked or written online. |
| `volume.serial` on BitLocker / unknown-encryption / ReFS / RAW | `not_supported_on_this_platform` | Refused; original metadata still inspected where readable. |
| `registry.custom` (allowlisted `REG_SZ` / `REG_DWORD` / `REG_BINARY`) | `supported` | Path denylist (SAM/SECURITY/BCD/HARDWARE/Services/Enum/SecureBoot/Lsa/ComputerName/NetClass/Defender/Run/Winlogon/Policies/IFEO/Cryptography; `ControlSet00N` normalized) + mandatory catalog source ID + exact-type match. |
| `smbios` (raw RSMB + Types 0/1/2/3/4/17) | `requires_kernel_driver` (inspect & backup) | `GetSystemFirmwareTable('RSMB')` raw bytes + DMTF DSP0134 summary saved in restore point. Offline rebuilder is preview/fixture-only. |
| `storage.hwid` (inquiry serial, model, PNPDeviceID, HWIDs) | `requires_kernel_driver` (inspect & backup) | `IOCTL_STORAGE_QUERY_PROPERTY` + `CM_*` snapshot. Disk signatures never modified (BCD boot risk). |
| `gpu.identity` (DXGI `AdapterLuid`, PCI IDs) | `requires_kernel_driver` (inspect & backup) | `IDXGIFactory1::EnumAdapters1` snapshot. |
| `registry.system_information` (CHIDs + `HKLM\HARDWARE` mirrors) | `not_supported_on_this_platform` (inspect & backup) | Exact-type registry snapshots; CHIDs and volatile `HKLM\HARDWARE` are derived/rebuilt at boot from firmware. |
| `efi.variables` | `not_supported_on_this_platform` (inspect & backup) | Read-only with `SeSystemEnvironmentPrivilege` (`SecureBoot`, `SetupMode`, `BootCurrent`, `Timeout`, `BootOrder`, `OsIndicationsSupported`). |
| `monitor.edid` | `not_supported_on_this_platform` (inspect & backup) | `WmiMonitorID` + raw monitor class `EDID` `REG_BINARY` + SHA-256. |
| `tpm.identity` | `not_supported_on_this_platform` (inspect & backup) | `Win32_Tpm` + `Services\TPM\WMI` EK hash values. No clear/ownership/physical-presence changes. |

---

## 2. Prerequisites & pinned dependencies

**Target toolchain (primary):**
- Windows 11 x64
- Visual Studio 2022 with **MSVC v143** (`Desktop development with C++`) and **Windows 11 SDK** (`10.0.22621` or newer)
- CMake **3.24+** (bundled with Visual Studio 2022)
- Internet access on first configure so CMake `FetchContent` can download and SHA-256-verify the two pinned dependencies:

| Dependency | Version | Immutable commit | Tarball SHA-256 (`URL_HASH`) |
|---|---|---|---|
| [nlohmann/json](https://github.com/nlohmann/json) | v3.12.0 | `55f93686c01528224f448c19128836e7df245f72` | `67f4cdd9ca930c9c1e130af4a437c7fc98fab77a2846fc2d2a14b4943831f8ef` |
| [ocornut/imgui](https://github.com/ocornut/imgui) | v1.93.1 | `1ddd7ee13d12cf2663ca175141e38398fab39711` | `746b8d9c2e5c636cb539b5495db4085b58bf724ec6d3f91d4a2dd2e02780196f` |

---

## 3. Exact build commands (MSVC v143, x64, C++20)

From a normal PowerShell or **x64 Native Tools Command Prompt for VS 2022** at the repository root:

```powershell
# 1) Configure with Visual Studio 2022 generator (x64)
cmake --preset msvc-x64-release

# 2) Build SpoofCore + SpoofWin + SpoofCli.exe + SpoofUi.exe and stage config/
cmake --build --preset msvc-x64-release
```

Artifacts land in:

```text
out\build\msvc-x64-release\Release\SpoofUi.exe
out\build\msvc-x64-release\Release\SpoofCli.exe
out\build\msvc-x64-release\Release\config\identifier_catalog.json
out\build\msvc-x64-release\Release\config\platform_resolver.json
out\build\msvc-x64-release\Release\config\profiles\privacy_standard.json
out\build\msvc-x64-release\Release\config\profiles\qa_launcher_full.json
```

### Alternatives
- **Debug build:** `cmake --preset msvc-x64-debug && cmake --build --preset msvc-x64-debug`
- **MSVC + Ninja single-config** (from *x64 Native Tools Command Prompt for VS 2022*):
  ```bat
  cmake --preset msvc-x64-ninja-release
  cmake --build --preset msvc-x64-ninja-release
  ```
  Outputs are directly in `out\build\msvc-x64-ninja-release\`.
- **CLI only:** add `-DSPOOF_BUILD_UI=OFF` at configure time. **UI only:** `-DSPOOF_BUILD_CLI=OFF`.
- **Secondary non-MSVC syntax/link cross-check** (`zig c++` / MinGW-w64; not a substitute for MSVC + runtime testing):
  ```powershell
  cmake --preset zig-x64-windows-check -DZIG_EXECUTABLE=C:\tools\zig\zig.exe
  cmake --build --preset zig-x64-windows-check
  ```

Both executables embed `requireAdministrator` and `longPathAware` manifests (and `PerMonitorV2` DPI awareness for `SpoofUi.exe`).

---

## 4. Using the ImGui menu (`SpoofUi.exe`)

1. Launch `SpoofUi.exe` (UAC prompts for Administrator; unelevated launch exits with a clear error).
2. Review the top status bar: OS build + UBR (`unset` is distinct from `0`), elevation, UEFI/Legacy mode, Secure Boot state, AD domain membership.
3. If a prior run crashed or lost power mid-transaction, a red **INTERRUPTED OR PARTIAL TRANSACTION DETECTED** banner blocks new applies until you click **Recover now...** (or run `SpoofCli.exe --recover`).
4. **Action 1 — Apply profile** (blue panel):
   - Pick a profile (`privacy_standard` or `qa_launcher_full`) or enter a custom `.json` path.
   - Click **Preview plan** (required before Apply): inspects live state, materializes random values, checks registry types / BitLocker / pending renames / stacked backups, and shows Original → Planned for every step.
   - Click **Apply profile...** → **Confirm**. Backups hit disk before any write; matched NICs briefly restart; matched non-system volumes lock/dismount/remount. Live per-step outcomes stream into **Plan & Execution**.
5. **Action 2 — Restore originals** (amber panel):
   - Select a restore point (defaults to newest `Applied` / partial restore point) and click **Restore originals...** → **Confirm**.
   - Reverts every mutated step in reverse order and verifies original bytes / active MAC / raw VBR.
6. **Reboot banner:** computer rename (and NTFS VSN when Windows caches the old serial until reboot per Sysinternals VolumeID) raises an amber **REBOOT REQUIRED** banner with a copyable `shutdown /r /t 0` command (Spoof never force-reboots your machine).
7. Tabs: **Plan & Execution** (plan table + live log + explicit outcome), **Current machine** (live read-only inspection + JSON export), **Support & provenance** (per-identifier support badges, verification status, copyable source URLs, manual recipes, and `platform_resolver.json` values).

Closing the window while a transaction is running is blocked until the bounded step completes so the WAL finishes cleanly.

---

## 5. CLI reference (`SpoofCli.exe`)

Run from an **elevated** PowerShell / cmd in the output directory:

```powershell
.\SpoofCli.exe --help
.\SpoofCli.exe --inspect --json baseline.json
.\SpoofCli.exe --catalog
.\SpoofCli.exe --profiles
.\SpoofCli.exe --validate privacy_standard
.\SpoofCli.exe --apply privacy_standard              # interactive [y/N] confirmation
.\SpoofCli.exe --apply qa_launcher_full --yes        # scripted apply
.\SpoofCli.exe --restore-points
.\SpoofCli.exe --restore --yes                       # newest Applied restore point
.\SpoofCli.exe --restore 20261206T... --yes          # exact ID or unambiguous prefix
.\SpoofCli.exe --recover --yes
.\SpoofCli.exe --export-restore <id> E:\SpoofBackups
```

Flags: `--config-dir <dir>`, `--yes`, `--allow-stacked` (permit applying while another restore point is still `Applied`), `--allow-domain-rename` (permit rename attempt on AD-joined host).

**Exit codes:**
- `0` — success / restored / recovered / nothing to restore
- `1` — failure (preflight refused, apply failed, partial rollback, integrity error, user cancelled)
- `2` — invalid command-line usage
- `10` — apply or restore completed, **reboot required**

---

## 6. Profile JSON format (`schema_version: "1.0.0"`)

`on_unsupported` is `"skip_and_record"` (default) or `"abort_apply"` (refuse preflight if any requested mutable target is missing/blocked). Each identifier uses `"mode": "generate_random"` (CSPRNG via `BCryptGenRandom`) or `"mode": "explicit"` with `"value"`.

```json
{
  "schema_version": "1.0.0",
  "name": "my_qa_profile",
  "description": "Deterministic QA fixture values",
  "on_unsupported": "abort_apply",
  "identifiers": {
    "registry.machine_guid": {
      "enabled": true,
      "mode": "explicit",
      "value": "4f81c2a0-91b4-4c6e-8f2d-0a5b7c9d1e3f"
    },
    "registry.product_id": { "enabled": false, "mode": "generate_random" },
    "registry.hw_profile_guid": { "enabled": true, "mode": "generate_random" },
    "registry.sqm_machine_id": { "enabled": true, "mode": "generate_random" },
    "registry.sus_client_id": { "enabled": false, "mode": "generate_random" },
    "registry.computer_name": { "enabled": true, "mode": "generate_random", "prefix": "QA-PC-" },
    "volume.serial": [
      { "enabled": true, "target": "D:\\", "mode": "explicit", "value": "A1B2-C3D4" }
    ],
    "network.mac_address": [
      {
        "enabled": true,
        "adapter_match": "all_physical",
        "mode": "generate_random",
        "require_locally_administered": true
      }
    ],
    "smbios": { "enabled": true },
    "storage.hwid": { "enabled": true },
    "gpu.identity": { "enabled": true },
    "efi.variables": { "enabled": true },
    "monitor.edid": { "enabled": true },
    "tpm.identity": { "enabled": true },
    "registry.system_information": { "enabled": true },
    "registry.custom": [
      {
        "enabled": true,
        "id": "qa.fixture_tag",
        "root": "HKLM",
        "subkey": "SOFTWARE\\SpoofLab\\QaFixtures",
        "value_name": "FixtureTag",
        "reg_type": "REG_SZ",
        "value": "run-2026-12-06",
        "provenance_source_id": "R-REG-09"
      }
    ]
  }
}
```

- `volume.serial[].target`: `"all_non_system"` or a drive root such as `"D:\\"`. Explicit value accepts `XXXX-XXXX`, 8 hex digits, or (NTFS only) 16 hex digits / `XXXX-XXXX-XXXX-XXXX`.
- `network.mac_address[].adapter_match`: `"all_physical"` (heuristic documented in `RESEARCH.md`), an exact `{NetCfgInstanceId}` GUID, or a case-insensitive substring of adapter description/friendly name. Explicit MACs accept `AA:BB:CC:DD:EE:FF` or 12 hex digits.
- `registry.custom[]`: `reg_type` is `REG_SZ` (UTF-8 text), `REG_DWORD` (8 hex digits = 4 little-endian bytes), or `REG_BINARY` (hex bytes). Built-in/security branches are blocked; `provenance_source_id` must exist in `identifier_catalog.json`.

---

## 7. Safety & operational caveats

- **MachineGuid / ProductId:** changing them can invalidate per-install software licenses, IIS/machine-bound config, WSUS registration, or telemetry continuity. Always keep the restore point (`--export-restore` copies it to external storage if needed).
- **Network:** `DICS_STOP` / `DICS_START` briefly drops connectivity on matched adapters (do not run MAC changes over RDP on the same NIC). Many Wi-Fi/USB drivers ignore `NetworkAddress`; Spoof detects this by readback and rolls back.
- **Volumes:** close Explorer windows, terminals, and apps using target non-system drives so `FSCTL_LOCK_VOLUME` succeeds. **Never run Spoof from the volume you want to patch** — Windows keeps the running `.exe` image locked on that volume, so locking e.g. `D:` while running from `D:\spoofer\...` will fail and roll back. Copy `SpoofUi.exe`, `SpoofCli.exe`, and `config\` to `C:\SpoofApp\` and run from `C:`. Per Microsoft Sysinternals VolumeID, NTFS serial changes may remain cached in `GetVolumeInformationW` until reboot even when the on-disk VBR is already updated and verified.
- **Domain-joined machines:** computer rename is blocked unless `--allow-domain-rename` / UI checkbox is explicitly enabled; renaming an AD member locally without domain coordination breaks domain trust.

---

## 8. Verification status (honest boundary)

- **Verified here (Linux x86_64 sandbox):** full CMake + FetchContent (real tarball download + SHA-256) cross-build of `SpoofCli.exe` and `SpoofUi.exe` with Clang 19/MinGW-w64 — **0 warnings, exit 0**; PE32+ `0x8664` headers, console/GUI subsystems, and embedded `requireAdministrator`/`longPathAware` manifests checked directly in the PE files; **6,498 pure-logic assertions** and **10,000 mutation-fuzz iterations** under ASan+UBSan with **0 errors**.
- **Verified on Windows host (2026-12-07):** Release x64 build with **MSVC 19.44.35230.0** (Visual Studio 2022, Windows SDK `10.0.26100.0`, `/W4 /permissive- /sdl`) succeeded — `SpoofCli.exe` and `SpoofUi.exe` linked cleanly with embedded manifests.
- **Not yet verified:** **live execution on Windows 11** (registry writes, SetupAPI NIC restart, `FSCTL_LOCK_VOLUME` VBR patching, WMI/DXGI/RSMB reads, D3D11 window rendering) — the development sandbox is Linux with no Windows runtime.
- **Shortest first verification step on Windows 11:** build with `cmake --preset msvc-x64-release && cmake --build --preset msvc-x64-release`, open an elevated PowerShell in `out\build\msvc-x64-release\Release`, run `.\SpoofCli.exe --inspect --json before.json` and `.\SpoofCli.exe --validate privacy_standard`, then apply on a test VM (preferably with a single non-system scratch NTFS volume `D:` and one Ethernet NIC), compare with `reg query` / `ipconfig /all` / `vol D:`, and run `.\SpoofCli.exe --restore --yes` to confirm every original value matches `before.json`.
