#include "Mutators.hpp"

#include "RegistryBackend.hpp"
#include "WinHandles.hpp"
#include "spoof/BootSector.hpp"
#include "spoof/Encoding.hpp"
#include "spoof/Generators.hpp"

#include <winioctl.h>
#include <devguid.h>
#include <iphlpapi.h>
#include <setupapi.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

namespace spoof::win {

namespace {

std::wstring GuidVolumeToRawHandlePath(std::string_view utf8GuidPath) {
    const auto w = Utf8ToWide(utf8GuidPath);
    if (!w) return {};
    std::wstring s = *w;
    if (s.rfind(L"\\\\?\\", 0) == 0) {
        s.replace(0, 4, L"\\\\.\\");
    }
    while (!s.empty() && s.back() == L'\\') {
        s.pop_back();
    }
    return s;
}

class VolumeLockGuard {
public:
    ~VolumeLockGuard() {
        if (h_ != nullptr && locked_) {
            DWORD bytes = 0;
            ::DeviceIoControl(h_, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
        }
    }
    void Bind(HANDLE h) {
        h_ = h;
        locked_ = true;
    }
    bool UnlockNow(WinError& err) {
        if (h_ == nullptr || !locked_) return true;
        DWORD bytes = 0;
        if (!::DeviceIoControl(h_, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr)) {
            err = MakeLastError("FSCTL_UNLOCK_VOLUME", ::GetLastError());
            return false;
        }
        locked_ = false;
        return true;
    }

private:
    HANDLE h_ = nullptr;
    bool locked_ = false;
};

class AdapterStopGuard {
public:
    AdapterStopGuard(HDEVINFO devs, const SP_DEVINFO_DATA& did) : devs_(devs), did_(did) {}
    ~AdapterStopGuard() {
        if (stopped_) {
            WinError ignored;
            ChangeState(DICS_START, ignored);
        }
    }
    bool ChangeState(DWORD stateChange, WinError& err) {
        SP_PROPCHANGE_PARAMS params{};
        params.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        params.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
        params.StateChange = stateChange;
        params.Scope = DICS_FLAG_CONFIGSPECIFIC;
        params.HwProfile = 0;
        if (!::SetupDiSetClassInstallParamsW(devs_, &did_, &params.ClassInstallHeader, sizeof(params))) {
            err = MakeLastError("SetupDiSetClassInstallParamsW(DIF_PROPERTYCHANGE)", ::GetLastError());
            return false;
        }
        if (!::SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, devs_, &did_)) {
            const DWORD code = ::GetLastError();
            // ERROR_NOT_DISABLEABLE: driver cannot be stopped via PnP property change in current state.
            err = MakeLastError("SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, state=" +
                                    std::to_string(stateChange) + ")", code);
            return false;
        }
        stopped_ = (stateChange == DICS_STOP);
        return true;
    }

private:
    HDEVINFO devs_ = nullptr;
    SP_DEVINFO_DATA did_{};
    bool stopped_ = false;
};

bool FindNetDevice(
    HDEVINFO devs,
    const std::string& expectedInstanceId,
    const std::string& expectedNetCfgGuid,
    SP_DEVINFO_DATA& outDid) {
    const auto wantInst = Utf8ToWide(expectedInstanceId);
    const std::string wantGuid = ToUpperAscii(TrimAscii(expectedNetCfgGuid));
    if (!wantInst || wantInst->empty()) return false;

    for (DWORD idx = 0; idx < 512; ++idx) {
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        if (!::SetupDiEnumDeviceInfo(devs, idx, &did)) {
            break;
        }
        wchar_t instId[512]{};
        if (!::SetupDiGetDeviceInstanceIdW(devs, &did, instId, static_cast<DWORD>(std::size(instId)), nullptr)) {
            continue;
        }
        if (_wcsicmp(instId, wantInst->c_str()) != 0) {
            continue;
        }
        UniqueHKey drvKey(::SetupDiOpenDevRegKey(devs, &did, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE));
        if (!drvKey) continue;
        wchar_t guidBuf[128]{};
        DWORD size = sizeof(guidBuf);
        DWORD type = REG_SZ;
        if (::RegQueryValueExW(drvKey.Get(), L"NetCfgInstanceId", nullptr, &type,
                               reinterpret_cast<LPBYTE>(guidBuf), &size) == ERROR_SUCCESS && type == REG_SZ) {
            if (ToUpperAscii(TrimAscii(WideToUtf8(guidBuf))) == wantGuid) {
                outDid = did;
                return true;
            }
        }
    }
    return false;
}

std::optional<MacAddress> ReadActiveMacByNetCfgGuid(const std::string& netCfgGuid, bool& adapterSeen) {
    adapterSeen = false;
    ULONG bufLen = 16384;
    std::vector<uint8_t> buf(bufLen);
    ULONG ret = ::GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
                                       reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW && bufLen <= 1024u * 1024u) {
        buf.resize(bufLen);
        ret = ::GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
                                     reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return std::nullopt;

    const std::string want = ToUpperAscii(TrimAscii(netCfgGuid));
    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        if (aa->AdapterName && ToUpperAscii(TrimAscii(aa->AdapterName)) == want) {
            adapterSeen = true;
            if (aa->PhysicalAddressLength == 6) {
                MacAddress mac{};
                std::memcpy(mac.data(), aa->PhysicalAddress, 6);
                return mac;
            }
            return std::nullopt;
        }
    }
    return std::nullopt;
}

bool PollActiveMacUntil(
    const std::string& netCfgGuid,
    const MacAddress& expected,
    std::chrono::milliseconds timeout,
    MacAddress& lastObserved,
    bool& everSeen) {
    everSeen = false;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (true) {
        bool seen = false;
        const auto cur = ReadActiveMacByNetCfgGuid(netCfgGuid, seen);
        if (seen) everSeen = true;
        if (cur) {
            lastObserved = *cur;
            if (*cur == expected) {
                return true;
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
    }
}

bool SetComputerNameVerified(const std::string& expectedCurrent, const std::string& newName, WinError& err) {
    if (!IsValidComputerName(newName)) {
        err = MakeLastError("invalid computer name (must be 1..15 chars [A-Z0-9-], NetBIOS-safe)", ERROR_INVALID_NAME);
        return false;
    }
    wchar_t buf[256]{};
    DWORD len = static_cast<DWORD>(std::size(buf));
    if (!::GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf, &len) || len >= std::size(buf)) {
        err = MakeLastError("GetComputerNameExW(ComputerNamePhysicalDnsHostname)", ::GetLastError());
        return false;
    }
    const std::string current = WideToUtf8(std::wstring_view(buf, len));
    if (ToUpperAscii(current) != ToUpperAscii(expectedCurrent)) {
        err = MakeLastError("active computer name changed externally since backup: '" + current +
                                "' != '" + expectedCurrent + "'", ERROR_BUSY);
        return false;
    }
    const auto wNew = Utf8ToWide(NormalizeComputerName(newName));
    if (!wNew) {
        err = MakeLastError("computer name UTF-8 conversion", ERROR_NO_UNICODE_TRANSLATION);
        return false;
    }
    if (!::SetComputerNameExW(ComputerNamePhysicalDnsHostname, wNew->c_str())) {
        err = MakeLastError("SetComputerNameExW(ComputerNamePhysicalDnsHostname, " + newName + ")", ::GetLastError());
        return false;
    }
    // Read back the pending ComputerName hive value (active name changes only after reboot).
    RegistrySnapshot pending;
    if (!RegistryBackend::ReadValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
                                    "ComputerName", pending, err) ||
        !pending.existed || pending.regType != kRegSz) {
        if (!err) err = MakeLastError("pending ComputerName value missing after SetComputerNameExW", ERROR_INVALID_DATA);
        return false;
    }
    const auto txt = DecodeRegSz(pending.rawData);
    if (!txt || ToUpperAscii(*txt) != ToUpperAscii(NormalizeComputerName(newName))) {
        err = MakeLastError("pending ComputerName readback mismatch", ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

} // namespace

ComputerNameState InspectComputerNameState() {
    ComputerNameState st;
    RegistrySnapshot active, pending;
    WinError err;
    if (RegistryBackend::ReadValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName",
                                   "ComputerName", active, err) && active.existed && active.regType == kRegSz) {
        if (const auto t = DecodeRegSz(active.rawData)) st.activeName = *t;
    }
    if (RegistryBackend::ReadValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
                                   "ComputerName", pending, err) && pending.existed && pending.regType == kRegSz) {
        if (const auto t = DecodeRegSz(pending.rawData)) st.pendingName = *t;
    }
    if (!st.activeName.empty() && !st.pendingName.empty()) {
        st.renamePendingReboot = ToUpperAscii(st.activeName) != ToUpperAscii(st.pendingName);
    }
    return st;
}

bool SetAdapterMacOverride(
    const MacSnapshot& original,
    const std::optional<MacAddress>& targetOverride,
    bool checkConcurrentRegistryEdit,
    WinError& err) {
    err.Clear();
    if (targetOverride && !IsUnicastLocallyAdministered(*targetOverride)) {
        err = MakeLastError("refusing multicast or non-locally-administered MAC override", ERROR_INVALID_PARAMETER);
        return false;
    }
    if (original.deviceInstanceId.empty() || original.netCfgInstanceId.empty() || original.classSubkey.empty()) {
        err = MakeLastError("adapter snapshot lacks PNPDeviceID / NetCfgInstanceId / class subkey", ERROR_INVALID_DATA);
        return false;
    }

    RegistrySnapshot currentReg;
    if (!RegistryBackend::ReadValue("HKLM", original.classSubkey, "NetworkAddress", currentReg, err)) {
        return false;
    }
    if (checkConcurrentRegistryEdit) {
        if (currentReg.existed != original.networkAddressValue.existed ||
            (currentReg.existed &&
             (currentReg.regType != original.networkAddressValue.regType ||
              currentReg.rawData != original.networkAddressValue.rawData))) {
            err = MakeLastError("NetworkAddress registry value changed externally since backup", ERROR_BUSY);
            return false;
        }
    }

    UniqueHDevInfo devs(::SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT));
    if (!devs) {
        err = MakeLastError("SetupDiGetClassDevsW(GUID_DEVCLASS_NET)", ::GetLastError());
        return false;
    }
    SP_DEVINFO_DATA did{};
    if (!FindNetDevice(devs.Get(), original.deviceInstanceId, original.netCfgInstanceId, did)) {
        err = MakeLastError("adapter devnode not found or NetCfgInstanceId mismatch for " + original.deviceInstanceId,
                            ERROR_DEV_NOT_EXIST);
        return false;
    }

    AdapterStopGuard restart(devs.Get(), did);
    if (!restart.ChangeState(DICS_STOP, err)) {
        return false;
    }

    // Write or remove the override while the miniport is halted so NDIS re-reads it at binding.
    if (!checkConcurrentRegistryEdit) {
        if (!RegistryBackend::RestoreValueVerified(original.networkAddressValue, err)) {
            restart.ChangeState(DICS_START, err);
            return false;
        }
    } else if (targetOverride) {
        const auto encoded = EncodeRegSz(FormatMacRegistry(*targetOverride));
        RegistrySnapshot writeTarget = original.networkAddressValue;
        writeTarget.root = "HKLM";
        writeTarget.subkey = original.classSubkey;
        writeTarget.valueName = "NetworkAddress";
        if (currentReg.existed && currentReg.regType != kRegSz) {
            restart.ChangeState(DICS_START, err);
            err = MakeLastError("existing NetworkAddress has non-REG_SZ type", ERROR_INVALID_DATATYPE);
            return false;
        }
        UniqueHKey key;
        const auto wSub = Utf8ToWide(original.classSubkey);
        LSTATUS st = wSub ? ::RegCreateKeyExW(HKEY_LOCAL_MACHINE, wSub->c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                              KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, key.Put(), nullptr)
                          : ERROR_NO_UNICODE_TRANSLATION;
        if (st != ERROR_SUCCESS) {
            restart.ChangeState(DICS_START, err);
            err = MakeLastError("RegCreateKeyExW(NetworkAddress)", static_cast<DWORD>(st));
            return false;
        }
        st = ::RegSetValueExW(key.Get(), L"NetworkAddress", 0, REG_SZ, encoded.data(),
                              static_cast<DWORD>(encoded.size()));
        if (st != ERROR_SUCCESS) {
            restart.ChangeState(DICS_START, err);
            err = MakeLastError("RegSetValueExW(NetworkAddress)", static_cast<DWORD>(st));
            return false;
        }
        st = ::RegFlushKey(key.Get());
        if (st != ERROR_SUCCESS) {
            restart.ChangeState(DICS_START, err);
            err = MakeLastError("RegFlushKey(NetworkAddress)", static_cast<DWORD>(st));
            return false;
        }
    } else {
        if (!RegistryBackend::RestoreValueVerified(original.networkAddressValue, err)) {
            restart.ChangeState(DICS_START, err);
            return false;
        }
    }

    if (!restart.ChangeState(DICS_START, err)) {
        return false;
    }

    // Verify that NDIS actually programmed the requested address (many Wi-Fi/USB drivers silently ignore it).
    const bool expectSpecificActiveMac = checkConcurrentRegistryEdit || original.networkAddressValue.existed;
    if (!expectSpecificActiveMac) {
        // Original state had no NetworkAddress override: registry deletion + successful restart completes revert.
        // Burned-in MAC on USB RNDIS / mobile broadband devices is device-controlled and may change across resets.
        return true;
    }
    const MacAddress expected = checkConcurrentRegistryEdit ? *targetOverride : original.currentMac;
    MacAddress observed{};
    bool seen = false;
    if (!PollActiveMacUntil(original.netCfgInstanceId, expected, std::chrono::seconds(15), observed, seen)) {
        const std::string observedStr = seen ? FormatMacColon(observed) : "<adapter not reported>";
        err = MakeLastError(
            "MAC readback verification failed for " + original.driverDesc + ": expected " +
                FormatMacColon(expected) + ", active " + observedStr +
                (checkConcurrentRegistryEdit
                     ? " (NIC driver/firmware likely ignores NetworkAddress override)"
                     : " (restored override not reflected in active MAC)"),
            ERROR_REVISION_MISMATCH);
        return false;
    }
    return true;
}

bool WriteVolumeSerialVerified(
    const VolumeSnapshot& original,
    uint32_t targetSerial32,
    std::optional<uint64_t> targetSerial64,
    bool restoreExactOriginalSector,
    bool* outRequiresReboot,
    WinError& err) {
    err.Clear();
    if (outRequiresReboot) *outRequiresReboot = false;
    if (original.isSystemVolume || original.isBootVolume || original.hasPageFile) {
        err = MakeLastError("refusing online VBR write on system/boot/pagefile volume " + original.rootPath,
                            ERROR_ACCESS_DENIED);
        return false;
    }
    if (original.bitLockerProtected || !original.bitLockerStatusKnown) {
        err = MakeLastError("refusing VBR write when BitLocker is enabled or state is unknown on " + original.rootPath,
                            ERROR_ACCESS_DENIED);
        return false;
    }
    if (!original.bootSectorCaptured || original.bootSector.size() < 512 || original.bootSector.size() > 4096) {
        err = MakeLastError("missing or invalid captured boot sector for " + original.rootPath, ERROR_INVALID_DATA);
        return false;
    }
    if (!restoreExactOriginalSector && original.serial32 == targetSerial32 &&
        (!targetSerial64 || !original.serial64 || *targetSerial64 == *original.serial64)) {
        return true; // Already at target serial; avoid unnecessary dismount.
    }
    const std::wstring rawPath = GuidVolumeToRawHandlePath(original.volumeGuidPath);
    if (rawPath.empty()) {
        err = MakeLastError("invalid volume GUID path", ERROR_INVALID_NAME);
        return false;
    }

    UniqueHandle h(::CreateFileW(rawPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_WRITE_THROUGH, nullptr));
    if (!h) {
        err = MakeLastError("CreateFileW(" + WideToUtf8(rawPath) + ")", ::GetLastError());
        return false;
    }

    VolumeLockGuard lockGuard;
    bool locked = false;
    DWORD lastLockErr = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 5; ++attempt) {
        DWORD bytes = 0;
        if (::DeviceIoControl(h.Get(), FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr)) {
            locked = true;
            break;
        }
        lastLockErr = ::GetLastError();
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    if (!locked) {
        err = MakeLastError("FSCTL_LOCK_VOLUME(" + original.rootPath +
                                ") failed; close Explorer windows, terminals, or apps using this drive",
                            lastLockErr);
        return false;
    }
    lockGuard.Bind(h.Get());

    const size_t sectorSize = original.bootSector.size();
    std::vector<uint8_t> currentSector(sectorSize, 0);
    LARGE_INTEGER zero{};
    DWORD ioBytes = 0;
    if (!::SetFilePointerEx(h.Get(), zero, nullptr, FILE_BEGIN) ||
        !::ReadFile(h.Get(), currentSector.data(), static_cast<DWORD>(sectorSize), &ioBytes, nullptr) ||
        ioBytes != sectorSize) {
        err = MakeLastError("ReadFile(VBR sector 0) partial or failed", ::GetLastError());
        return false;
    }

    if (currentSector == original.bootSector) {
        // Unchanged since backup: patch below.
    } else {
        const auto parsed = ParseBootSector(currentSector);
        if (!parsed) {
            err = MakeLastError("on-disk boot sector no longer parses as expected filesystem", ERROR_INVALID_DATA);
            return false;
        }
        if (!restoreExactOriginalSector && parsed->serial32 == targetSerial32) {
            if (!lockGuard.UnlockNow(err)) return false;
            h.Reset();
            return true; // Already at requested serial.
        }
        if (restoreExactOriginalSector && currentSector == original.bootSector) {
            if (!lockGuard.UnlockNow(err)) return false;
            h.Reset();
            return true;
        }
        // During an explicit restore/rollback the volume serial is expected to differ from the original;
        // verify that only the serial bytes changed before overwriting the exact saved sector.
        if (restoreExactOriginalSector) {
            auto patchedFromCurrent = PatchBootSectorSerial(currentSector, original.serial32, original.serial64);
            if (!patchedFromCurrent || *patchedFromCurrent != original.bootSector) {
                err = MakeLastError("volume boot sector changed outside the serial field since backup; refusing overwrite",
                                    ERROR_BUSY);
                return false;
            }
        } else {
            err = MakeLastError("volume boot sector changed externally since backup", ERROR_BUSY);
            return false;
        }
    }

    DWORD bytes = 0;
    if (!::DeviceIoControl(h.Get(), FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr)) {
        err = MakeLastError("FSCTL_DISMOUNT_VOLUME(" + original.rootPath + ")", ::GetLastError());
        return false;
    }

    std::vector<uint8_t> toWrite;
    if (restoreExactOriginalSector) {
        toWrite = original.bootSector;
    } else {
        std::string patchErr;
        auto patched = PatchBootSectorSerial(currentSector, targetSerial32, targetSerial64, &patchErr);
        if (!patched) {
            err = MakeLastError("PatchBootSectorSerial: " + patchErr, ERROR_INVALID_DATA);
            return false;
        }
        toWrite = std::move(*patched);
    }

    if (!::SetFilePointerEx(h.Get(), zero, nullptr, FILE_BEGIN) ||
        !::WriteFile(h.Get(), toWrite.data(), static_cast<DWORD>(toWrite.size()), &ioBytes, nullptr) ||
        ioBytes != toWrite.size()) {
        err = MakeLastError("WriteFile(VBR sector 0) partial or failed", ::GetLastError());
        return false;
    }
    if (!::FlushFileBuffers(h.Get())) {
        err = MakeLastError("FlushFileBuffers(VBR)", ::GetLastError());
        return false;
    }
    if (!lockGuard.UnlockNow(err)) {
        return false;
    }
    // Closing the last dismounted handle allows the filesystem to remount on next access.
    h.Reset();

    // 1. Authoritative verification: read raw sector 0 back from disk and compare every byte.
    {
        UniqueHandle hRead(::CreateFileW(rawPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         nullptr, OPEN_EXISTING, 0, nullptr));
        if (!hRead) {
            err = MakeLastError("reopen volume for raw VBR readback", ::GetLastError());
            return false;
        }
        std::vector<uint8_t> readback(toWrite.size(), 0);
        DWORD rb = 0;
        if (!::SetFilePointerEx(hRead.Get(), zero, nullptr, FILE_BEGIN) ||
            !::ReadFile(hRead.Get(), readback.data(), static_cast<DWORD>(readback.size()), &rb, nullptr) ||
            rb != readback.size()) {
            err = MakeLastError("raw VBR readback partial read", ::GetLastError());
            return false;
        }
        if (readback != toWrite) {
            err = MakeLastError("raw VBR readback differs from written sector", ERROR_WRITE_FAULT);
            return false;
        }
    }

    // 2. OS-visible VSN check via GetVolumeInformationW. Per Microsoft Sysinternals VolumeID (R-VOL-09),
    // NTFS volume serial changes may not be reflected in GetVolumeInformationW until the next reboot even
    // after dismount/remount. Raw VBR is already byte-verified; a lagging VSN cache is pending_reboot,
    // NOT a failed write (rolling back a valid on-disk write because of an OS cache would be wrong).
    const auto verifyPath = Utf8ToWide(!original.rootPath.empty() ? original.rootPath : original.volumeGuidPath);
    if (!verifyPath) {
        err = MakeLastError("verify path conversion", ERROR_NO_UNICODE_TRANSLATION);
        return false;
    }
    const uint32_t expectedVsn = restoreExactOriginalSector ? original.serial32 : targetSerial32;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (true) {
        DWORD vsn = 0;
        if (::GetVolumeInformationW(verifyPath->c_str(), nullptr, 0, &vsn, nullptr, nullptr, nullptr, 0)) {
            if (vsn == expectedVsn) {
                return true;
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
    if (outRequiresReboot) *outRequiresReboot = true;
    return true;
}

bool ApplyStep(const BackupStep& step, WinError& err, bool* outRequiresReboot) {
    err.Clear();
    if (outRequiresReboot) *outRequiresReboot = false;
    switch (step.kind) {
    case StepKind::RegistryValueWrite:
        if (!step.registry) {
            err = MakeLastError("registry step missing snapshot", ERROR_INVALID_DATA);
            return false;
        }
        return RegistryBackend::WriteValueVerified(*step.registry, step.plannedRegType, step.plannedRawData, err);
    case StepKind::ComputerNameRename:
        return SetComputerNameVerified(step.displayOriginal, step.plannedText, err);
    case StepKind::MacAddressOverride: {
        if (!step.mac) {
            err = MakeLastError("MAC step missing snapshot", ERROR_INVALID_DATA);
            return false;
        }
        const auto mac = ParseMacAddress(step.plannedText);
        if (!mac) {
            err = MakeLastError("MAC step has invalid plannedText", ERROR_INVALID_DATA);
            return false;
        }
        if (step.mac->currentMac == *mac) {
            return true; // Active MAC already matches; avoid unnecessary NIC restart.
        }
        return SetAdapterMacOverride(*step.mac, mac, true, err);
    }
    case StepKind::VolumeSerialPatch: {
        if (!step.volume) {
            err = MakeLastError("volume step missing snapshot", ERROR_INVALID_DATA);
            return false;
        }
        const auto parsed = ParseVolumeSerial(step.plannedText);
        if (!parsed) {
            err = MakeLastError("volume step has invalid planned serial", ERROR_INVALID_DATA);
            return false;
        }
        return WriteVolumeSerialVerified(*step.volume, parsed->serial32, parsed->serial64, false, outRequiresReboot, err);
    }
    case StepKind::InspectOnlyBackup:
        return true;
    }
    err = MakeLastError("unknown StepKind", ERROR_INVALID_PARAMETER);
    return false;
}

bool RevertStep(const BackupStep& step, WinError& err, bool* outRequiresReboot) {
    err.Clear();
    if (outRequiresReboot) *outRequiresReboot = false;
    switch (step.kind) {
    case StepKind::RegistryValueWrite:
        if (!step.registry) {
            err = MakeLastError("registry step missing snapshot", ERROR_INVALID_DATA);
            return false;
        }
        return RegistryBackend::RestoreValueVerified(*step.registry, err);
    case StepKind::ComputerNameRename: {
        // Compare against pending name (active name still holds pre-rename value until reboot).
        const auto st = InspectComputerNameState();
        const std::string currentExpected = st.renamePendingReboot ? st.pendingName : st.activeName;
        return SetComputerNameVerified(currentExpected, step.displayOriginal, err);
    }
    case StepKind::MacAddressOverride:
        if (!step.mac) {
            err = MakeLastError("MAC step missing snapshot", ERROR_INVALID_DATA);
            return false;
        }
        return SetAdapterMacOverride(*step.mac, std::nullopt, false, err);
    case StepKind::VolumeSerialPatch:
        if (!step.volume) {
            err = MakeLastError("volume step missing snapshot", ERROR_INVALID_DATA);
            return false;
        }
        return WriteVolumeSerialVerified(*step.volume, step.volume->serial32, step.volume->serial64, true,
                                         outRequiresReboot, err);
    case StepKind::InspectOnlyBackup:
        return true;
    }
    err = MakeLastError("unknown StepKind", ERROR_INVALID_PARAMETER);
    return false;
}

} // namespace spoof::win
