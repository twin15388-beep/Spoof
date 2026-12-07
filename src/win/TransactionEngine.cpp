#include "TransactionEngine.hpp"

#include "CryptoRandom.hpp"
#include "Mutators.hpp"
#include "Privileges.hpp"
#include "RegistryBackend.hpp"
#include "spoof/Encoding.hpp"
#include "spoof/Generators.hpp"
#include "spoof/TransactionPlanner.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <queue>
#include <set>

namespace spoof::win {

namespace {

StepLog MakeStepLog(const BackupStep& s) {
    StepLog log;
    log.stepId = s.stepId;
    log.category = std::string(ToString(s.category));
    log.phase = s.phase;
    log.nativeErrorCode = s.lastError;
    log.requiresReboot = s.requiresReboot;
    if (!s.detail.empty()) {
        log.message = s.detail;
    } else {
        log.message = std::string(ToString(s.phase));
        if (!s.displayOriginal.empty() || !s.displayPlanned.empty()) {
            log.message += " (" + s.displayOriginal + " -> " + s.displayPlanned + ")";
        }
    }
    return log;
}

void EmitStep(const EngineOptions& opts, const BackupStep& s) {
    if (opts.onStep) {
        opts.onStep(MakeStepLog(s));
    }
}

std::string SanitizeSlug(std::string_view name) {
    std::string out;
    for (const char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) out.push_back(c);
        else if (c >= 'A' && c <= 'Z') out.push_back(static_cast<char>(c - 'A' + 'a'));
        else if (!out.empty() && out.back() != '-') out.push_back('-');
        if (out.size() >= 24) break;
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? "profile" : out;
}

// Finds a valid shortest path through CanTransitionManifest so recovery can move e.g.
// Prepared -> Applying -> RollingBack or PartialRollback -> Restoring without violating invariants.
bool TransitionManifestDurable(
    RestorePoint& rp,
    ManifestState target,
    const std::filesystem::path& dir,
    WinError& err) {
    err.Clear();
    if (rp.state == target) return true;

    constexpr std::array<ManifestState, 9> kStates = {
        ManifestState::Prepared, ManifestState::Applying, ManifestState::RollingBack,
        ManifestState::PartialRollback, ManifestState::Applied, ManifestState::Restoring,
        ManifestState::RestorePartialFailure, ManifestState::RolledBack, ManifestState::Restored
    };
    auto idxOf = [&](ManifestState s) -> size_t {
        for (size_t i = 0; i < kStates.size(); ++i) if (kStates[i] == s) return i;
        return kStates.size();
    };
    const size_t start = idxOf(rp.state);
    const size_t goal = idxOf(target);
    if (start >= kStates.size() || goal >= kStates.size()) {
        err = MakeLastError("invalid manifest state transition request", ERROR_INVALID_STATE);
        return false;
    }

    std::array<int, kStates.size()> parent{};
    parent.fill(-1);
    std::array<bool, kStates.size()> visited{};
    std::queue<size_t> q;
    visited[start] = true;
    q.push(start);
    while (!q.empty() && !visited[goal]) {
        const size_t u = q.front();
        q.pop();
        for (size_t v = 0; v < kStates.size(); ++v) {
            if (!visited[v] && kStates[v] != kStates[u] && CanTransitionManifest(kStates[u], kStates[v])) {
                visited[v] = true;
                parent[v] = static_cast<int>(u);
                q.push(v);
            }
        }
    }
    if (!visited[goal]) {
        err = MakeLastError(std::string("no legal manifest transition ") + std::string(ToString(rp.state)) +
                                " -> " + std::string(ToString(target)),
                            ERROR_INVALID_STATE);
        return false;
    }
    std::vector<ManifestState> path;
    for (int cur = static_cast<int>(goal); cur != static_cast<int>(start); cur = parent[static_cast<size_t>(cur)]) {
        if (cur < 0) break;
        path.push_back(kStates[static_cast<size_t>(cur)]);
    }
    std::reverse(path.begin(), path.end());
    if (path.size() > 4) {
        err = MakeLastError("manifest transition path unexpectedly long", ERROR_INVALID_STATE);
        return false;
    }
    for (const ManifestState next : path) {
        rp.state = next;
        if (!FileJournal::SaveRestorePointAtomic(dir, rp, err)) {
            return false;
        }
    }
    return true;
}

void FillCatalogProvenance(
    BackupStep& step,
    const CatalogLoadResult& catalog,
    IdentifierCategory category) {
    if (const auto* entry = catalog.Find(category)) {
        step.readPath = entry->readPath;
        step.writePath = entry->writePath;
        step.sourceIds = entry->writeSourceIds.empty() ? entry->readSourceIds : entry->writeSourceIds;
        if (entry->verificationStatus != "measured_on_host") {
            step.detail = std::string("verification=") + entry->verificationStatus;
        }
    }
}

void AppendDetail(BackupStep& s, const std::string& text) {
    if (text.empty()) return;
    if (!s.detail.empty()) s.detail += "; ";
    s.detail += text;
}

void AddRegistryStep(
    RestorePoint& rp,
    PreflightResult& pre,
    IdentifierCategory category,
    const ProfileRegistryItem& item,
    const CatalogLoadResult& catalog) {
    if (!item.enabled) return;
    const auto* entry = catalog.Find(category);
    if (!entry || entry->registrySubkey.empty()) {
        pre.errors.push_back(std::string(ToString(category)) + ": missing catalog registry binding");
        return;
    }

    BackupStep s;
    s.stepId = std::string(ToString(category));
    s.category = category;
    s.support = entry->defaultSupport;
    s.kind = StepKind::RegistryValueWrite;
    s.plannedRegType = entry->expectedRegType;
    FillCatalogProvenance(s, catalog, category);

    RegistrySnapshot snap;
    WinError err;
    if (!RegistryBackend::ReadValue(entry->registryRoot, entry->registrySubkey, entry->registryValue, snap, err)) {
        pre.errors.push_back(s.stepId + ": backup read failed: " + err.Describe());
        return;
    }
    if (!snap.keyExisted) {
        s.kind = StepKind::InspectOnlyBackup;
        s.support = SupportStatus::NotPresentOnMachine;
        s.phase = StepPhase::SkippedUnsupported;
        s.registry = snap;
        AppendDetail(s, "registry subkey not present on this installation; not creating missing hive branch");
        rp.steps.push_back(std::move(s));
        return;
    }
    if (snap.existed && snap.regType != entry->expectedRegType) {
        pre.errors.push_back(s.stepId + ": existing registry type " + std::to_string(snap.regType) +
                             " != documented REG_SZ (" + std::to_string(entry->expectedRegType) + "); refusing type change");
        return;
    }

    std::vector<uint8_t> planned = EncodeRegSz(item.value);
    std::string payloadReason;
    if (!RegistryBackend::ValidateValuePayload(entry->expectedRegType, planned, payloadReason)) {
        pre.errors.push_back(s.stepId + ": invalid planned REG_SZ payload: " + payloadReason);
        return;
    }
    s.registry = snap;
    s.displayOriginal = DescribeRegistrySnapshot(snap);
    s.displayPlanned = item.value;
    s.plannedRawData = std::move(planned);
    if (snap.existed && snap.rawData == s.plannedRawData) {
        AppendDetail(s, "already matches target (verified no-op)");
    }
    rp.steps.push_back(std::move(s));
}

bool GenerateDistinctMac(const std::set<std::string>& usedUpper, MacAddress& out) {
    for (int attempt = 0; attempt < 32; ++attempt) {
        std::array<uint8_t, 6> buf{};
        if (!FillRandomBytes(buf)) return false;
        const auto mac = MakeLocallyAdministeredMac(buf);
        const std::string key = FormatMacRegistry(mac);
        if (!usedUpper.contains(key)) {
            out = mac;
            return true;
        }
    }
    return false;
}

bool GenerateDistinctVolumeSerial(const std::set<std::string>& used, uint32_t& out) {
    for (int attempt = 0; attempt < 32; ++attempt) {
        std::array<uint8_t, 4> buf{};
        if (!FillRandomBytes(buf)) return false;
        const uint32_t serial = MakeVolumeSerial32(buf);
        if (serial != 0 && !used.contains(FormatVolumeSerial32(serial))) {
            out = serial;
            return true;
        }
    }
    return false;
}

struct RevertSummary {
    bool allOk = true;
    size_t attempted = 0;
    size_t failed = 0;
};

RevertSummary ExecuteRevertSteps(
    RestorePoint& rp,
    const std::vector<size_t>& order,
    const std::filesystem::path& dir,
    bool isExplicitRestore,
    const EngineOptions& opts,
    TransactionReport& report) {
    RevertSummary summary;
    for (const size_t idx : order) {
        if (idx >= rp.steps.size()) {
            summary.allOk = false;
            ++summary.failed;
            continue;
        }
        auto& s = rp.steps[idx];
        ++summary.attempted;
        s.phase = StepPhase::RollingBack;
        rp.currentStepIndex = idx;
        WinError err;
        if (!FileJournal::SaveRestorePointAtomic(dir, rp, err) ||
            !FileJournal::AppendWal(dir, JournalEntry{JournalOp::RollbackStepBegin, idx, s.stepId, GetUtcTimestampIso8601()}, err)) {
            s.phase = isExplicitRestore ? StepPhase::RestoreFailed : StepPhase::RollbackFailed;
            s.lastError = err.code;
            s.detail = err.Describe();
            summary.allOk = false;
            ++summary.failed;
            report.steps.push_back(MakeStepLog(s));
            EmitStep(opts, s);
            continue;
        }

        bool stepReboot = false;
        if (RevertStep(s, err, &stepReboot)) {
            s.phase = isExplicitRestore ? StepPhase::Restored : StepPhase::RolledBack;
            s.lastError.reset();
            AppendDetail(s, isExplicitRestore ? "restored original value (readback verified)" : "rolled back (readback verified)");
            if (stepReboot) {
                s.requiresReboot = true;
                AppendDetail(s, "raw VBR verified on disk; GetVolumeInformationW VSN cache updates after reboot (R-VOL-09)");
            }
            rp.rebootRequired = rp.rebootRequired || s.requiresReboot;
            FileJournal::AppendWal(dir, JournalEntry{JournalOp::RollbackStepEnd, idx, s.stepId, GetUtcTimestampIso8601()}, err);
        } else {
            s.phase = isExplicitRestore ? StepPhase::RestoreFailed : StepPhase::RollbackFailed;
            s.lastError = err.code;
            s.detail = "REVERT FAILED: " + err.Describe();
            summary.allOk = false;
            ++summary.failed;
        }
        WinError saveErr;
        FileJournal::SaveRestorePointAtomic(dir, rp, saveErr);
        report.steps.push_back(MakeStepLog(s));
        EmitStep(opts, s);
    }
    return summary;
}

PreflightResult BuildPlanUnlocked(
    const Profile& profile,
    const CatalogLoadResult& catalog,
    const EngineOptions& opts,
    bool checkGlobalBlockers) {
    PreflightResult pre;
    const auto validationErrors = ValidateProfile(profile, catalog);
    for (const auto& e : validationErrors) pre.errors.push_back(e);

    const HostPlatformInfo host = InspectHostPlatform();
    if (!host.elevated) {
        pre.errors.push_back("process is not elevated: Administrator rights are required (UAC requireAdministrator)");
    }

    if (checkGlobalBlockers && host.elevated) {
        WinError listErr;
        if (auto existing = FileJournal::ListRestorePoints(listErr)) {
            for (const auto& s : *existing) {
                if (!s.integrityOk) {
                    pre.errors.push_back("restore point '" + s.restorePointId +
                                         "' failed integrity check; run --recover before applying a new profile");
                } else if (IsInFlightManifest(s.state) || s.state == ManifestState::PartialRollback ||
                           s.state == ManifestState::RestorePartialFailure) {
                    pre.errors.push_back("restore point '" + s.restorePointId + "' has unfinished transaction state '" +
                                         std::string(ToString(s.state)) + "'; run --recover first");
                } else if (s.state == ManifestState::Applied && !opts.allowStackedApply) {
                    pre.errors.push_back("profile '" + s.profileName + "' (restore point '" + s.restorePointId +
                                         "') is already Applied; Restore it first to avoid stacked backups");
                }
            }
        } else {
            pre.errors.push_back("cannot inspect restore point store: " + listErr.Describe());
        }
    }

    RestorePoint plan;
    plan.restorePointId = TransactionEngine::MakeRestorePointId(profile.name);
    plan.createdUtc = GetUtcTimestampIso8601();
    plan.profileName = profile.name;
    plan.profileSha256 = profile.sha256;
    plan.computerName = host.computerName;
    plan.osMajor = host.osMajor;
    plan.osMinor = host.osMinor;
    plan.osBuild = host.osBuild;
    plan.osUbr = host.osUbr;
    plan.secureBootKnown = host.secureBootKnown;
    plan.secureBootEnabled = host.secureBootEnabled;
    plan.platformNote = host.platformNote;
    plan.state = ManifestState::Prepared;
    // Engage std::optional BEFORE any pre.plan->steps access: `*pre.plan = plan` on a disengaged
    // optional is UB (MSVC Release writes storage while leaving has_value == false, so the UI hides
    // the plan and ApplyMaterialized refuses with !pre.plan).
    pre.plan = std::move(plan);

    // --- Registry identities ---
    AddRegistryStep(*pre.plan, pre, IdentifierCategory::RegistryMachineGuid, profile.machineGuid, catalog);
    AddRegistryStep(*pre.plan, pre, IdentifierCategory::RegistryProductId, profile.productId, catalog);
    AddRegistryStep(*pre.plan, pre, IdentifierCategory::RegistryHardwareProfile, profile.hwProfileGuid, catalog);
    AddRegistryStep(*pre.plan, pre, IdentifierCategory::RegistrySqmMachineId, profile.sqmMachineId, catalog);
    AddRegistryStep(*pre.plan, pre, IdentifierCategory::RegistryWindowsUpdateClientId, profile.susClientId, catalog);

    const auto handleUnsupported = [&](const BackupStep& s) {
        if (profile.onUnsupported == UnsupportedPolicy::AbortApply &&
            s.phase == StepPhase::SkippedUnsupported) {
            pre.errors.push_back(s.stepId + ": " + std::string(ToString(s.support)) +
                                 " rejected by profile on_unsupported=abort_apply");
        }
    };
    for (const auto& s : pre.plan->steps) handleUnsupported(s);

    // --- Computer name (pending reboot) ---
    if (profile.computerName.enabled) {
        BackupStep s;
        s.stepId = "registry.computer_name";
        s.category = IdentifierCategory::RegistryComputerName;
        s.kind = StepKind::ComputerNameRename;
        s.support = SupportStatus::SupportedRequiresReboot;
        s.requiresReboot = true;
        FillCatalogProvenance(s, catalog, s.category);

        const auto nameState = InspectComputerNameState();
        const std::string currentActive = !nameState.activeName.empty() ? nameState.activeName : host.computerName;
        RegistrySnapshot nameSnap;
        WinError err;
        if (!RegistryBackend::ReadValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
                                        "ComputerName", nameSnap, err)) {
            pre.errors.push_back("computer name snapshot failed: " + err.Describe());
        } else if (host.domainJoined && !opts.allowDomainJoinedComputerRename) {
            s.kind = StepKind::InspectOnlyBackup;
            s.support = SupportStatus::NotSupportedOnPlatform;
            s.phase = StepPhase::SkippedUnsupported;
            s.registry = nameSnap;
            s.displayOriginal = currentActive;
            s.displayPlanned = profile.computerName.value;
            AppendDetail(s, "machine is AD domain-joined (" + host.domainName +
                            "); local rename would break domain trust and is blocked");
            handleUnsupported(s);
            pre.plan->steps.push_back(std::move(s));
        } else if (nameState.renamePendingReboot) {
            pre.errors.push_back("a computer rename from '" + nameState.activeName + "' to '" + nameState.pendingName +
                                 "' is already pending reboot; reboot or revert it before applying");
        } else {
            s.registry = nameSnap;
            s.displayOriginal = currentActive;
            s.plannedText = NormalizeComputerName(profile.computerName.value);
            s.displayPlanned = s.plannedText;
            if (ToUpperAscii(s.displayOriginal) == ToUpperAscii(s.plannedText)) {
                AppendDetail(s, "already matches target");
            }
            pre.plan->steps.push_back(std::move(s));
        }
    }

    // --- Custom allowlisted registry values ---
    for (size_t i = 0; i < profile.customRegistry.size(); ++i) {
        const auto& c = profile.customRegistry[i];
        if (!c.enabled) continue;
        BackupStep s;
        s.stepId = !c.id.empty() ? ("custom:" + c.id) : ("custom[" + std::to_string(i) + "]");
        s.category = IdentifierCategory::CustomRegistry;
        s.kind = StepKind::RegistryValueWrite;
        s.support = SupportStatus::Supported;
        s.readPath = c.root + "\\" + c.subkey + " [" + c.valueName + "]";
        s.writePath = "RegSetValueExW + RegFlushKey + readback";
        if (!c.provenanceSourceId.empty()) s.sourceIds.push_back(c.provenanceSourceId);

        std::string allowReason;
        if (!IsAllowedCustomRegistryPath(c.root, c.subkey, &allowReason)) {
            pre.errors.push_back(s.stepId + ": blocked by custom registry allowlist: " + allowReason);
            continue;
        }
        std::vector<uint8_t> planned;
        if (c.regType == kRegSz) {
            planned = EncodeRegSz(c.value);
        } else if (c.regType == kRegDword || c.regType == kRegBinary) {
            const auto bytes = HexDecode(TrimAscii(c.value));
            if (!bytes) {
                pre.errors.push_back(s.stepId + ": invalid hex payload");
                continue;
            }
            planned = *bytes;
        } else {
            pre.errors.push_back(s.stepId + ": unsupported custom reg_type");
            continue;
        }
        std::string reason;
        if (!RegistryBackend::ValidateValuePayload(c.regType, planned, reason)) {
            pre.errors.push_back(s.stepId + ": " + reason);
            continue;
        }
        RegistrySnapshot snap;
        WinError err;
        if (!RegistryBackend::ReadValue(c.root, c.subkey, c.valueName, snap, err)) {
            pre.errors.push_back(s.stepId + ": " + err.Describe());
            continue;
        }
        if (snap.existed && snap.regType != c.regType) {
            pre.errors.push_back(s.stepId + ": existing registry type mismatch (refusing type change)");
            continue;
        }
        s.registry = snap;
        s.plannedRegType = c.regType;
        s.plannedRawData = std::move(planned);
        s.displayOriginal = DescribeRegistrySnapshot(snap);
        s.displayPlanned = c.regType == kRegSz ? c.value : ("0x" + ToUpperAscii(TrimAscii(c.value)));
        pre.plan->steps.push_back(std::move(s));
    }

    // --- Volume serial numbers ---
    std::vector<std::string> volWarnings;
    const auto volumes = InspectVolumes(volWarnings);
    for (auto& w : volWarnings) pre.warnings.push_back(std::move(w));
    std::set<std::string> plannedVolumes;
    std::set<std::string> usedSerials;
    for (const auto& v : volumes) usedSerials.insert(FormatVolumeSerial32(v.snapshot.serial32));

    for (size_t i = 0; i < profile.volumes.size(); ++i) {
        const auto& pv = profile.volumes[i];
        if (!pv.enabled) continue;
        const std::string target = ToUpperAscii(TrimAscii(pv.target));
        const bool allNonSystem = target == "ALL_NON_SYSTEM";
        bool matchedAny = false;

        for (const auto& v : volumes) {
            const std::string rootUp = ToUpperAscii(v.snapshot.rootPath);
            if (allNonSystem) {
                if (v.snapshot.isSystemVolume || v.snapshot.isBootVolume || v.snapshot.hasPageFile) {
                    // Record protected system volumes as inspect-only so the UI/restore file shows why untouched.
                    BackupStep sysStep;
                    sysStep.stepId = "volume.protected:" + SanitizeSlug(v.snapshot.rootPath.empty()
                        ? v.snapshot.volumeGuidPath : v.snapshot.rootPath);
                    sysStep.category = IdentifierCategory::VolumeSerial;
                    sysStep.kind = StepKind::InspectOnlyBackup;
                    sysStep.support = SupportStatus::BlockedOnlineSystemVolume;
                    sysStep.phase = StepPhase::SkippedUnsupported;
                    sysStep.volume = v.snapshot;
                    sysStep.displayOriginal = FormatVolumeSerial32(v.snapshot.serial32);
                    sysStep.displayPlanned = "<unchanged>";
                    FillCatalogProvenance(sysStep, catalog, IdentifierCategory::VolumeSerial);
                    AppendDetail(sysStep, v.blockReason);
                    pre.plan->steps.push_back(std::move(sysStep));
                    continue;
                }
            } else if (rootUp.size() < 2 || rootUp.substr(0, 2) != (target.size() >= 2 ? target.substr(0, 2) : target)) {
                continue;
            }

            matchedAny = true;
            if (!plannedVolumes.insert(v.snapshot.volumeGuidPath).second) {
                pre.errors.push_back("volume " + v.snapshot.rootPath + " matched by multiple profile rules");
                continue;
            }

            BackupStep s;
            s.stepId = "volume.serial:" + SanitizeSlug(v.snapshot.rootPath.empty()
                ? v.snapshot.volumeGuidPath : v.snapshot.rootPath);
            s.category = IdentifierCategory::VolumeSerial;
            s.volume = v.snapshot;
            s.support = v.support;
            s.displayOriginal = v.snapshot.serial64 && v.bootInfo && v.bootInfo->fileSystem == BootFileSystem::Ntfs
                ? (FormatVolumeSerial64(*v.snapshot.serial64) + " (VSN " + FormatVolumeSerial32(v.snapshot.serial32) + ")")
                : FormatVolumeSerial32(v.snapshot.serial32);
            FillCatalogProvenance(s, catalog, IdentifierCategory::VolumeSerial);

            if (v.support != SupportStatus::Supported) {
                s.kind = StepKind::InspectOnlyBackup;
                s.phase = StepPhase::SkippedUnsupported;
                s.displayPlanned = "<unchanged>";
                AppendDetail(s, v.blockReason);
                handleUnsupported(s);
                pre.plan->steps.push_back(std::move(s));
                continue;
            }

            ParsedVolumeSerial ps;
            if (pv.mode == ValueMode::GenerateRandom) {
                uint32_t serial = 0;
                if (!GenerateDistinctVolumeSerial(usedSerials, serial)) {
                    pre.errors.push_back("CSPRNG failed generating volume serial");
                    continue;
                }
                usedSerials.insert(FormatVolumeSerial32(serial));
                ps.serial32 = serial;
                if (v.snapshot.serial64) {
                    ps.serial64 = (*v.snapshot.serial64 & 0xFFFFFFFF00000000ull) | serial;
                }
            } else {
                const auto parsed = ParseVolumeSerial(pv.value);
                if (!parsed) {
                    pre.errors.push_back("profile.volumes[" + std::to_string(i) + "]: invalid serial");
                    continue;
                }
                ps = *parsed;
            }
            s.kind = StepKind::VolumeSerialPatch;
            s.plannedText = ps.serial64 ? FormatVolumeSerial64(*ps.serial64) : FormatVolumeSerial32(ps.serial32);
            s.displayPlanned = s.plannedText;
            pre.plan->steps.push_back(std::move(s));
        }

        if (!matchedAny) {
            BackupStep s;
            s.stepId = "volume.serial.missing[" + std::to_string(i) + "]:" + SanitizeSlug(pv.target);
            s.category = IdentifierCategory::VolumeSerial;
            s.kind = StepKind::InspectOnlyBackup;
            s.support = SupportStatus::NotPresentOnMachine;
            s.phase = StepPhase::SkippedUnsupported;
            s.displayPlanned = pv.value;
            AppendDetail(s, "no mounted volume matched target '" + pv.target + "'");
            handleUnsupported(s);
            pre.plan->steps.push_back(std::move(s));
        }
    }

    // --- Network adapter MAC overrides ---
    WinError adErr;
    auto adapters = InspectNetworkAdapters(adErr);
    if (!adapters && !profile.macAddresses.empty()) {
        pre.errors.push_back("adapter inspection failed: " + adErr.Describe());
    }
    std::set<std::string> plannedAdapters;
    std::set<std::string> usedMacs;
    if (adapters) {
        for (const auto& a : *adapters) usedMacs.insert(FormatMacRegistry(a.activeMac));
    }
    for (size_t i = 0; i < profile.macAddresses.size(); ++i) {
        const auto& pm = profile.macAddresses[i];
        if (!pm.enabled) continue;
        if (!adapters) break;
        const std::string match = TrimAscii(pm.adapterMatch);
        const std::string matchLower = ToLowerAscii(match);
        const bool allPhysical = matchLower == "all_physical";
        bool matchedAny = false;

        for (const auto& a : *adapters) {
            const bool matches = allPhysical ? a.looksPhysical
                : (ToLowerAscii(a.netCfgInstanceId) == matchLower ||
                   (!matchLower.empty() && ToLowerAscii(a.driverDesc).find(matchLower) != std::string::npos) ||
                   (!matchLower.empty() && ToLowerAscii(a.friendlyName).find(matchLower) != std::string::npos));
            if (!matches) continue;
            matchedAny = true;
            if (!plannedAdapters.insert(ToUpperAscii(a.netCfgInstanceId)).second) {
                pre.errors.push_back("adapter '" + a.driverDesc + "' matched by multiple MAC rules");
                continue;
            }

            BackupStep s;
            s.stepId = "network.mac_address:" + SanitizeSlug(a.netCfgInstanceId);
            s.category = IdentifierCategory::MacAddress;
            FillCatalogProvenance(s, catalog, IdentifierCategory::MacAddress);
            MacSnapshot snap;
            snap.netCfgInstanceId = a.netCfgInstanceId;
            snap.classSubkey = a.classSubkey;
            snap.driverDesc = !a.driverDesc.empty() ? a.driverDesc : a.friendlyName;
            snap.deviceInstanceId = a.deviceInstanceId;
            snap.currentMac = a.activeMac;
            snap.adapterStarted = a.isUp;
            snap.networkAddressValue = a.networkAddressValue;
            s.mac = snap;
            s.displayOriginal = FormatMacColon(a.activeMac) +
                (a.configuredOverride ? " (override)" : " (permanent)");

            if (a.classSubkey.empty() || a.deviceInstanceId.empty()) {
                s.kind = StepKind::InspectOnlyBackup;
                s.support = SupportStatus::NotSupportedOnPlatform;
                s.phase = StepPhase::SkippedUnsupported;
                s.displayPlanned = "<unchanged>";
                AppendDetail(s, "no NET class driver key / PNPDeviceID resolved");
                handleUnsupported(s);
                pre.plan->steps.push_back(std::move(s));
                continue;
            }

            MacAddress target{};
            if (pm.mode == ValueMode::GenerateRandom) {
                if (!GenerateDistinctMac(usedMacs, target)) {
                    pre.errors.push_back("CSPRNG failed generating MAC address");
                    continue;
                }
            } else {
                const auto parsed = ParseMacAddress(pm.value);
                if (!parsed) {
                    pre.errors.push_back("profile.mac_addresses[" + std::to_string(i) + "]: invalid MAC");
                    continue;
                }
                target = *parsed;
            }
            if (pm.requireLocallyAdministered && !IsUnicastLocallyAdministered(target)) {
                pre.errors.push_back(s.stepId + ": MAC is not unicast locally-administered");
                continue;
            }
            usedMacs.insert(FormatMacRegistry(target));
            s.kind = StepKind::MacAddressOverride;
            s.support = SupportStatus::Unverified; // Driver-dependent until readback verification succeeds
            s.plannedText = FormatMacRegistry(target);
            s.displayPlanned = FormatMacColon(target);
            AppendDetail(s, "driver-dependent: verified by bouncing adapter and reading active MAC");
            pre.plan->steps.push_back(std::move(s));
        }

        if (!matchedAny) {
            BackupStep s;
            s.stepId = "network.mac_address.missing[" + std::to_string(i) + "]:" + SanitizeSlug(match);
            s.category = IdentifierCategory::MacAddress;
            s.kind = StepKind::InspectOnlyBackup;
            s.support = SupportStatus::NotPresentOnMachine;
            s.phase = StepPhase::SkippedUnsupported;
            AppendDetail(s, "no adapter matched '" + match + "'");
            handleUnsupported(s);
            pre.plan->steps.push_back(std::move(s));
        }
    }

    // --- Inspection / backup-only groups (never mutated from user mode) ---
    const auto addInspection = [&](bool enabled, IdentifierCategory cat, OpaqueInspectionBackup backup) {
        if (!enabled) return;
        BackupStep s;
        s.stepId = std::string(ToString(cat));
        s.category = cat;
        s.kind = StepKind::InspectOnlyBackup;
        s.support = catalog.Find(cat) ? catalog.Find(cat)->defaultSupport : SupportStatus::NotSupportedOnPlatform;
        s.phase = StepPhase::Planned;
        FillCatalogProvenance(s, catalog, cat);
        s.displayOriginal = std::to_string(backup.summaryJson.size()) + " JSON bytes" +
            (backup.rawBlob.empty() ? "" : (" + " + std::to_string(backup.rawBlob.size()) + " raw bytes"));
        s.displayPlanned = "<inspect & backup only>";
        s.inspection = std::move(backup);
        pre.plan->steps.push_back(std::move(s));
    };

    std::vector<std::string> inspectWarnings;
    addInspection(profile.smbios.enabled, IdentifierCategory::Smbios, CaptureSmbiosBackup(inspectWarnings));
    addInspection(profile.storageHwid.enabled, IdentifierCategory::StorageHwid,
                  CaptureStorageBackup(volumes, inspectWarnings));
    addInspection(profile.gpuIdentity.enabled, IdentifierCategory::GpuIdentity, CaptureGpuBackup(inspectWarnings));
    addInspection(profile.efiVariables.enabled, IdentifierCategory::EfiVariables, CaptureEfiBackup(inspectWarnings));
    addInspection(profile.monitorEdid.enabled, IdentifierCategory::MonitorEdid, CaptureEdidBackup(inspectWarnings));
    addInspection(profile.tpmIdentity.enabled, IdentifierCategory::TpmIdentity, CaptureTpmBackup(inspectWarnings));
    addInspection(profile.systemInformation.enabled, IdentifierCategory::RegistrySystemInformation,
                  CaptureSystemInformationBackup(inspectWarnings));
    for (auto& w : inspectWarnings) pre.warnings.push_back(std::move(w));

    size_t mutableCount = 0;
    for (auto& s : pre.plan->steps) {
        if (IsMutableStep(s.kind)) {
            ++mutableCount;
            if (s.kind != StepKind::MacAddressOverride) {
                s.support = s.requiresReboot ? SupportStatus::SupportedRequiresReboot : SupportStatus::Supported;
            }
        }
    }
    if (mutableCount == 0 && pre.errors.empty()) {
        pre.warnings.push_back("profile contains no mutable user-mode steps (inspection-only profile)");
    }

    if (!pre.plan.has_value()) {
        pre.errors.push_back("internal error: preflight plan optional was not engaged");
    }
    pre.ok = pre.errors.empty();
    return pre;
}

TransactionReport FinalizeReportFromManifest(const RestorePoint& rp, const std::filesystem::path& dir) {
    TransactionReport r;
    r.restorePointId = rp.restorePointId;
    r.restorePointDir = WideToUtf8(dir.wstring());
    r.rebootRequired = rp.rebootRequired;
    for (const auto& s : rp.steps) r.steps.push_back(MakeStepLog(s));
    return r;
}

TransactionReport RunRestoreLoaded(
    RestorePoint rp,
    const std::filesystem::path& dir,
    const std::vector<size_t>& order,
    const EngineOptions& opts,
    bool fromCrashRecovery) {
    TransactionReport report;
    report.restorePointId = rp.restorePointId;
    report.restorePointDir = WideToUtf8(dir.wstring());
    WinError err;

    if (!TransitionManifestDurable(rp, ManifestState::Restoring, dir, err)) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = "cannot enter Restoring state: " + err.Describe();
        return report;
    }
    if (!FileJournal::AppendWal(dir, JournalEntry{JournalOp::TransactionBegin, 0, "", GetUtcTimestampIso8601()}, err)) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = "WAL write failed before restore: " + err.Describe();
        return report;
    }

    const auto summary = ExecuteRevertSteps(rp, order, dir, true, opts, report);
    const ManifestState finalState = summary.allOk ? ManifestState::Restored : ManifestState::RestorePartialFailure;
    if (!TransitionManifestDurable(rp, finalState, dir, err)) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = "restore finished on device but manifest commit failed: " + err.Describe();
        return report;
    }
    if (summary.allOk) {
        FileJournal::AppendWal(dir, JournalEntry{JournalOp::RestoreCommitted, 0, "", GetUtcTimestampIso8601()}, err);
    }

    report = FinalizeReportFromManifest(rp, dir);
    report.outcome = summary.allOk
        ? (rp.rebootRequired ? TransactionOutcome::RestoredPendingReboot : TransactionOutcome::Restored)
        : TransactionOutcome::RestorePartialFailure;
    report.summary = summary.allOk
        ? (std::string(fromCrashRecovery ? "Crash recovery completed: " : "Restored ") +
           std::to_string(summary.attempted) + " step(s) to original values." +
           (rp.rebootRequired ? " REBOOT REQUIRED (computer name and/or cached NTFS VSN)." : ""))
        : ("Restore incomplete: " + std::to_string(summary.failed) + " of " + std::to_string(summary.attempted) +
           " step(s) failed to revert; manifest retained for retry via --restore " + rp.restorePointId);
    return report;
}

} // namespace

std::string TransactionEngine::MakeRestorePointId(std::string_view profileName) {
    std::string ts = GetUtcTimestampIso8601();
    std::string compact;
    for (const char c : ts) {
        if ((c >= '0' && c <= '9') || c == 'T' || c == 'Z') compact.push_back(c);
    }
    std::array<uint8_t, 4> entropy{};
    FillRandomBytes(entropy);
    return compact + "_" + SanitizeSlug(profileName) + "_" + HexEncode(entropy);
}

LoadedProfileBundle TransactionEngine::LoadAndMaterializeProfile(
    const std::string& nameOrPath,
    const std::filesystem::path& configDir,
    const CatalogLoadResult& catalog) {
    LoadedProfileBundle bundle;
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path candidate = fs::path(Utf8ToWide(nameOrPath).value_or(std::wstring{}));
    if (!candidate.empty() && fs::is_regular_file(candidate, ec)) {
        bundle.resolvedPath = candidate;
    } else {
        const auto profilesDir = configDir / L"profiles";
        const std::wstring stem = candidate.filename().wstring();
        for (const auto& c : {stem, stem + L".json"}) {
            const auto p = profilesDir / c;
            ec.clear();
            if (fs::is_regular_file(p, ec)) {
                bundle.resolvedPath = p;
                break;
            }
        }
    }
    if (bundle.resolvedPath.empty()) {
        bundle.result.errors.push_back("profile not found: '" + nameOrPath + "' (searched path and " +
                                       WideToUtf8((configDir / L"profiles").wstring()) + ")");
        return bundle;
    }

    bundle.result = LoadProfileFile(WideToUtf8(bundle.resolvedPath.wstring()), catalog);
    if (!bundle.result.profile) {
        return bundle;
    }
    std::string matErr;
    if (!MaterializeProfileRandomValues(*bundle.result.profile,
                                        [](std::span<uint8_t> b) { return FillRandomBytes(b); }, &matErr)) {
        bundle.result.errors.push_back("CSPRNG materialization failed: " + matErr);
        bundle.result.profile.reset();
    }
    return bundle;
}

PreflightResult TransactionEngine::PreviewPlan(
    const Profile& materializedProfile,
    const CatalogLoadResult& catalog,
    const EngineOptions& opts) {
    return BuildPlanUnlocked(materializedProfile, catalog, opts, true);
}

TransactionReport TransactionEngine::ApplyMaterialized(
    const Profile& materializedProfile,
    const CatalogLoadResult& catalog,
    const EngineOptions& opts) {
    TransactionReport report;
    WinError err;
    bool abandoned = false;
    auto lock = TransactionLock::Acquire(0, abandoned, err);
    if (!lock) {
        report.outcome = TransactionOutcome::RefusedPreflight;
        report.summary = err.Describe();
        return report;
    }

    PreflightResult pre = BuildPlanUnlocked(materializedProfile, catalog, opts, true);
    if (!pre.ok || !pre.plan) {
        report.outcome = TransactionOutcome::RefusedPreflight;
        for (const auto& e : pre.errors) {
            if (!report.summary.empty()) report.summary += "\n";
            report.summary += e;
        }
        if (pre.plan) {
            for (const auto& s : pre.plan->steps) report.steps.push_back(MakeStepLog(s));
        }
        if (report.summary.empty()) {
            report.summary = "preflight refused without a materialized plan";
        }
        return report;
    }

    RestorePoint rp = std::move(*pre.plan);
    report.restorePointId = rp.restorePointId;
    const auto dirOpt = FileJournal::CreateRestorePointDirectory(rp.restorePointId, err);
    if (!dirOpt) {
        report.outcome = TransactionOutcome::RefusedPreflight;
        report.summary = "cannot create restore point directory: " + err.Describe();
        return report;
    }
    const std::filesystem::path dir = *dirOpt;
    report.restorePointDir = WideToUtf8(dir.wstring());

    // Durable Prepared manifest (every original value) MUST hit disk before any mutation or tx_begin.
    if (!FileJournal::SaveRestorePointAtomic(dir, rp, err) ||
        !FileJournal::AppendWal(dir, JournalEntry{JournalOp::TransactionBegin, 0, "", GetUtcTimestampIso8601()}, err) ||
        !TransitionManifestDurable(rp, ManifestState::Applying, dir, err)) {
        report.outcome = TransactionOutcome::RefusedPreflight;
        report.summary = "durable journal initialization failed before any mutation: " + err.Describe();
        return report;
    }

    for (size_t i = 0; i < rp.steps.size(); ++i) {
        auto& s = rp.steps[i];
        rp.currentStepIndex = i;
        if (!IsMutableStep(s.kind)) {
            if (s.phase != StepPhase::SkippedUnsupported) {
                s.phase = StepPhase::Verified;
                AppendDetail(s, "inspection snapshot durably backed up; " + std::string(ToString(s.support)));
            }
            WinError saveErr;
            FileJournal::SaveRestorePointAtomic(dir, rp, saveErr);
            EmitStep(opts, s);
            continue;
        }
        if (s.phase == StepPhase::SkippedUnsupported) {
            EmitStep(opts, s);
            continue;
        }

        s.phase = StepPhase::Applying;
        s.lastError.reset();
        if (!FileJournal::SaveRestorePointAtomic(dir, rp, err) ||
            !FileJournal::AppendWal(dir, JournalEntry{JournalOp::StepBegin, i, s.stepId, GetUtcTimestampIso8601()}, err)) {
            // Journal failure before mutation: treat like step failure without having touched the target.
            s.phase = StepPhase::Prepared;
            s.lastError = err.code;
            s.detail = "journal write failed before mutation: " + err.Describe();
            TransitionManifestDurable(rp, ManifestState::RollingBack, dir, err);
            const auto order = ComputeRollbackOrder(rp, i);
            const auto rb = ExecuteRevertSteps(rp, order, dir, false, opts, report);
            TransitionManifestDurable(rp, rb.allOk ? ManifestState::RolledBack : ManifestState::PartialRollback, dir, err);
            report = FinalizeReportFromManifest(rp, dir);
            report.outcome = rb.allOk ? TransactionOutcome::FailedCleanRollback : TransactionOutcome::FailedPartialRollback;
            report.summary = s.detail;
            return report;
        }

        EmitStep(opts, s);
        bool stepReboot = false;
        if (ApplyStep(s, err, &stepReboot)) {
            FileJournal::AppendWal(dir, JournalEntry{JournalOp::StepEndOk, i, s.stepId, GetUtcTimestampIso8601()}, err);
            s.phase = StepPhase::Verified;
            if (stepReboot) {
                s.requiresReboot = true;
                AppendDetail(s, "raw VBR verified on disk; GetVolumeInformationW VSN cache updates after reboot (R-VOL-09)");
            }
            s.support = s.requiresReboot ? SupportStatus::SupportedRequiresReboot : SupportStatus::Supported;
            s.lastError.reset();
            rp.rebootRequired = rp.rebootRequired || s.requiresReboot;
            if (!FileJournal::SaveRestorePointAtomic(dir, rp, err)) {
                // Mutation succeeded but manifest flush failed: roll back mutated steps conservatively.
                TransitionManifestDurable(rp, ManifestState::RollingBack, dir, err);
                const auto rb = ExecuteRevertSteps(rp, ComputeRollbackOrder(rp, i), dir, false, opts, report);
                TransitionManifestDurable(rp, rb.allOk ? ManifestState::RolledBack : ManifestState::PartialRollback, dir, err);
                report = FinalizeReportFromManifest(rp, dir);
                report.outcome = rb.allOk ? TransactionOutcome::FailedCleanRollback : TransactionOutcome::FailedPartialRollback;
                report.summary = "post-step manifest flush failed; rolled back applied steps";
                return report;
            }
            EmitStep(opts, s);
            continue;
        }

        // Mutation or post-condition readback failed: record and roll back in strict reverse order.
        FileJournal::AppendWal(dir, JournalEntry{JournalOp::StepEndFail, i, s.stepId, GetUtcTimestampIso8601()}, err);
        s.phase = StepPhase::Failed;
        s.lastError = err.code;
        s.detail = err.Describe();
        const std::string failureMessage = s.stepId + ": " + err.Describe();
        FileJournal::SaveRestorePointAtomic(dir, rp, err);
        EmitStep(opts, s);

        TransitionManifestDurable(rp, ManifestState::RollingBack, dir, err);
        const auto order = ComputeRollbackOrder(rp, i);
        const auto rb = ExecuteRevertSteps(rp, order, dir, false, opts, report);
        const auto rbState = rb.allOk ? ManifestState::RolledBack : ManifestState::PartialRollback;
        TransitionManifestDurable(rp, rbState, dir, err);
        if (rb.allOk) {
            FileJournal::AppendWal(dir, JournalEntry{JournalOp::RollbackCommitted, 0, "", GetUtcTimestampIso8601()}, err);
        }

        report = FinalizeReportFromManifest(rp, dir);
        report.outcome = rb.allOk ? TransactionOutcome::FailedCleanRollback : TransactionOutcome::FailedPartialRollback;
        report.summary = failureMessage + (rb.allOk
            ? " | All touched steps were rolled back and verified."
            : " | WARNING: partial rollback (" + std::to_string(rb.failed) +
              " step(s) could not be reverted); run --restore " + rp.restorePointId + " to retry.");
        return report;
    }

    rp.currentStepIndex = rp.steps.size();
    if (!TransitionManifestDurable(rp, ManifestState::Applied, dir, err)) {
        report = FinalizeReportFromManifest(rp, dir);
        report.outcome = TransactionOutcome::FailedPartialRollback;
        report.summary = "applied on device but could not commit Applied manifest state: " + err.Describe();
        return report;
    }
    FileJournal::AppendWal(dir, JournalEntry{JournalOp::TransactionCommitted, 0, "", GetUtcTimestampIso8601()}, err);

    report = FinalizeReportFromManifest(rp, dir);
    report.outcome = rp.rebootRequired ? TransactionOutcome::SuccessPendingReboot : TransactionOutcome::Success;
    size_t verified = 0, skipped = 0;
    for (const auto& s : rp.steps) {
        if (s.phase == StepPhase::Verified && IsMutableStep(s.kind)) ++verified;
        else if (s.phase == StepPhase::SkippedUnsupported) ++skipped;
    }
    report.summary = "Profile '" + rp.profileName + "' applied: " + std::to_string(verified) +
                     " mutable step(s) verified, " + std::to_string(skipped) + " unsupported/protected step(s) untouched." +
                     (rp.rebootRequired ? " REBOOT REQUIRED (computer name and/or cached NTFS VSN)." : "");
    return report;
}

TransactionReport TransactionEngine::Restore(
    const std::string& restorePointIdOrEmpty,
    const EngineOptions& opts) {
    TransactionReport report;
    WinError err;
    bool abandoned = false;
    auto lock = TransactionLock::Acquire(0, abandoned, err);
    if (!lock) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = err.Describe();
        return report;
    }
    if (!IsProcessElevated()) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = "restore requires an elevated Administrator process";
        return report;
    }

    std::filesystem::path targetDir;
    auto list = FileJournal::ListRestorePoints(err);
    if (!list) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = err.Describe();
        return report;
    }
    if (restorePointIdOrEmpty.empty()) {
        for (const auto& s : *list) {
            if (s.integrityOk && (s.state == ManifestState::Applied ||
                                  s.state == ManifestState::RestorePartialFailure ||
                                  s.state == ManifestState::PartialRollback)) {
                targetDir = s.directory;
                break;
            }
        }
        if (targetDir.empty()) {
            report.outcome = TransactionOutcome::NothingToRestore;
            report.summary = "no applied or partially-restored restore point is awaiting Restore";
            return report;
        }
    } else {
        for (const auto& s : *list) {
            if (s.restorePointId == restorePointIdOrEmpty) {
                targetDir = s.directory;
                break;
            }
        }
        if (targetDir.empty()) {
            for (const auto& s : *list) {
                if (s.restorePointId.rfind(restorePointIdOrEmpty, 0) == 0) {
                    if (!targetDir.empty()) {
                        report.outcome = TransactionOutcome::RestorePartialFailure;
                        report.summary = "restore point prefix '" + restorePointIdOrEmpty + "' is ambiguous";
                        return report;
                    }
                    targetDir = s.directory;
                }
            }
        }
        if (targetDir.empty()) {
            report.outcome = TransactionOutcome::NothingToRestore;
            report.summary = "restore point not found: " + restorePointIdOrEmpty;
            return report;
        }
    }

    auto rp = FileJournal::LoadRestorePointVerified(targetDir, err);
    if (!rp) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.restorePointDir = WideToUtf8(targetDir.wstring());
        report.summary = "refusing restore: " + err.Describe();
        return report;
    }
    if (rp->state == ManifestState::RolledBack || rp->state == ManifestState::Restored) {
        report.outcome = TransactionOutcome::NothingToRestore;
        report.restorePointId = rp->restorePointId;
        report.restorePointDir = WideToUtf8(targetDir.wstring());
        report.summary = "restore point '" + rp->restorePointId + "' is already " + std::string(ToString(rp->state));
        return report;
    }

    std::vector<JournalEntry> wal;
    bool tornTail = false;
    if (!FileJournal::ReadWal(targetDir, wal, tornTail, err)) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = "WAL unreadable: " + err.Describe();
        return report;
    }
    const auto recPlan = ComputeRecoveryPlan(*rp, wal);
    if (recPlan.action == RecoveryAction::RefuseCorruptJournal) {
        report.outcome = TransactionOutcome::RestorePartialFailure;
        report.summary = "refusing restore: " + recPlan.reason;
        return report;
    }

    std::vector<size_t> order = IsInFlightManifest(rp->state)
        ? recPlan.stepsToRevert
        : ComputeRestoreOrder(*rp);
    if (order.empty() && rp->state == ManifestState::Prepared) {
        TransitionManifestDurable(*rp, ManifestState::RolledBack, targetDir, err);
        report.outcome = TransactionOutcome::NothingToRestore;
        report.restorePointId = rp->restorePointId;
        report.summary = "restore point never mutated any value";
        return report;
    }
    return RunRestoreLoaded(std::move(*rp), targetDir, order, opts, false);
}

std::vector<TransactionReport> TransactionEngine::RecoverInterrupted(const EngineOptions& opts) {
    std::vector<TransactionReport> reports;
    WinError err;
    bool abandoned = false;
    auto lock = TransactionLock::Acquire(0, abandoned, err);
    if (!lock) {
        TransactionReport r;
        r.outcome = TransactionOutcome::RecoveryPartialFailure;
        r.summary = err.Describe();
        reports.push_back(std::move(r));
        return reports;
    }
    if (!IsProcessElevated()) {
        TransactionReport r;
        r.outcome = TransactionOutcome::RecoveryPartialFailure;
        r.summary = "crash recovery requires elevation";
        reports.push_back(std::move(r));
        return reports;
    }

    auto pending = FileJournal::FindInFlightRestorePoints(err);
    if (!pending) {
        TransactionReport r;
        r.outcome = TransactionOutcome::RecoveryPartialFailure;
        r.summary = err.Describe();
        reports.push_back(std::move(r));
        return reports;
    }
    // Recover oldest interrupted transaction first.
    std::reverse(pending->begin(), pending->end());
    for (const auto& summary : *pending) {
        TransactionReport r;
        r.restorePointId = summary.restorePointId;
        r.restorePointDir = WideToUtf8(summary.directory.wstring());
        if (!summary.integrityOk) {
            r.outcome = TransactionOutcome::RecoveryPartialFailure;
            r.summary = "integrity check failed; refusing automatic mutation: " + summary.error;
            reports.push_back(std::move(r));
            continue;
        }
        auto rp = FileJournal::LoadRestorePointVerified(summary.directory, err);
        if (!rp) {
            r.outcome = TransactionOutcome::RecoveryPartialFailure;
            r.summary = err.Describe();
            reports.push_back(std::move(r));
            continue;
        }
        std::vector<JournalEntry> wal;
        bool tornTail = false;
        if (!FileJournal::ReadWal(summary.directory, wal, tornTail, err)) {
            r.outcome = TransactionOutcome::RecoveryPartialFailure;
            r.summary = "WAL parse failed: " + err.Describe();
            reports.push_back(std::move(r));
            continue;
        }
        const auto plan = ComputeRecoveryPlan(*rp, wal);
        if (plan.action == RecoveryAction::None || plan.action == RecoveryAction::RefuseCorruptJournal) {
            r.outcome = plan.action == RecoveryAction::None ? TransactionOutcome::NothingToRestore
                                                            : TransactionOutcome::RecoveryPartialFailure;
            r.summary = plan.reason;
            reports.push_back(std::move(r));
            continue;
        }

        if (plan.action == RecoveryAction::ResumeInterruptedRestore) {
            reports.push_back(RunRestoreLoaded(std::move(*rp), summary.directory, plan.stepsToRevert, opts, true));
            continue;
        }

        // RollbackInterruptedApply
        if (plan.stepsToRevert.empty()) {
            if (TransitionManifestDurable(*rp, ManifestState::RolledBack, summary.directory, err)) {
                FileJournal::AppendWal(summary.directory,
                                       JournalEntry{JournalOp::RollbackCommitted, 0, "", GetUtcTimestampIso8601()}, err);
                r = FinalizeReportFromManifest(*rp, summary.directory);
                r.outcome = TransactionOutcome::RecoveredAfterCrash;
                r.summary = "interrupted apply finalized without mutations (" + plan.reason + ")";
            } else {
                r.outcome = TransactionOutcome::RecoveryPartialFailure;
                r.summary = err.Describe();
            }
            reports.push_back(std::move(r));
            continue;
        }

        if (!TransitionManifestDurable(*rp, ManifestState::RollingBack, summary.directory, err)) {
            r.outcome = TransactionOutcome::RecoveryPartialFailure;
            r.summary = err.Describe();
            reports.push_back(std::move(r));
            continue;
        }
        const auto rb = ExecuteRevertSteps(*rp, plan.stepsToRevert, summary.directory, false, opts, r);
        const auto finalState = rb.allOk ? ManifestState::RolledBack : ManifestState::PartialRollback;
        TransitionManifestDurable(*rp, finalState, summary.directory, err);
        if (rb.allOk) {
            FileJournal::AppendWal(summary.directory,
                                   JournalEntry{JournalOp::RollbackCommitted, 0, "", GetUtcTimestampIso8601()}, err);
        }
        r = FinalizeReportFromManifest(*rp, summary.directory);
        r.outcome = rb.allOk ? TransactionOutcome::RecoveredAfterCrash : TransactionOutcome::RecoveryPartialFailure;
        r.summary = rb.allOk
            ? ("Crash recovery rolled back " + std::to_string(rb.attempted) + " step(s): " + plan.reason +
               (rp->rebootRequired ? " REBOOT REQUIRED." : ""))
            : ("Crash recovery incomplete: " + std::to_string(rb.failed) + " step(s) failed; retry with --restore " +
               rp->restorePointId);
        reports.push_back(std::move(r));
    }
    return reports;
}

} // namespace spoof::win
