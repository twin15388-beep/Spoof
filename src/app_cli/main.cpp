#include "../win/AppConfig.hpp"
#include "../win/FileJournal.hpp"
#include "../win/Inspectors.hpp"
#include "../win/Mutators.hpp"
#include "../win/Privileges.hpp"
#include "../win/TraceCleaner.hpp"
#include "../win/TransactionEngine.hpp"
#include "../win/WinError.hpp"
#include "spoof/Profile.hpp"
#include "spoof/TraceCleanup.hpp"

#include <cstdio>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace spoof;
using namespace spoof::win;

constexpr int kExitOk = 0;
constexpr int kExitFailure = 1;
constexpr int kExitUsage = 2;
constexpr int kExitPendingReboot = 10;

void Out(std::string_view s) { WriteConsoleUtf8(STD_OUTPUT_HANDLE, s); }
void Err(std::string_view s) { WriteConsoleUtf8(STD_ERROR_HANDLE, s); }

void PrintHelp() {
    Out(
        "Spoof - Windows 11 x64 hardware identifier management & privacy utility (user-mode)\n"
        "Run from an elevated Administrator terminal (manifest requests requireAdministrator).\n\n"
        "USAGE:\n"
        "  SpoofCli.exe --inspect [--json <out.json>]\n"
        "  SpoofCli.exe --catalog\n"
        "  SpoofCli.exe --profiles\n"
        "  SpoofCli.exe --validate <profile>\n"
        "  SpoofCli.exe --apply <profile> [--yes] [--allow-stacked] [--allow-domain-rename]\n"
        "                               [--cleanup-after-apply] [--targets <list>]\n"
        "  SpoofCli.exe --restore [restore_point_id] [--yes]\n"
        "  SpoofCli.exe --restore-points\n"
        "  SpoofCli.exe --recover [--yes]\n"
        "  SpoofCli.exe --cleanup-scan [--targets <list>] [--json <out.json>]\n"
        "  SpoofCli.exe --cleanup [--targets <list>] [--yes] [--json <out.json>]\n"
        "  SpoofCli.exe --export-restore <restore_point_id> <dest_dir>\n"
        "  SpoofCli.exe --help\n\n"
        "OPTIONS:\n"
        "  --config-dir <dir>        Override config directory (default: <exe_dir>\\config or .\\config)\n"
        "  --yes                     Skip interactive confirmation prompt (required for scripts)\n"
        "  --allow-stacked           Allow applying while another restore point is still Applied\n"
        "  --allow-domain-rename     Allow computer rename attempt on an AD domain-joined machine\n"
        "  --cleanup-after-apply     After a successful --apply, clean selected OS usage traces\n"
        "  --targets <list>          Comma list: default | all | user_temp,windows_temp,recent_jumplists,\n"
        "                            prefetch,explorer_mru,wer_reports,recycle_bin\n"
        "                            (default = all except wer_reports and recycle_bin)\n\n"
        "ARGUMENTS:\n"
        "  <profile>                 Profile name in config\\profiles (e.g. privacy_standard) or JSON path\n"
        "  [restore_point_id]        Full ID or unambiguous prefix; omitted = newest Applied restore point\n\n"
        "EXIT CODES:\n"
        "  0   success / restored / recovered / nothing to restore\n"
        "  1   failure (preflight refused, apply failed, partial rollback, integrity error)\n"
        "  2   invalid command-line usage\n"
        "  10  success or restore completed, REBOOT REQUIRED (computer name change)\n\n"
        "SAFETY:\n"
        "  * Kernel-only items (SMBIOS RSMB, storage HWID, GPU LUID, CHID/SystemInformation, EFI, EDID, TPM)\n"
        "    are inspected & backed up ONLY. This build never installs a driver or weakens Secure Boot/TPM.\n"
        "  * Every apply writes an SHA-256-verified restore point + write-ahead log under\n"
        "    %ProgramData%\\Spoof\\RestorePoints BEFORE any mutation; any failed step rolls back in reverse order.\n"
        "  * --cleanup is IRREVERSIBLE (deleted temp/prefetch files are NOT restorable) and writes an audit log\n"
        "    to %ProgramData%\\Spoof\\CleanupLogs. Reparse points, Spoof backups/exe/config and busy files are skipped;\n"
        "    SysMain is never disabled, Event Logs / Defender / games are never touched.\n");
}

struct ParsedArgs {
    std::string command;
    std::vector<std::string> positional;
    std::filesystem::path configDir;
    std::string jsonOut;
    bool yes = false;
    bool allowStacked = false;
    bool allowDomainRename = false;
    bool cleanupAfterApply = false;
    std::string cleanupTargets;
    std::string error;
};

ParsedArgs ParseArgs(int argc, wchar_t** argv) {
    ParsedArgs pa;
    for (int i = 1; i < argc; ++i) {
        const std::string a = WideToUtf8(argv[i]);
        if (a == "--yes" || a == "-y") {
            pa.yes = true;
        } else if (a == "--allow-stacked") {
            pa.allowStacked = true;
        } else if (a == "--allow-domain-rename") {
            pa.allowDomainRename = true;
        } else if (a == "--cleanup-after-apply") {
            pa.cleanupAfterApply = true;
        } else if (a == "--config-dir" || a == "--json" || a == "--targets") {
            if (i + 1 >= argc) {
                pa.error = "missing value after " + a;
                return pa;
            }
            const std::string val = WideToUtf8(argv[++i]);
            if (a == "--targets") {
                pa.cleanupTargets = val;
                continue;
            }
            const auto w = Utf8ToWide(val);
            if (!w) {
                pa.error = "invalid UTF-8/UTF-16 argument";
                return pa;
            }
            if (a == "--config-dir") pa.configDir = *w;
            else pa.jsonOut = val;
        } else if (!a.empty() && a[0] == '-') {
            if (!pa.command.empty()) {
                pa.error = "multiple commands specified ('" + pa.command + "' and '" + a + "')";
                return pa;
            }
            static const std::vector<std::string> kKnown = {
                "--help", "-h", "--inspect", "--catalog", "--profiles", "--validate",
                "--apply", "--restore", "--restore-points", "--recover", "--export-restore",
                "--cleanup", "--cleanup-scan"
            };
            bool known = false;
            for (const auto& k : kKnown) if (a == k) known = true;
            if (!known) {
                pa.error = "unknown option: " + a;
                return pa;
            }
            pa.command = (a == "-h") ? "--help" : a;
        } else {
            pa.positional.push_back(a);
        }
    }
    return pa;
}

bool ConfirmInteractive(const std::string& prompt, bool assumeYes) {
    if (assumeYes) return true;
    HANDLE hIn = ::GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (!::GetConsoleMode(hIn, &mode)) {
        Err("stdin is not an interactive console; pass --yes to confirm non-interactively\n");
        return false;
    }
    Out(prompt + " [y/N]: ");
    std::wstring line;
    while (true) {
        wchar_t ch = 0;
        DWORD readChars = 0;
        if (!::ReadConsoleW(hIn, &ch, 1, &readChars, nullptr) || readChars == 0) break;
        if (ch == L'\r' || ch == L'\n') break;
        if (line.size() < 32) line.push_back(ch);
    }
    const std::string answer = ToLowerAscii(TrimAscii(WideToUtf8(line)));
    return answer == "y" || answer == "yes";
}

void PrintStepPlan(const RestorePoint& plan) {
    Out("\n  #  Category                        Kind                  Support                      Original -> Planned\n");
    Out("  ----------------------------------------------------------------------------------------------------------\n");
    for (size_t i = 0; i < plan.steps.size(); ++i) {
        const auto& s = plan.steps[i];
        char idx[8];
        std::snprintf(idx, sizeof(idx), "%3zu", i + 1);
        Out("  " + std::string(idx) + " " + std::string(ToString(s.category)) + "\n");
        Out("      action : " + std::string(ToString(s.kind)) + " | support: " + std::string(ToString(s.support)) +
            (s.requiresReboot ? " [REBOOT REQUIRED]" : "") + "\n");
        if (!s.displayOriginal.empty() || !s.displayPlanned.empty()) {
            Out("      change : " + s.displayOriginal + "  ->  " + s.displayPlanned + "\n");
        }
        if (!s.detail.empty()) {
            Out("      note   : " + s.detail + "\n");
        }
    }
    Out("\n");
}

int ExitCodeForReport(const TransactionReport& r) {
    switch (r.outcome) {
    case TransactionOutcome::Success:
    case TransactionOutcome::Restored:
    case TransactionOutcome::RecoveredAfterCrash:
    case TransactionOutcome::NothingToRestore:
        return kExitOk;
    case TransactionOutcome::SuccessPendingReboot:
    case TransactionOutcome::RestoredPendingReboot:
        return kExitPendingReboot;
    default:
        return kExitFailure;
    }
}

void PrintReport(const TransactionReport& r) {
    Out("\n=== Outcome: " + std::string(ToString(r.outcome)) + " ===\n");
    if (!r.restorePointId.empty()) Out("Restore point : " + r.restorePointId + "\n");
    if (!r.restorePointDir.empty()) Out("Backup folder : " + r.restorePointDir + "\n");
    Out("Reboot needed : " + std::string(r.rebootRequired ? "YES" : "no") + "\n");
    Out("Summary       : " + r.summary + "\n\n");
    for (const auto& s : r.steps) {
        Out("  [" + std::string(ToString(s.phase)) + "] " + s.stepId + " (" + s.category + ")\n");
        if (!s.message.empty()) Out("      " + s.message + "\n");
    }
}

void PrintCleanupReport(const CleanupReport& r) {
    Out("\n=== Cleanup (" + std::string(r.dryRun ? "SCAN ONLY - nothing deleted" : "EXECUTED - irreversible") + ") ===\n");
    Out("Run ID     : " + r.runId + " | UTC: " + r.createdUtc + "\n");
    Out("Summary    : " + r.summary + "\n");
    if (!r.logPath.empty()) Out("Audit JSON : " + r.logPath + "\n");
    if (!r.logError.empty()) Err("Audit log error: " + r.logError + "\n");
    for (const auto& it : r.items) {
        Out("\n  [" + std::string(ToString(it.target)) + "] " + it.rootDisplay + "\n");
        Out("    candidates : " + std::to_string(it.candidateFiles) + " file(s), " + FormatBytesHuman(it.candidateBytes) + "\n");
        if (!r.dryRun) {
            Out("    deleted    : " + std::to_string(it.deletedFiles) + " file(s), " + FormatBytesHuman(it.deletedBytes) +
                " | empty dirs removed: " + std::to_string(it.removedDirs) + "\n");
            if (it.registryKeysCleared > 0 || it.registryValuesCleared > 0) {
                Out("    registry   : keys cleared=" + std::to_string(it.registryKeysCleared) +
                    " values cleared=" + std::to_string(it.registryValuesCleared) + "\n");
            }
        }
        Out("    skipped    : busy/denied=" + std::to_string(it.skippedLocked) +
            " reparse=" + std::to_string(it.skippedReparse) +
            " protected=" + std::to_string(it.skippedProtected) +
            " | failed=" + std::to_string(it.failed) + "\n");
        if (!it.note.empty()) Out("    note       : " + it.note + "\n");
        for (const auto& e : it.errors) Err("    ERROR      : " + e + "\n");
    }
    Out("\n");
}

void PrintBanner(const HostPlatformInfo& host) {
    Out("Host: " + host.computerName + " | Windows " + std::to_string(host.osMajor) + "." +
        std::to_string(host.osMinor) + " build " + std::to_string(host.osBuild) + "." +
        (host.osUbr ? std::to_string(*host.osUbr) : "unset") +
        " | Elevated: " + (host.elevated ? "yes" : "NO") +
        " | UEFI: " + (host.uefiMode ? "yes" : "no/unknown") +
        " | Secure Boot: " + (host.secureBootKnown ? (host.secureBootEnabled ? "enabled" : "disabled") : "unknown") +
        " | Domain: " + (host.domainJoined ? host.domainName : "workgroup") + "\n");
    Out(host.platformNote + "\n");
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    ::SetConsoleOutputCP(CP_UTF8);
    ::SetConsoleCP(CP_UTF8);

    const ParsedArgs args = ParseArgs(argc, argv);
    if (!args.error.empty()) {
        Err("Error: " + args.error + "\n\n");
        PrintHelp();
        return kExitUsage;
    }
    if (args.command.empty() || args.command == "--help") {
        PrintHelp();
        return args.command.empty() ? kExitUsage : kExitOk;
    }

    const bool isCleanupCmd = (args.command == "--cleanup" || args.command == "--cleanup-scan");
    if (args.cleanupAfterApply && args.command != "--apply") {
        Err("--cleanup-after-apply is only valid with --apply\n");
        return kExitUsage;
    }
    CleanupSelection cleanupSel = CleanupSelection::Default();
    if (!args.cleanupTargets.empty()) {
        std::string selErr;
        if (!ParseCleanupTargetList(args.cleanupTargets, cleanupSel, selErr)) {
            Err("Invalid --targets: " + selErr + "\n");
            return kExitUsage;
        }
    }

    const HostPlatformInfo host = InspectHostPlatform();
    const RuntimeConfig rc = LoadRuntimeConfig(args.configDir, host);
    if (!isCleanupCmd && !rc.catalog.ok) {
        for (const auto& e : rc.catalog.errors) Err("Catalog error: " + e + "\n");
        return kExitFailure;
    }
    if (!isCleanupCmd && args.command != "--inspect" && !rc.resolver.ok) {
        for (const auto& e : rc.resolver.errors) Err("Resolver error: " + e + "\n");
        return kExitFailure;
    }

    if (isCleanupCmd) {
        if (!args.positional.empty()) {
            Err(args.command + " takes no positional arguments\n");
            return kExitUsage;
        }
        PrintBanner(host);
        Out("Selected cleanup targets: " + FormatCleanupSelectionCsv(cleanupSel) + "\n");
        if (args.command == "--cleanup-scan") {
            const auto scan = TraceCleaner::Scan(cleanupSel);
            PrintCleanupReport(scan);
            if (!args.jsonOut.empty()) {
                const auto wPath = Utf8ToWide(args.jsonOut);
                WinError werr;
                if (!wPath || !WriteUtf8TextFile(*wPath, TraceCleaner::SerializeReportJson(scan), werr)) {
                    Err("Failed writing JSON: " + werr.Describe() + "\n");
                    return kExitFailure;
                }
            }
            return scan.ok ? kExitOk : kExitFailure;
        }

        const auto scan = TraceCleaner::Scan(cleanupSel);
        PrintCleanupReport(scan);
        if (!ConfirmInteractive(
                "Permanently delete the selected temporary/trace items above? Deleted temp files are NOT restorable "
                "(Spoof backups, app/config folders, reparse points and busy files are skipped). Proceed?",
                args.yes)) {
            Out("Cancelled by user; nothing deleted.\n");
            return kExitFailure;
        }
        const auto report = TraceCleaner::Execute(cleanupSel);
        PrintCleanupReport(report);
        if (!args.jsonOut.empty()) {
            const auto wPath = Utf8ToWide(args.jsonOut);
            WinError werr;
            if (!wPath || !WriteUtf8TextFile(*wPath, TraceCleaner::SerializeReportJson(report), werr)) {
                Err("Failed writing JSON: " + werr.Describe() + "\n");
                return kExitFailure;
            }
        }
        return (report.ok && report.logError.empty()) ? kExitOk : kExitFailure;
    }

    EngineOptions engineOpts;
    engineOpts.allowStackedApply = args.allowStacked;
    engineOpts.allowDomainJoinedComputerRename = args.allowDomainRename;

    if (args.command == "--catalog") {
        Out("Identifier support matrix (" + std::to_string(rc.catalog.entries.size()) +
            " categories, " + std::to_string(rc.catalog.sources.size()) + " cited sources)\n\n");
        for (const auto& e : rc.catalog.entries) {
            Out("[" + std::string(ToString(e.category)) + "] " + e.displayName + "\n");
            Out("  support      : " + std::string(ToString(e.defaultSupport)) + "\n");
            Out("  verification : " + e.verificationStatus + "\n");
            Out("  read         : " + e.readPath + "\n");
            Out("  write        : " + e.writePath + "\n");
            std::string srcs;
            for (const auto& id : e.readSourceIds) {
                if (const auto* s = rc.catalog.FindSource(id)) {
                    if (!srcs.empty()) srcs += "; ";
                    srcs += s->id + " (" + s->date + ") " + s->url;
                }
            }
            Out("  sources      : " + srcs + "\n");
            Out("  verify recipe: " + e.manualVerificationRecipe + "\n");
            Out("  notes        : " + e.notes + "\n\n");
        }
        return kExitOk;
    }

    if (args.command == "--profiles") {
        PrintBanner(host);
        const auto files = ListProfileFiles(rc.configDir);
        if (files.empty()) {
            Out("No profiles found in " + WideToUtf8((rc.configDir / L"profiles").wstring()) + "\n");
            return kExitOk;
        }
        for (const auto& f : files) {
            const auto loaded = LoadProfileFile(WideToUtf8(f.wstring()), rc.catalog);
            Out("\nProfile file: " + WideToUtf8(f.filename().wstring()) + "\n");
            if (!loaded.profile) {
                for (const auto& e : loaded.errors) Out("  ERROR: " + e + "\n");
                continue;
            }
            Out("  name        : " + loaded.profile->name + "\n");
            Out("  description : " + loaded.profile->description + "\n");
            Out("  sha256      : " + loaded.profile->sha256 + "\n");
            Out("  on_unsupp   : " + std::string(ToString(loaded.profile->onUnsupported)) + "\n");
            const auto errs = ValidateProfile(*loaded.profile, rc.catalog);
            Out("  validation  : " + std::string(errs.empty() ? "OK" : "INVALID") + "\n");
            for (const auto& e : errs) Out("    ERROR: " + e + "\n");
            for (const auto& w : loaded.warnings) Out("    WARN : " + w + "\n");
        }
        return kExitOk;
    }

    if (args.command == "--restore-points") {
        if (!host.elevated) {
            Err("Reading %ProgramData%\\Spoof\\RestorePoints requires Administrator elevation.\n");
            return kExitFailure;
        }
        WinError err;
        auto list = FileJournal::ListRestorePoints(err);
        if (!list) {
            Err(err.Describe() + "\n");
            return kExitFailure;
        }
        if (list->empty()) {
            Out("No restore points under %ProgramData%\\Spoof\\RestorePoints.\n");
            return kExitOk;
        }
        for (const auto& s : *list) {
            Out(s.restorePointId + "\n");
            Out("  created  : " + s.createdUtc + " | profile: " + s.profileName + " | host: " + s.computerName + "\n");
            Out("  state    : " + std::string(ToString(s.state)) + " | reboot: " + (s.rebootRequired ? "yes" : "no") +
                " | integrity: " + (s.integrityOk ? "SHA256 OK" : "FAILED") + "\n");
            if (!s.error.empty()) Out("  error    : " + s.error + "\n");
        }
        return kExitOk;
    }

    if (args.command == "--inspect") {
        PrintBanner(host);
        const auto nameState = InspectComputerNameState();
        if (nameState.renamePendingReboot) {
            Out("PENDING RENAME: active '" + nameState.activeName + "' -> pending '" + nameState.pendingName +
                "' (takes effect after reboot)\n");
        }
        const FullInspection full = InspectEverything(rc.catalog);
        Out("\n--- Registry identities (exact type verified) ---\n");
        for (const auto& [cat, snap] : full.registryValues) {
            Out("  " + cat + " : " + DescribeRegistrySnapshot(snap) + "\n");
        }
        Out("\n--- Volumes ---\n");
        for (const auto& v : full.volumes) {
            Out("  " + (v.snapshot.rootPath.empty() ? v.snapshot.volumeGuidPath : v.snapshot.rootPath) +
                " [" + v.snapshot.fileSystem + "] serial=" + FormatVolumeSerial32(v.snapshot.serial32) +
                (v.snapshot.serial64 ? " (NTFS64=" + FormatVolumeSerial64(*v.snapshot.serial64) + ")" : "") +
                " support=" + std::string(ToString(v.support)) + "\n");
            if (!v.blockReason.empty()) Out("      blocked: " + v.blockReason + "\n");
        }
        Out("\n--- Network adapters ---\n");
        for (const auto& a : full.adapters) {
            Out("  " + a.driverDesc + " (" + a.friendlyName + ") active=" + FormatMacColon(a.activeMac) +
                " override=" + (a.configuredOverride ? FormatMacColon(*a.configuredOverride) : "<none>") +
                " physical_heuristic=" + (a.looksPhysical ? "yes" : "no") + "\n");
            Out("      NetCfgInstanceId=" + a.netCfgInstanceId + " PNP=" + a.deviceInstanceId + "\n");
        }
        Out("\n--- Inspection-only / kernel-gated groups ---\n");
        for (const auto& [cat, b] : full.opaqueGroups) {
            const auto* ce = rc.catalog.Find(cat);
            Out("  " + std::string(ToString(cat)) + " : " +
                (ce ? std::string(ToString(ce->defaultSupport)) : "unknown") + " | summary " +
                std::to_string(b.summaryJson.size()) + " B" +
                (b.rawBlob.empty() ? "" : (" + raw blob " + std::to_string(b.rawBlob.size()) + " B")) + "\n");
        }
        Out("\n--- Platform resolver ---\n");
        for (const auto& note : rc.resolverHostNotes) Out("  " + note + "\n");
        if (!full.warnings.empty()) {
            Out("\n--- Warnings ---\n");
            for (const auto& w : full.warnings) Out("  ! " + w + "\n");
        }

        if (!args.jsonOut.empty()) {
            const auto wPath = Utf8ToWide(args.jsonOut);
            WinError err;
            const std::string jsonText = SerializeFullInspectionJson(full, rc.catalog, rc.resolver, rc.resolverHostNotes);
            if (!wPath || !WriteUtf8TextFile(*wPath, jsonText, err)) {
                Err("Failed writing JSON: " + err.Describe() + "\n");
                return kExitFailure;
            }
            Out("\nFull inspection JSON written to: " + args.jsonOut + "\n");
        }
        return kExitOk;
    }

    if (args.command == "--validate" || args.command == "--apply") {
        if (args.positional.size() != 1) {
            Err(args.command + " requires exactly one <profile> argument\n");
            return kExitUsage;
        }
        PrintBanner(host);
        auto bundle = TransactionEngine::LoadAndMaterializeProfile(args.positional[0], rc.configDir, rc.catalog);
        for (const auto& w : bundle.result.warnings) Out("WARN: " + w + "\n");
        if (!bundle.result.profile) {
            for (const auto& e : bundle.result.errors) Err("ERROR: " + e + "\n");
            return kExitFailure;
        }
        Out("Loaded profile: " + bundle.result.profile->name + " (" + WideToUtf8(bundle.resolvedPath.wstring()) + ")\n");
        Out("SHA-256       : " + bundle.result.profile->sha256 + "\n");

        const auto pre = TransactionEngine::PreviewPlan(*bundle.result.profile, rc.catalog, engineOpts);
        if (pre.plan) PrintStepPlan(*pre.plan);
        for (const auto& w : pre.warnings) Out("WARN: " + w + "\n");
        if (!pre.ok) {
            for (const auto& e : pre.errors) Err("PREFLIGHT ERROR: " + e + "\n");
            return kExitFailure;
        }
        if (args.command == "--validate") {
            Out("Preflight validation OK (" + std::to_string(pre.plan->steps.size()) +
                " planned step(s)). No values were modified.\n");
            return kExitOk;
        }

        if (!ConfirmInteractive(
                "Apply profile '" + bundle.result.profile->name +
                "'? Originals will be durably backed up first. MAC steps briefly restart matched NICs; "
                "volume serial steps dismount/remount matched non-system volumes. Proceed?", args.yes)) {
            Out("Cancelled by user; nothing modified.\n");
            return kExitFailure;
        }
        const auto report = TransactionEngine::ApplyMaterialized(*bundle.result.profile, rc.catalog, engineOpts);
        PrintReport(report);
        int exitCode = ExitCodeForReport(report);
        if (args.cleanupAfterApply) {
            if (report.outcome == TransactionOutcome::Success ||
                report.outcome == TransactionOutcome::SuccessPendingReboot) {
                Out("\nRunning post-apply trace cleanup (" + FormatCleanupSelectionCsv(cleanupSel) + ")...\n");
                const auto cr = TraceCleaner::Execute(cleanupSel);
                PrintCleanupReport(cr);
                if ((!cr.ok || !cr.logError.empty()) && exitCode == kExitOk) exitCode = kExitFailure;
            } else {
                Out("\nPost-apply cleanup SKIPPED: identifier apply did not succeed (refused or rolled back).\n");
            }
        }
        return exitCode;
    }

    if (args.command == "--restore") {
        if (args.positional.size() > 1) {
            Err("--restore accepts at most one [restore_point_id]\n");
            return kExitUsage;
        }
        const std::string id = args.positional.empty() ? "" : args.positional[0];
        if (!ConfirmInteractive(id.empty()
                                    ? "Restore the newest Applied restore point to original values?"
                                    : ("Restore restore point '" + id + "' to original values?"),
                                args.yes)) {
            Out("Cancelled by user; nothing modified.\n");
            return kExitFailure;
        }
        const auto report = TransactionEngine::Restore(id, engineOpts);
        PrintReport(report);
        return ExitCodeForReport(report);
    }

    if (args.command == "--recover") {
        if (!args.positional.empty()) {
            Err("--recover takes no positional arguments\n");
            return kExitUsage;
        }
        if (!ConfirmInteractive("Scan %ProgramData%\\Spoof\\RestorePoints and roll back/resume any interrupted transactions?",
                                args.yes)) {
            Out("Cancelled by user.\n");
            return kExitFailure;
        }
        const auto reports = TransactionEngine::RecoverInterrupted(engineOpts);
        if (reports.empty()) {
            Out("No interrupted transactions found; journal store is clean.\n");
            return kExitOk;
        }
        int worst = kExitOk;
        for (const auto& r : reports) {
            PrintReport(r);
            const int code = ExitCodeForReport(r);
            if (code == kExitFailure) worst = kExitFailure;
            else if (code == kExitPendingReboot && worst == kExitOk) worst = kExitPendingReboot;
        }
        return worst;
    }

    if (args.command == "--export-restore") {
        if (args.positional.size() != 2) {
            Err("--export-restore requires <restore_point_id> <dest_dir>\n");
            return kExitUsage;
        }
        WinError err;
        auto list = FileJournal::ListRestorePoints(err);
        if (!list) {
            Err(err.Describe() + "\n");
            return kExitFailure;
        }
        std::optional<std::filesystem::path> src;
        for (const auto& s : *list) {
            if (s.restorePointId == args.positional[0] || s.restorePointId.rfind(args.positional[0], 0) == 0) {
                if (src) {
                    Err("Ambiguous restore point prefix\n");
                    return kExitFailure;
                }
                src = s.directory;
            }
        }
        if (!src) {
            Err("Restore point not found: " + args.positional[0] + "\n");
            return kExitFailure;
        }
        const auto dest = Utf8ToWide(args.positional[1]);
        if (!dest || !FileJournal::ExportRestorePoint(*src, *dest / src->filename(), err)) {
            Err("Export failed: " + err.Describe() + "\n");
            return kExitFailure;
        }
        Out("Exported verified restore point to " + WideToUtf8((*dest / src->filename()).wstring()) + "\n");
        return kExitOk;
    }

    Err("Unhandled command\n");
    return kExitUsage;
}
