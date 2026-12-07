#include "MenuWindow.hpp"

#include "imgui.h"
#include "backends/imgui_impl_dx11.h"
#include "backends/imgui_impl_win32.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace spoof::ui {

void SetWindowCloseBlocked(bool blocked);

namespace {

ImVec4 SupportColor(SupportStatus s) {
    switch (s) {
    case SupportStatus::Supported: return ImVec4(0.30f, 0.85f, 0.45f, 1.0f);
    case SupportStatus::SupportedRequiresReboot: return ImVec4(1.00f, 0.74f, 0.25f, 1.0f);
    case SupportStatus::SupportedSessionOnly: return ImVec4(0.45f, 0.80f, 0.95f, 1.0f);
    case SupportStatus::Unverified: return ImVec4(0.95f, 0.85f, 0.35f, 1.0f);
    case SupportStatus::RequiresKernelDriver: return ImVec4(0.70f, 0.58f, 1.00f, 1.0f);
    case SupportStatus::NotSupportedOnPlatform: return ImVec4(0.82f, 0.50f, 0.50f, 1.0f);
    case SupportStatus::BlockedOnlineSystemVolume: return ImVec4(0.95f, 0.45f, 0.40f, 1.0f);
    case SupportStatus::NotPresentOnMachine: return ImVec4(0.65f, 0.65f, 0.65f, 1.0f);
    }
    return ImVec4(0.8f, 0.8f, 0.8f, 1.0f);
}

ImVec4 OutcomeColor(TransactionOutcome o) {
    switch (o) {
    case TransactionOutcome::Success:
    case TransactionOutcome::Restored:
    case TransactionOutcome::RecoveredAfterCrash:
    case TransactionOutcome::NothingToRestore:
        return ImVec4(0.30f, 0.88f, 0.48f, 1.0f);
    case TransactionOutcome::SuccessPendingReboot:
    case TransactionOutcome::RestoredPendingReboot:
        return ImVec4(1.00f, 0.76f, 0.25f, 1.0f);
    case TransactionOutcome::FailedCleanRollback:
        return ImVec4(1.00f, 0.60f, 0.35f, 1.0f);
    default:
        return ImVec4(1.00f, 0.35f, 0.35f, 1.0f);
    }
}

void Badge(std::string_view text, ImVec4 color) {
    ImGui::SameLine();
    ImGui::TextColored(color, "[%.*s]", static_cast<int>(text.size()), text.data());
}

std::string MakeJobStatus(const TransactionReport& r) {
    return std::string(ToString(r.outcome)) + ": " + r.summary;
}

} // namespace

bool MenuWindow::Initialize(D3D11Context& d3d, const std::filesystem::path& configDirOverride, win::WinError& err) {
    d3d_ = &d3d;
    configOverride_ = configDirOverride;

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    // Keep imgui.ini in ProgramData rather than polluting whatever cwd launched the binary.
    if (auto root = win::FileJournal::ResolveRestorePointsRoot(err)) {
        const auto iniFile = root->parent_path() / L"imgui.ini";
        iniPathStorage_ = win::WideToUtf8(iniFile.wstring());
        io.IniFilename = iniPathStorage_.c_str();
    } else {
        err.Clear();
        io.IniFilename = nullptr;
    }
    io.LogFilename = nullptr;

    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.FontSizeBase = 15.0f;
    style.WindowRounding = 6.0f;
    style.FrameRounding = 4.0f;
    style.FramePadding = ImVec2(7.0f, 4.0f);
    style.ItemSpacing = ImVec2(8.0f, 6.0f);
    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.075f, 0.085f, 0.105f, 1.0f);
    style.Colors[ImGuiCol_ChildBg] = ImVec4(0.095f, 0.105f, 0.130f, 1.0f);
    style.Colors[ImGuiCol_Header] = ImVec4(0.16f, 0.22f, 0.32f, 1.0f);
    style.Colors[ImGuiCol_HeaderHovered] = ImVec4(0.22f, 0.32f, 0.46f, 1.0f);
    style.Colors[ImGuiCol_Button] = ImVec4(0.18f, 0.28f, 0.42f, 1.0f);
    style.Colors[ImGuiCol_ButtonHovered] = ImVec4(0.25f, 0.40f, 0.60f, 1.0f);

    if (!ImGui_ImplWin32_Init(d3d.Hwnd())) {
        err = win::MakeLastError("ImGui_ImplWin32_Init failed", ERROR_GEN_FAILURE);
        ImGui::DestroyContext();
        return false;
    }
    if (!ImGui_ImplDX11_Init(d3d.Device(), d3d.DeviceContext())) {
        err = win::MakeLastError("ImGui_ImplDX11_Init failed", ERROR_GEN_FAILURE);
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
        return false;
    }
    imguiInitialized_ = true;

    ReloadConfiguration();
    RefreshMachineAndStore();
    LoadSelectedProfileForEdit();
    return true;
}

void MenuWindow::ReloadConfiguration() {
    host_ = win::InspectHostPlatform();
    config_ = win::LoadRuntimeConfig(configOverride_, host_);
    profiles_.clear();
    for (const auto& f : win::ListProfileFiles(config_.configDir)) {
        profiles_.push_back(win::WideToUtf8(f.wstring()));
    }
    if (selectedProfileIndex_ >= static_cast<int>(profiles_.size())) {
        selectedProfileIndex_ = 0;
    }
    hasPreview_ = false;
    preview_ = {};
}

void MenuWindow::RefreshMachineAndStore() {
    host_ = win::InspectHostPlatform();
    nameState_ = win::InspectComputerNameState();
    restorePoints_.clear();
    win::WinError err;
    if (auto list = win::FileJournal::ListRestorePoints(err)) {
        restorePoints_ = std::move(*list);
    } else {
        statusLine_ = "Restore store error: " + err.Describe();
    }
    selectedRestoreIndex_ = -1;
    for (size_t i = 0; i < restorePoints_.size(); ++i) {
        const auto st = restorePoints_[i].state;
        if (restorePoints_[i].integrityOk &&
            (st == ManifestState::Applied || st == ManifestState::RestorePartialFailure ||
             st == ManifestState::PartialRollback)) {
            selectedRestoreIndex_ = static_cast<int>(i);
            break;
        }
    }
    if (selectedRestoreIndex_ < 0 && !restorePoints_.empty()) {
        selectedRestoreIndex_ = 0;
    }
    machine_ = win::InspectEverything(config_.catalog);
}

void MenuWindow::LoadSelectedProfileForEdit() {
    loadedProfile_.reset();
    profileLoadErrors_.clear();
    hasPreview_ = false;
    preview_ = {};

    std::string target = customProfilePath_[0] != '\0' ? std::string(customProfilePath_)
        : (selectedProfileIndex_ >= 0 && selectedProfileIndex_ < static_cast<int>(profiles_.size())
               ? profiles_[static_cast<size_t>(selectedProfileIndex_)]
               : std::string{});
    if (target.empty()) {
        profileLoadErrors_.push_back("No profile JSON files found under config\\profiles.");
        return;
    }
    // Parse without materializing so the editor shows deterministic template intent;
    // Preview / Apply each materialize fresh CSPRNG values per preview/transaction.
    win::EngineOptions dummy;
    (void)dummy;
    auto bundle = win::TransactionEngine::LoadAndMaterializeProfile(target, config_.configDir, config_.catalog);
    if (!bundle.result.profile) {
        profileLoadErrors_ = std::move(bundle.result.errors);
        return;
    }
    loadedProfile_ = std::move(bundle.result.profile);
}

void MenuWindow::StartPreview() {
    if (busy_.exchange(true)) return;
    SetWindowCloseBlocked(true);
    liveSteps_.clear();
    hasPreview_ = false;
    preview_ = {};
    statusLine_ = "Running preflight preview (reading registry, volumes, adapters, firmware)...";

    std::string target = customProfilePath_[0] != '\0' ? std::string(customProfilePath_)
        : (selectedProfileIndex_ >= 0 && selectedProfileIndex_ < static_cast<int>(profiles_.size())
               ? profiles_[static_cast<size_t>(selectedProfileIndex_)]
               : std::string{});
    const auto cfgDir = config_.configDir;
    const auto catalog = config_.catalog;

    if (worker_.joinable()) worker_.join();
    worker_ = std::thread([this, target, cfgDir, catalog]() {
        auto bundle = win::TransactionEngine::LoadAndMaterializeProfile(target, cfgDir, catalog);
        std::scoped_lock lock(mutex_);
        if (!bundle.result.profile) {
            profileLoadErrors_ = std::move(bundle.result.errors);
            loadedProfile_.reset();
            hasPreview_ = false;
            statusLine_ = "Profile load failed.";
        } else {
            loadedProfile_ = bundle.result.profile;
            profileLoadErrors_ = std::move(bundle.result.warnings);
            preview_ = win::TransactionEngine::PreviewPlan(*loadedProfile_, catalog, {});
            hasPreview_ = true;
            activeTab_ = 0;
            statusLine_ = preview_.ok
                ? "Preflight OK: review the plan below, then click 'Apply profile...' to execute."
                : "Preflight refused: resolve the errors listed below before applying.";
        }
        completedJobKind_.store(1);
        busy_.store(false);
    });
}

void MenuWindow::StartConfirmedAction(PendingConfirm action) {
    if (busy_.exchange(true)) return;
    SetWindowCloseBlocked(true);
    liveSteps_.clear();
    activeTab_ = 0;

    win::EngineOptions opts;
    opts.allowStackedApply = allowStacked_;
    opts.allowDomainJoinedComputerRename = allowDomainRename_;
    opts.onStep = [this](const StepLog& log) {
        std::scoped_lock lock(mutex_);
        liveSteps_.push_back(log);
    };

    std::string target;
    if (action == PendingConfirm::Apply) {
        target = customProfilePath_[0] != '\0' ? std::string(customProfilePath_)
            : (selectedProfileIndex_ >= 0 && selectedProfileIndex_ < static_cast<int>(profiles_.size())
                   ? profiles_[static_cast<size_t>(selectedProfileIndex_)]
                   : std::string{});
        statusLine_ = "Applying profile: durable backup -> WAL -> verified mutations...";
    } else if (action == PendingConfirm::Restore) {
        if (selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(restorePoints_.size())) {
            target = restorePoints_[static_cast<size_t>(selectedRestoreIndex_)].restorePointId;
        }
        statusLine_ = "Restoring original values in strict reverse order...";
    } else {
        statusLine_ = "Recovering interrupted transactions from WAL...";
    }

    const auto cfgDir = config_.configDir;
    const auto catalog = config_.catalog;
    if (worker_.joinable()) worker_.join();
    worker_ = std::thread([this, action, target, cfgDir, catalog, opts]() mutable {
        TransactionReport report;
        if (action == PendingConfirm::Apply) {
            auto bundle = win::TransactionEngine::LoadAndMaterializeProfile(target, cfgDir, catalog);
            if (!bundle.result.profile) {
                report.outcome = TransactionOutcome::RefusedPreflight;
                for (const auto& e : bundle.result.errors) {
                    if (!report.summary.empty()) report.summary += "\n";
                    report.summary += e;
                }
            } else {
                report = win::TransactionEngine::ApplyMaterialized(*bundle.result.profile, catalog, opts);
            }
        } else if (action == PendingConfirm::Restore) {
            report = win::TransactionEngine::Restore(target, opts);
        } else {
            const auto reports = win::TransactionEngine::RecoverInterrupted(opts);
            if (reports.empty()) {
                report.outcome = TransactionOutcome::NothingToRestore;
                report.summary = "No interrupted transactions found.";
            } else {
                report = reports.back();
                for (const auto& r : reports) {
                    if (r.outcome == TransactionOutcome::RecoveryPartialFailure) {
                        report = r;
                        break;
                    }
                }
            }
        }
        const bool needsReboot = report.rebootRequired;
        {
            std::scoped_lock lock(mutex_);
            lastReport_ = report;
            statusLine_ = MakeJobStatus(report);
            if (needsReboot) confirmRebootBannerDismissed_ = false;
        }
        completedJobKind_.store(2);
        busy_.store(false);
    });
}

void MenuWindow::PumpWorkerResults() {
    const int kind = completedJobKind_.exchange(0);
    if (kind == 0) return;
    if (worker_.joinable()) worker_.join();
    SetWindowCloseBlocked(false);
    if (kind == 2) {
        // Refresh machine & restore store on UI thread after worker has fully exited.
        RefreshMachineAndStore();
        if (lastReport_ && lastReport_->outcome != TransactionOutcome::RefusedPreflight) {
            hasPreview_ = false;
        }
    }
}

void MenuWindow::DrawTopStatus() {
    ImGui::Text("Spoof");
    ImGui::SameLine();
    ImGui::TextDisabled("Windows hardware identifier manager (user-mode, standalone window)");

    ImGui::Text("Host %s", host_.computerName.c_str());
    ImGui::SameLine();
    ImGui::TextDisabled("|");
    ImGui::SameLine();
    ImGui::Text("Win %lu.%lu.%lu.%s", static_cast<unsigned long>(host_.osMajor),
                static_cast<unsigned long>(host_.osMinor), static_cast<unsigned long>(host_.osBuild),
                host_.osUbr ? std::to_string(*host_.osUbr).c_str() : "unset");
    ImGui::SameLine();
    Badge(host_.elevated ? "ELEVATED" : "NOT ELEVATED",
          host_.elevated ? ImVec4(0.3f, 0.9f, 0.45f, 1.f) : ImVec4(1.f, 0.3f, 0.3f, 1.f));
    ImGui::SameLine();
    Badge(host_.uefiMode ? "UEFI" : "LEGACY/UNKNOWN", ImVec4(0.55f, 0.80f, 1.0f, 1.0f));
    ImGui::SameLine();
    Badge(host_.secureBootKnown ? (host_.secureBootEnabled ? "SECURE BOOT ON" : "SECURE BOOT OFF") : "SECURE BOOT ?",
          host_.secureBootEnabled ? ImVec4(1.0f, 0.75f, 0.3f, 1.0f) : ImVec4(0.7f, 0.7f, 0.7f, 1.0f));
    if (host_.domainJoined) {
        ImGui::SameLine();
        Badge(("DOMAIN: " + host_.domainName), ImVec4(1.0f, 0.55f, 0.35f, 1.0f));
    }

    if (nameState_.renamePendingReboot ||
        (lastReport_ && lastReport_->rebootRequired)) {
        if (!confirmRebootBannerDismissed_) {
            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.38f, 0.26f, 0.06f, 1.0f));
            if (ImGui::BeginChild("##reboot_banner", ImVec2(0, 52), true)) {
                ImGui::TextColored(ImVec4(1.0f, 0.82f, 0.30f, 1.0f), "REBOOT REQUIRED");
                ImGui::SameLine();
                if (nameState_.renamePendingReboot) {
                    ImGui::TextWrapped("Computer rename pending: active '%s' -> pending '%s'. Restart Windows to apply.",
                                       nameState_.activeName.c_str(), nameState_.pendingName.c_str());
                } else {
                    ImGui::Text("A computer name change requires a Windows restart to take effect.");
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Copy reboot cmd")) {
                    ImGui::SetClipboardText("shutdown /r /t 0");
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Dismiss")) {
                    confirmRebootBannerDismissed_ = true;
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
        }
    }

    bool hasInterrupted = false;
    for (const auto& s : restorePoints_) {
        if (IsInFlightManifest(s.state) || s.state == ManifestState::PartialRollback ||
            s.state == ManifestState::RestorePartialFailure || !s.integrityOk) {
            hasInterrupted = true;
        }
    }
    if (hasInterrupted) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.38f, 0.08f, 0.08f, 1.0f));
        if (ImGui::BeginChild("##recovery_banner", ImVec2(0, 58), true)) {
            ImGui::TextColored(ImVec4(1.0f, 0.40f, 0.40f, 1.0f),
                               "INTERRUPTED OR PARTIAL TRANSACTION DETECTED");
            ImGui::SameLine();
            ImGui::Text("New applies are blocked until recovery completes.");
            ImGui::SameLine();
            ImGui::BeginDisabled(busy_.load());
            if (ImGui::Button("Recover now...")) {
                confirmAction_ = PendingConfirm::Recover;
                ImGui::OpenPopup("Confirm Action");
            }
            ImGui::EndDisabled();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }
    ImGui::Separator();
}

void MenuWindow::DrawLeftSidebar(float width) {
    if (!ImGui::BeginChild("##sidebar", ImVec2(width, 0), true)) {
        ImGui::EndChild();
        return;
    }
    const bool busy = busy_.load();
    ImGui::BeginDisabled(busy);

    ImGui::TextUnformatted("PROFILE");
    ImGui::Separator();
    std::vector<std::string> profileLabels;
    profileLabels.reserve(profiles_.size());
    for (const auto& p : profiles_) {
        profileLabels.push_back(win::WideToUtf8(
            std::filesystem::path(win::Utf8ToWide(p).value_or(std::wstring{})).filename().wstring()));
    }
    const char* currentLabel = profileLabels.empty() ? "<no profiles>" : profileLabels[static_cast<size_t>(selectedProfileIndex_)].c_str();
    if (ImGui::BeginCombo("##profile_combo", currentLabel)) {
        for (size_t i = 0; i < profileLabels.size(); ++i) {
            const bool sel = static_cast<int>(i) == selectedProfileIndex_;
            if (ImGui::Selectable(profileLabels[i].c_str(), sel)) {
                selectedProfileIndex_ = static_cast<int>(i);
                customProfilePath_[0] = '\0';
                LoadSelectedProfileForEdit();
            }
            if (sel) ImGui::SetItemDefaultFocus();
        }
        ImGui::EndCombo();
    }
    ImGui::InputTextWithHint("##custom_path", "or custom .json path", customProfilePath_, sizeof(customProfilePath_));
    if (ImGui::Button("Load path")) {
        LoadSelectedProfileForEdit();
    }
    ImGui::SameLine();
    if (ImGui::Button("Reload")) {
        ReloadConfiguration();
        RefreshMachineAndStore();
        LoadSelectedProfileForEdit();
    }

    if (loadedProfile_) {
        ImGui::TextWrapped("%s", loadedProfile_->description.c_str());
        ImGui::TextDisabled("SHA-256: %.16s...", loadedProfile_->sha256.c_str());
    }
    for (const auto& e : profileLoadErrors_) {
        ImGui::TextColored(ImVec4(1.0f, 0.55f, 0.45f, 1.0f), "%s", e.c_str());
    }

    ImGui::Spacing();
    ImGui::Checkbox("Allow stacked apply", &allowStacked_);
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Off by default: prevents applying a second profile before restoring the first.");
    }
    if (host_.domainJoined) {
        ImGui::Checkbox("Allow AD-domain rename", &allowDomainRename_);
    }

    ImGui::Spacing();
    // ================= ACTION 1: APPLY PROFILE =================
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.08f, 0.16f, 0.26f, 1.0f));
    if (ImGui::BeginChild("##apply_box", ImVec2(0, 132), true)) {
        ImGui::TextColored(ImVec4(0.45f, 0.75f, 1.0f, 1.0f), "ACTION 1: APPLY PROFILE");
        ImGui::TextWrapped("Backs up originals to %%ProgramData%%\\Spoof\\RestorePoints, then mutates enabled user-mode identifiers atomically.");
        ImGui::BeginDisabled(!loadedProfile_);
        if (ImGui::Button("Preview plan", ImVec2((width - 34) * 0.48f, 0))) {
            StartPreview();
        }
        ImGui::SameLine();
        ImGui::BeginDisabled(!hasPreview_ || !preview_.ok);
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.14f, 0.36f, 0.62f, 1.0f));
        if (ImGui::Button("Apply profile...", ImVec2(-1, 0))) {
            confirmAction_ = PendingConfirm::Apply;
            ImGui::OpenPopup("Confirm Action");
        }
        ImGui::PopStyleColor();
        ImGui::EndDisabled();
        ImGui::EndDisabled();
        if (!hasPreview_) {
            ImGui::TextDisabled("Run Preview plan first.");
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();

    ImGui::Spacing();
    // ================= ACTION 2: RESTORE =================
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.24f, 0.13f, 0.07f, 1.0f));
    if (ImGui::BeginChild("##restore_box", ImVec2(0, 0), true)) {
        ImGui::TextColored(ImVec4(1.0f, 0.72f, 0.35f, 1.0f), "ACTION 2: RESTORE ORIGINALS");
        ImGui::TextWrapped("Reverts a selected restore point in reverse order, verifying each original value.");

        std::vector<std::string> rpLabels;
        rpLabels.reserve(restorePoints_.size());
        for (const auto& s : restorePoints_) {
            std::string label = s.restorePointId;
            label += s.integrityOk ? (" [" + std::string(ToString(s.state)) + "]") : " [CORRUPT]";
            rpLabels.push_back(std::move(label));
        }
        const char* rpCurrent = (selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(rpLabels.size()))
            ? rpLabels[static_cast<size_t>(selectedRestoreIndex_)].c_str()
            : "<no restore points>";
        if (ImGui::BeginCombo("##rp_combo", rpCurrent)) {
            for (size_t i = 0; i < rpLabels.size(); ++i) {
                const bool sel = static_cast<int>(i) == selectedRestoreIndex_;
                if (ImGui::Selectable(rpLabels[i].c_str(), sel)) {
                    selectedRestoreIndex_ = static_cast<int>(i);
                }
                if (sel) ImGui::SetItemDefaultFocus();
            }
            ImGui::EndCombo();
        }
        if (selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(restorePoints_.size())) {
            const auto& s = restorePoints_[static_cast<size_t>(selectedRestoreIndex_)];
            ImGui::Text("Profile: %s", s.profileName.c_str());
            ImGui::Text("Created: %s", s.createdUtc.c_str());
            ImGui::Text("State  :");
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(1.0f, 0.8f, 0.4f, 1.0f), "%.*s",
                               static_cast<int>(ToString(s.state).size()), ToString(s.state).data());
            ImGui::Text("Integrity: %s", s.integrityOk ? "SHA-256 OK" : "FAILED");
        }
        bool canRestore = false;
        if (selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(restorePoints_.size())) {
            const auto& s = restorePoints_[static_cast<size_t>(selectedRestoreIndex_)];
            canRestore = s.integrityOk && s.state != ManifestState::RolledBack && s.state != ManifestState::Restored;
        }
        ImGui::BeginDisabled(!canRestore);
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.55f, 0.28f, 0.08f, 1.0f));
        if (ImGui::Button("Restore originals...", ImVec2(-1, 28))) {
            confirmAction_ = PendingConfirm::Restore;
            ImGui::OpenPopup("Confirm Action");
        }
        ImGui::PopStyleColor();
        ImGui::EndDisabled();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();

    ImGui::EndDisabled(); // busy
    ImGui::EndChild();
}

void MenuWindow::DrawPlanAndLogTab() {
    if (hasPreview_) {
        if (!preview_.ok) {
            ImGui::TextColored(ImVec4(1.0f, 0.4f, 0.4f, 1.0f), "PREFLIGHT REFUSED");
            for (const auto& e : preview_.errors) ImGui::BulletText("%s", e.c_str());
        } else {
            ImGui::TextColored(ImVec4(0.4f, 0.9f, 0.5f, 1.0f), "PREFLIGHT OK");
            ImGui::SameLine();
            ImGui::TextDisabled("Preview generated fresh random values; Apply materializes its own pinned plan.");
        }
        for (const auto& w : preview_.warnings) {
            ImGui::TextColored(ImVec4(0.95f, 0.82f, 0.4f, 1.0f), "WARN: %s", w.c_str());
        }
        if (preview_.plan &&
            ImGui::BeginTable("##plan_table", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                              ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0, 270))) {
            ImGui::TableSetupColumn("Step", ImGuiTableColumnFlags_WidthFixed, 190);
            ImGui::TableSetupColumn("Support", ImGuiTableColumnFlags_WidthFixed, 185);
            ImGui::TableSetupColumn("Original", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("Planned", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("Detail", ImGuiTableColumnFlags_WidthStretch, 1.4f);
            ImGui::TableHeadersRow();
            for (const auto& s : preview_.plan->steps) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(s.stepId.c_str());
                if (s.requiresReboot) {
                    ImGui::SameLine();
                    ImGui::TextColored(ImVec4(1.f, 0.75f, 0.3f, 1.f), "[reboot]");
                }
                ImGui::TableSetColumnIndex(1);
                ImGui::TextColored(SupportColor(s.support), "%.*s",
                                   static_cast<int>(ToString(s.support).size()), ToString(s.support).data());
                ImGui::TableSetColumnIndex(2);
                ImGui::TextWrapped("%s", s.displayOriginal.c_str());
                ImGui::TableSetColumnIndex(3);
                ImGui::TextWrapped("%s", s.displayPlanned.c_str());
                ImGui::TableSetColumnIndex(4);
                ImGui::TextWrapped("%s", s.detail.c_str());
            }
            ImGui::EndTable();
        }
    }

    if (lastReport_) {
        const auto col = OutcomeColor(lastReport_->outcome);
        ImGui::Spacing();
        ImGui::TextColored(col, "OUTCOME: %.*s", static_cast<int>(ToString(lastReport_->outcome).size()),
                           ToString(lastReport_->outcome).data());
        ImGui::TextWrapped("%s", lastReport_->summary.c_str());
        if (!lastReport_->restorePointDir.empty()) {
            ImGui::Text("Backup: %s", lastReport_->restorePointDir.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy path")) ImGui::SetClipboardText(lastReport_->restorePointDir.c_str());
        }
    }

    ImGui::Separator();
    if (busy_.load()) {
        ImGui::TextColored(ImVec4(0.5f, 0.8f, 1.0f, 1.0f), "WORKING: %s", statusLine_.c_str());
    } else {
        ImGui::TextDisabled("%s", statusLine_.c_str());
    }

    static const std::vector<StepLog> kNoSteps;
    const auto* steps = !liveSteps_.empty() ? &liveSteps_ : (lastReport_ ? &lastReport_->steps : &kNoSteps);
    if (ImGui::BeginChild("##step_log", ImVec2(0, 0), true)) {
        for (const auto& s : *steps) {
            ImVec4 col = ImVec4(0.8f, 0.8f, 0.8f, 1.0f);
            if (s.phase == StepPhase::Verified || s.phase == StepPhase::Restored || s.phase == StepPhase::RolledBack)
                col = ImVec4(0.4f, 0.9f, 0.5f, 1.0f);
            else if (s.phase == StepPhase::Failed || s.phase == StepPhase::RollbackFailed || s.phase == StepPhase::RestoreFailed)
                col = ImVec4(1.0f, 0.4f, 0.4f, 1.0f);
            else if (s.phase == StepPhase::SkippedUnsupported)
                col = ImVec4(0.95f, 0.75f, 0.4f, 1.0f);
            ImGui::TextColored(col, "[%.*s]", static_cast<int>(ToString(s.phase).size()), ToString(s.phase).data());
            ImGui::SameLine();
            ImGui::TextUnformatted(s.stepId.c_str());
            if (!s.message.empty()) {
                ImGui::Indent();
                ImGui::TextWrapped("%s", s.message.c_str());
                ImGui::Unindent();
            }
        }
        if (busy_.load()) {
            ImGui::SetScrollHereY(1.0f);
        }
    }
    ImGui::EndChild();
}

void MenuWindow::DrawMachineTab() {
    ImGui::BeginDisabled(busy_.load());
    if (ImGui::Button("Refresh machine inspection")) {
        RefreshMachineAndStore();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Export full inspection JSON...")) {
        if (machine_) {
            rawJsonText_ = win::SerializeFullInspectionJson(*machine_, config_.catalog, config_.resolver,
                                                            config_.resolverHostNotes);
            showRawJsonModal_ = true;
            ImGui::OpenPopup("Inspection JSON");
        }
    }

    if (!machine_) return;
    if (ImGui::CollapsingHeader("Registry identities", ImGuiTreeNodeFlags_DefaultOpen)) {
        for (const auto& [cat, snap] : machine_->registryValues) {
            const std::string desc = DescribeRegistrySnapshot(snap);
            ImGui::BulletText("%s", cat.c_str());
            ImGui::SameLine();
            ImGui::TextUnformatted(desc.c_str());
        }
    }
    if (ImGui::CollapsingHeader("Volumes", ImGuiTreeNodeFlags_DefaultOpen)) {
        for (const auto& v : machine_->volumes) {
            const std::string name = v.snapshot.rootPath.empty() ? v.snapshot.volumeGuidPath : v.snapshot.rootPath;
            ImGui::TextColored(SupportColor(v.support), "[%.*s]",
                               static_cast<int>(ToString(v.support).size()), ToString(v.support).data());
            ImGui::SameLine();
            ImGui::Text("%s (%s) %s", name.c_str(), v.snapshot.fileSystem.c_str(),
                        FormatVolumeSerial32(v.snapshot.serial32).c_str());
            if (!v.blockReason.empty()) {
                ImGui::SameLine();
                ImGui::TextDisabled("- %s", v.blockReason.c_str());
            }
        }
    }
    if (ImGui::CollapsingHeader("Network adapters", ImGuiTreeNodeFlags_DefaultOpen)) {
        for (const auto& a : machine_->adapters) {
            ImGui::Text("%s - %s", FormatMacColon(a.activeMac).c_str(), a.driverDesc.c_str());
            ImGui::SameLine();
            ImGui::TextDisabled("(%s, override=%s)", a.looksPhysical ? "physical?" : "virtual/other",
                                a.configuredOverride ? FormatMacColon(*a.configuredOverride).c_str() : "none");
        }
    }
    if (ImGui::CollapsingHeader("Inspection-only groups")) {
        for (const auto& [cat, backup] : machine_->opaqueGroups) {
            const auto* ce = config_.catalog.Find(cat);
            const auto sup = ce ? ce->defaultSupport : SupportStatus::Unverified;
            ImGui::TextColored(SupportColor(sup), "[%.*s]",
                               static_cast<int>(ToString(sup).size()), ToString(sup).data());
            ImGui::SameLine();
            if (ImGui::TreeNode((void*)static_cast<uintptr_t>(cat), "%s (%zu B summary)",
                                std::string(ToString(cat)).c_str(), backup.summaryJson.size())) {
                ImGui::TextWrapped("%s", backup.summaryJson.c_str());
                ImGui::TreePop();
            }
        }
    }
}

void MenuWindow::DrawSupportTab() {
    ImGui::TextWrapped("Support statuses come from config/identifier_catalog.json. Kernel-only or volatile/UEFI/TPM "
                       "identifiers are inspected and backed up, NEVER silently patched from user mode.");
    ImGui::Separator();
    if (ImGui::BeginTabBar("##support_subtabs")) {
        if (ImGui::BeginTabItem("Identifier matrix")) {
            if (ImGui::BeginChild("##matrix_scroll")) {
                for (const auto& e : config_.catalog.entries) {
                    ImGui::TextColored(SupportColor(e.defaultSupport), "[%.*s]",
                                       static_cast<int>(ToString(e.defaultSupport).size()), ToString(e.defaultSupport).data());
                    ImGui::SameLine();
                    const std::string header = std::string(ToString(e.category)) + " - " + e.displayName;
                    if (ImGui::TreeNode(static_cast<const void*>(&e), "%s", header.c_str())) {
                        ImGui::BulletText("Verification: %s", e.verificationStatus.c_str());
                        ImGui::BulletText("Read: %s", e.readPath.c_str());
                        ImGui::BulletText("Write: %s", e.writePath.c_str());
                        ImGui::TextWrapped("Notes: %s", e.notes.c_str());
                        ImGui::TextWrapped("Manual verification recipe: %s", e.manualVerificationRecipe.c_str());
                        for (const auto& id : e.readSourceIds) {
                            if (const auto* src = config_.catalog.FindSource(id)) {
                                ImGui::BulletText("%s (%s, %s): %s", src->id.c_str(), src->author.c_str(),
                                                  src->date.c_str(), src->title.c_str());
                                ImGui::SameLine();
                                ImGui::PushID(src->id.c_str());
                                if (ImGui::SmallButton("Copy URL")) ImGui::SetClipboardText(src->url.c_str());
                                ImGui::PopID();
                            }
                        }
                        ImGui::TreePop();
                    }
                }
            }
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Platform resolver")) {
            ImGui::TextWrapped("Build-scoped offsets live in config/platform_resolver.json. 'unset' is distinct from 0. "
                               "Any set RVA is checked against OS build and on-disk image size before use.");
            for (const auto& [key, v] : config_.resolver.config.values) {
                ImGui::BulletText("%s", key.c_str());
                ImGui::SameLine();
                if (v.value) {
                    ImGui::Text("= 0x%llx (%.*s, build %lu)", static_cast<unsigned long long>(*v.value),
                                static_cast<int>(ToString(v.kind).size()), ToString(v.kind).data(),
                                static_cast<unsigned long>(v.measuredOnBuild));
                } else {
                    ImGui::TextColored(ImVec4(1.0f, 0.7f, 0.35f, 1.0f), "= UNSET (kind=%.*s)",
                                       static_cast<int>(ToString(v.kind).size()), ToString(v.kind).data());
                }
                ImGui::TextDisabled("  %s [%s]", v.note.c_str(), v.sourceId.c_str());
            }
            for (const auto& note : config_.resolverHostNotes) {
                ImGui::TextColored(ImVec4(0.95f, 0.8f, 0.4f, 1.0f), "%s", note.c_str());
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
}

void MenuWindow::DrawConfirmModal() {
    if (ImGui::BeginPopupModal("Confirm Action", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        if (confirmAction_ == PendingConfirm::Apply) {
            ImGui::TextColored(ImVec4(0.45f, 0.75f, 1.0f, 1.0f), "Confirm APPLY PROFILE");
            ImGui::Separator();
            ImGui::BulletText("Originals are durably backed up + SHA-256 hashed BEFORE any change.");
            ImGui::BulletText("Matched network adapters will briefly disconnect while restarting.");
            ImGui::BulletText("Matched non-system volumes will be locked, dismounted, and remounted.");
            ImGui::BulletText("Any step failure triggers automatic reverse-order verified rollback.");
            ImGui::BulletText("Computer rename (if enabled) takes effect only after reboot.");
        } else if (confirmAction_ == PendingConfirm::Restore) {
            ImGui::TextColored(ImVec4(1.0f, 0.72f, 0.35f, 1.0f), "Confirm RESTORE ORIGINALS");
            ImGui::Separator();
            if (selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(restorePoints_.size())) {
                ImGui::Text("Restore point: %s", restorePoints_[static_cast<size_t>(selectedRestoreIndex_)].restorePointId.c_str());
            }
            ImGui::BulletText("Reverts every mutated step in reverse order and verifies readback.");
            ImGui::BulletText("Network adapters may briefly disconnect; volumes may remount.");
        } else {
            ImGui::TextColored(ImVec4(1.0f, 0.5f, 0.4f, 1.0f), "Confirm CRASH RECOVERY");
            ImGui::Separator();
            ImGui::BulletText("Replays the write-ahead journal and reverts any interrupted mutations.");
        }
        ImGui::Spacing();
        if (ImGui::Button("Confirm", ImVec2(160, 0))) {
            const auto action = confirmAction_;
            confirmAction_ = PendingConfirm::None;
            ImGui::CloseCurrentPopup();
            StartConfirmedAction(action);
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(160, 0))) {
            confirmAction_ = PendingConfirm::None;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    if (ImGui::BeginPopupModal("Inspection JSON", &showRawJsonModal_, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("Full inspection snapshot (%zu bytes)", rawJsonText_.size());
        if (ImGui::Button("Copy JSON to clipboard")) ImGui::SetClipboardText(rawJsonText_.c_str());
        ImGui::SameLine();
        if (ImGui::Button("Close")) {
            showRawJsonModal_ = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::InputTextMultiline("##json_view", rawJsonText_.data(), rawJsonText_.size() + 1,
                                  ImVec2(820, 520), ImGuiInputTextFlags_ReadOnly);
        ImGui::EndPopup();
    }
}

void MenuWindow::RenderFrame() {
    PumpWorkerResults();

    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
    if (ImGui::Begin("SpoofMain", nullptr,
                     ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                     ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoBringToFrontOnFocus)) {
        {
            std::scoped_lock lock(mutex_);
            DrawTopStatus();
            if (!config_.ok) {
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.35f, 0.35f, 1.0f));
                ImGui::TextWrapped("Configuration load failed (%s):", win::WideToUtf8(config_.configDir.wstring()).c_str());
                for (const auto& e : config_.catalog.errors) ImGui::BulletText("catalog: %s", e.c_str());
                for (const auto& e : config_.resolver.errors) ImGui::BulletText("resolver: %s", e.c_str());
                ImGui::PopStyleColor();
            }
            const float sidebarWidth = 355.0f * ImGui::GetIO().FontGlobalScale;
            DrawLeftSidebar(sidebarWidth);
            ImGui::SameLine();
            if (ImGui::BeginChild("##main_panel", ImVec2(0, 0), true)) {
                if (ImGui::BeginTabBar("##main_tabs")) {
                    if (ImGui::BeginTabItem("Plan & Execution")) {
                        activeTab_ = 0;
                        DrawPlanAndLogTab();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("Current machine")) {
                        activeTab_ = 1;
                        DrawMachineTab();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("Support & provenance")) {
                        activeTab_ = 2;
                        DrawSupportTab();
                        ImGui::EndTabItem();
                    }
                    ImGui::EndTabBar();
                }
            }
            ImGui::EndChild();
            DrawConfirmModal();
        }
    }
    ImGui::End();
    ImGui::PopStyleVar(2);

    ImGui::Render();
    constexpr float kClear[4] = {0.055f, 0.060f, 0.075f, 1.0f};
    auto* ctx = d3d_->DeviceContext();
    ID3D11RenderTargetView* rtvs[1] = {d3d_->RenderTarget()};
    ctx->OMSetRenderTargets(1, rtvs, nullptr);
    ctx->ClearRenderTargetView(d3d_->RenderTarget(), kClear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
}

void MenuWindow::Shutdown() {
    if (worker_.joinable()) {
        worker_.join();
    }
    SetWindowCloseBlocked(false);
    if (imguiInitialized_) {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
        imguiInitialized_ = false;
    }
}

MenuWindow::~MenuWindow() {
    Shutdown();
}

} // namespace spoof::ui
