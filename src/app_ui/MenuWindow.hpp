#pragma once

#include "D3D11Context.hpp"

#include "../win/AppConfig.hpp"
#include "../win/FileJournal.hpp"
#include "../win/Inspectors.hpp"
#include "../win/Mutators.hpp"
#include "../win/TransactionEngine.hpp"
#include "spoof/Profile.hpp"

#include <atomic>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

struct ImFont;

namespace spoof::ui {

enum class PendingConfirm {
    None,
    Apply,
    Restore,
    Recover,
    Reboot
};

class MenuWindow {
public:
    MenuWindow() = default;
    ~MenuWindow();

    MenuWindow(const MenuWindow&) = delete;
    MenuWindow& operator=(const MenuWindow&) = delete;

    bool Initialize(D3D11Context& d3d, const std::filesystem::path& configDirOverride, win::WinError& err);
    void RenderFrame();
    void Shutdown();
    bool Busy() const { return busy_.load(); }

private:
    void ReloadConfiguration();
    void RefreshMachineAndStore();
    void StartPreview();
    void StartConfirmedAction(PendingConfirm action);
    void ExportReportJson();
    void ExecuteReboot();

    bool HasInterruptedStore() const;
    bool HasRestorableBackup() const;
    bool NeedsReboot() const;
    void SelectNewestRestorableBackup();

    void DrawHeaderAndActions();
    void DrawLogPanel();
    void DrawCurrentIdsPanel();
    void DrawSupportPanel();
    void DrawConfirmModal();
    void PumpWorkerResults();
    void LoadSelectedProfileForEdit();
    void LoadFonts();

    D3D11Context* d3d_ = nullptr;
    ImFont* fontBold_ = nullptr;
    bool imguiInitialized_ = false;
    std::filesystem::path configOverride_;
    std::filesystem::path storeRoot_;
    std::string iniPathStorage_;

    std::mutex mutex_;
    win::RuntimeConfig config_;
    win::HostPlatformInfo host_;
    win::ComputerNameState nameState_;
    std::vector<win::RestorePointSummary> restorePoints_;
    std::optional<win::FullInspection> machine_;
    std::vector<std::string> profiles_;
    int selectedProfileIndex_ = 0;
    int selectedRestoreIndex_ = -1;
    char customProfilePath_[512]{};
    bool showAdvanced_ = false;
    bool allowStacked_ = false;
    bool allowDomainRename_ = false;

    std::optional<Profile> loadedProfile_;
    std::vector<std::string> profileLoadErrors_;
    win::PreflightResult preview_;
    bool hasPreview_ = false;

    std::vector<StepLog> liveSteps_;
    std::optional<TransactionReport> lastReport_;
    std::string statusLine_;
    std::string storeError_;
    int activeTab_ = 0; // 0 = log/plan, 1 = current IDs, 2 = support
    bool confirmRebootBannerDismissed_ = false;
    bool showRawJsonModal_ = false;
    bool showPreflightErrorsModal_ = false;
    std::string rawJsonText_;

    PendingConfirm confirmAction_ = PendingConfirm::None;
    std::atomic<bool> busy_{false};
    std::atomic<int> completedJobKind_{0}; // 0=none, 1=preview, 2=transaction
    std::thread worker_;
};

} // namespace spoof::ui
