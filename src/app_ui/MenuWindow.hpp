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

namespace spoof::ui {

enum class PendingConfirm {
    None,
    Apply,
    Restore,
    Recover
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

    void DrawTopStatus();
    void DrawLeftSidebar(float width);
    void DrawPlanAndLogTab();
    void DrawMachineTab();
    void DrawSupportTab();
    void DrawConfirmModal();
    void PumpWorkerResults();
    void LoadSelectedProfileForEdit();

    D3D11Context* d3d_ = nullptr;
    bool imguiInitialized_ = false;
    std::filesystem::path configOverride_;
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
    bool allowStacked_ = false;
    bool allowDomainRename_ = false;

    std::optional<Profile> loadedProfile_;
    std::vector<std::string> profileLoadErrors_;
    win::PreflightResult preview_;
    bool hasPreview_ = false;

    std::vector<StepLog> liveSteps_;
    std::optional<TransactionReport> lastReport_;
    std::string statusLine_;
    int activeTab_ = 0;
    bool confirmRebootBannerDismissed_ = false;
    bool showRawJsonModal_ = false;
    std::string rawJsonText_;

    PendingConfirm confirmAction_ = PendingConfirm::None;
    std::atomic<bool> busy_{false};
    std::atomic<int> completedJobKind_{0}; // 0=none, 1=preview, 2=transaction, 3=refresh
    std::thread worker_;
};

} // namespace spoof::ui
