#include "MenuWindow.hpp"

#include "imgui.h"
#include "backends/imgui_impl_dx11.h"
#include "backends/imgui_impl_win32.h"

#include <shellapi.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace spoof::ui {

void SetWindowCloseBlocked(bool blocked);

namespace {

constexpr ImVec4 kGreen{0.32f, 0.88f, 0.48f, 1.0f};
constexpr ImVec4 kBlue{0.40f, 0.72f, 1.00f, 1.0f};
constexpr ImVec4 kAmber{1.00f, 0.76f, 0.30f, 1.0f};
constexpr ImVec4 kRed{1.00f, 0.40f, 0.38f, 1.0f};
constexpr ImVec4 kMuted{0.62f, 0.66f, 0.72f, 1.0f};
constexpr ImVec4 kPurple{0.74f, 0.60f, 1.00f, 1.0f};

ImVec4 SupportColor(SupportStatus s) {
    switch (s) {
    case SupportStatus::Supported: return kGreen;
    case SupportStatus::SupportedRequiresReboot: return kAmber;
    case SupportStatus::SupportedSessionOnly: return kBlue;
    case SupportStatus::Unverified: return ImVec4(0.95f, 0.85f, 0.35f, 1.0f);
    case SupportStatus::RequiresKernelDriver: return kPurple;
    case SupportStatus::NotSupportedOnPlatform: return ImVec4(0.80f, 0.56f, 0.56f, 1.0f);
    case SupportStatus::BlockedOnlineSystemVolume: return kMuted;
    case SupportStatus::NotPresentOnMachine: return kMuted;
    }
    return kMuted;
}

const char* SupportLabelRu(SupportStatus s) {
    switch (s) {
    case SupportStatus::Supported: return "изменится";
    case SupportStatus::SupportedRequiresReboot: return "после перезагрузки";
    case SupportStatus::SupportedSessionOnly: return "до перезагрузки";
    case SupportStatus::Unverified: return "проверится драйвером";
    case SupportStatus::RequiresKernelDriver: return "только чтение (нужен драйвер)";
    case SupportStatus::NotSupportedOnPlatform: return "не изменяется";
    case SupportStatus::BlockedOnlineSystemVolume: return "системный том (пропуск)";
    case SupportStatus::NotPresentOnMachine: return "отсутствует";
    }
    return "неизвестно";
}

std::string OutcomeTitleRu(TransactionOutcome o) {
    switch (o) {
    case TransactionOutcome::Success: return "Успешно применено";
    case TransactionOutcome::SuccessPendingReboot: return "Применено — нужна перезагрузка";
    case TransactionOutcome::Restored: return "Оригиналы восстановлены";
    case TransactionOutcome::RestoredPendingReboot: return "Восстановлено — нужна перезагрузка";
    case TransactionOutcome::RecoveredAfterCrash: return "Прерванная операция восстановлена";
    case TransactionOutcome::NothingToRestore: return "Нечего восстанавливать";
    case TransactionOutcome::FailedCleanRollback: return "Ошибка — всё чисто откачено назад";
    case TransactionOutcome::FailedPartialRollback: return "Ошибка — частичный откат (нужно восстановление)";
    case TransactionOutcome::RecoveryPartialFailure: return "Восстановление после сбоя завершилось частично";
    case TransactionOutcome::RestorePartialFailure: return "Возврат оригиналов завершился частично";
    case TransactionOutcome::RefusedPreflight: return "Отказано на проверке (ничего не изменено)";
    }
    return "Результат";
}

ImVec4 OutcomeColor(TransactionOutcome o) {
    switch (o) {
    case TransactionOutcome::Success:
    case TransactionOutcome::Restored:
    case TransactionOutcome::RecoveredAfterCrash:
    case TransactionOutcome::NothingToRestore:
        return kGreen;
    case TransactionOutcome::SuccessPendingReboot:
    case TransactionOutcome::RestoredPendingReboot:
        return kAmber;
    case TransactionOutcome::FailedCleanRollback:
        return ImVec4(1.00f, 0.62f, 0.35f, 1.0f);
    case TransactionOutcome::FailedPartialRollback:
    case TransactionOutcome::RestorePartialFailure:
    case TransactionOutcome::RecoveryPartialFailure:
    case TransactionOutcome::RefusedPreflight:
        return kRed;
    }
    return kRed;
}

std::string ProfileDisplayName(const std::string& fullPath) {
    const auto wide = win::Utf8ToWide(fullPath).value_or(std::wstring{});
    const std::string file = win::WideToUtf8(std::filesystem::path(wide).stem().wstring());
    if (file == "privacy_standard") return "Стандартный (реестр + MAC + диски)";
    if (file == "qa_launcher_full") return "Полный QA (всё user-mode + имя ПК)";
    return file.empty() ? fullPath : file;
}

std::string RegistryValueShort(const RegistrySnapshot& snap) {
    if (!snap.keyExisted || !snap.existed) return "<нет>";
    return DescribeRegistrySnapshot(snap);
}

std::string BlockReasonRu(std::string_view detail) {
    if (detail.empty()) return {};
    if (detail.find("BitLocker / device encryption") != std::string_view::npos) {
        return "BitLocker / шифрование активно, приостановлено или идёт конвертация — VBR не трогаем";
    }
    if (detail.find("volume not listed by Win32_EncryptableVolume") != std::string_view::npos) {
        std::string topo;
        if (const auto lb = detail.rfind('['); lb != std::string_view::npos) {
            topo = " " + std::string(detail.substr(lb));
        }
        if (detail.find("FileBackedVirtual") != std::string_view::npos ||
            detail.find("Virtual(VHD)") != std::string_view::npos) {
            return "Виртуальный диск VHD/VHDX — сырой VBR не трогаем." + topo;
        }
        if (detail.find("non-HarddiskVolume-device") != std::string_view::npos) {
            return "Устройство не HarddiskVolume (сторонний драйвер / виртуальный том) — VBR пропущен." + topo;
        }
        if (detail.find("multi-disk") != std::string_view::npos) {
            return "Составной том на нескольких дисках — сырой VBR не трогаем." + topo;
        }
        if (detail.find("no-disk-extents") != std::string_view::npos) {
            return "Нет прямого disk extent (пул / динамический том / фильтр) — VBR пропущен." + topo;
        }
        return "Обычный вид тома, но WMI BitLocker его не вернул — осторожный пропуск VBR." + topo;
    }
    if (detail.find("BitLocker protection state unknown") != std::string_view::npos) {
        return "Статус BitLocker не прочитан (fvevol / WMI) — безопасный пропуск VBR";
    }
    if (detail.find("system/boot/ESP volume") != std::string_view::npos) {
        return "Системный / загрузочный том онлайн не блокируется";
    }
    if (detail.find("paging file") != std::string_view::npos) {
        return "На томе лежит файл подкачки — онлайн не блокируется";
    }
    if (detail.find("unrecognised or unreadable") != std::string_view::npos) {
        return "VBR не прочитан или ФС не NTFS/FAT/exFAT (RAW/ReFS)";
    }
    if (detail.find("no adapter matched") != std::string_view::npos) {
        return "Фильтр не нашёл Ethernet/Wi-Fi с ключом NET Class (см. «Текущие ID» / отчёт JSON)";
    }
    if (detail.find("no NET class driver key") != std::string_view::npos) {
        return "Не сопоставлен ключ драйвера NET Class / PNPDeviceID";
    }
    if (detail.find("AD domain-joined") != std::string_view::npos) {
        return "ПК в домене AD — локальная смена имени заблокирована";
    }
    if (detail.find("no mounted volume matched") != std::string_view::npos) {
        return "Подходящий несистемный том не найден";
    }
    if (detail.find("documented_driver_dependent") != std::string_view::npos ||
        detail.find("driver-dependent") != std::string_view::npos) {
        return "Зависит от драйвера NIC: перезапуск адаптера + сверка активного MAC";
    }
    if (detail.find("verification=documented") != std::string_view::npos) {
        return "Только чтение / бэкап: без драйвера ядра или прошивки user-mode не меняет";
    }
    if (detail.find("not_present_on_machine") != std::string_view::npos ||
        detail.find("key does not exist") != std::string_view::npos ||
        detail.find("absent") != std::string_view::npos) {
        return "Значение отсутствует на этом ПК";
    }
    return std::string(detail);
}

std::string PnpBusPrefix(const std::string& pnpId) {
    const auto pos = pnpId.find('\\');
    return pos == std::string::npos ? pnpId : pnpId.substr(0, pos);
}

size_t CountEnabledMutations(const Profile& p) {
    size_t n = 0;
    if (p.machineGuid.enabled) ++n;
    if (p.productId.enabled) ++n;
    if (p.hwProfileGuid.enabled) ++n;
    if (p.sqmMachineId.enabled) ++n;
    if (p.susClientId.enabled) ++n;
    if (p.computerName.enabled) ++n;
    for (const auto& v : p.volumes) if (v.enabled) ++n;
    for (const auto& m : p.macAddresses) if (m.enabled) ++n;
    for (const auto& c : p.customRegistry) if (c.enabled) ++n;
    return n;
}

bool IsRestorable(const win::RestorePointSummary& s) {
    return s.integrityOk && (s.state == ManifestState::Applied ||
                             s.state == ManifestState::RestorePartialFailure ||
                             s.state == ManifestState::PartialRollback);
}

std::string MakeJobStatus(const TransactionReport& r) {
    return OutcomeTitleRu(r.outcome) + ": " + r.summary;
}

void CopyButton(const char* id, const std::string& text) {
    ImGui::SameLine();
    ImGui::PushID(id);
    if (ImGui::SmallButton("Копировать")) {
        ImGui::SetClipboardText(text.c_str());
    }
    ImGui::PopID();
}

const char* TargetShortRu(CleanupTarget t) {
    switch (t) {
    case CleanupTarget::UserTemp: return "Temp";
    case CleanupTarget::WindowsTemp: return "WinTemp";
    case CleanupTarget::RecentJumpLists: return "Recent";
    case CleanupTarget::Prefetch: return "Prefetch";
    case CleanupTarget::ExplorerMru: return "MRU";
    case CleanupTarget::WerReports: return "WER";
    case CleanupTarget::RecycleBin: return "Корзина";
    }
    return "";
}

std::string CleanupShortSummaryRu(const CleanupSelection& sel) {
    if (!sel.Any()) return "категории не выбраны";
    std::string s;
    for (const auto t : AllCleanupTargets()) {
        if (!sel.Enabled(t)) continue;
        if (!s.empty()) s += " · ";
        s += TargetShortRu(t);
    }
    return s;
}

StepLog MakeCleanupItemLog(const CleanupItemResult& it) {
    StepLog lg;
    lg.stepId = "cleanup." + std::string(ToString(it.target));
    lg.category = "cleanup";
    lg.phase = (it.failed > 0 || !it.errors.empty()) ? StepPhase::Failed : StepPhase::Verified;
    std::string msg = std::string(CleanupTargetLabelRu(it.target)) + ": удалено " +
                      std::to_string(it.deletedFiles) + " (" + FormatBytesHuman(it.deletedBytes) + ")";
    if (it.skippedLocked > 0) msg += ", занято " + std::to_string(it.skippedLocked);
    if (it.skippedReparse > 0) msg += ", reparse пропущено " + std::to_string(it.skippedReparse);
    if (it.failed > 0) msg += ", ошибок " + std::to_string(it.failed);
    lg.message = std::move(msg);
    return lg;
}

} // namespace

void MenuWindow::LoadFonts() {
    ImGuiIO& io = ImGui::GetIO();
    ImFontGlyphRangesBuilder builder;
    builder.AddRanges(io.Fonts->GetGlyphRangesDefault());
    builder.AddRanges(io.Fonts->GetGlyphRangesCyrillic());
    // General punctuation (— – „ “ •), arrows (→ ←), box/shapes (■ ●), symbols (✓ ✗ ⚠)
    static constexpr ImWchar kExtra[] = {
        0x2000, 0x206F,
        0x2190, 0x21FF,
        0x2500, 0x25FF,
        0x2600, 0x26FF,
        0x2700, 0x27BF,
        0
    };
    builder.AddRanges(kExtra);
    ImVector<ImWchar> ranges;
    builder.BuildRanges(&ranges);

    wchar_t winDir[MAX_PATH]{};
    const UINT n = ::GetWindowsDirectoryW(winDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        const std::wstring base = std::wstring(winDir) + L"\\Fonts\\";
        for (const wchar_t* name : {L"segoeui.ttf", L"tahoma.ttf", L"arial.ttf"}) {
            const std::string p = win::WideToUtf8(base + name);
            if (io.Fonts->AddFontFromFileTTF(p.c_str(), 16.5f, nullptr, ranges.Data) != nullptr) {
                break;
            }
        }
        const std::string boldPath = win::WideToUtf8(base + L"segoeuib.ttf");
        fontBold_ = io.Fonts->AddFontFromFileTTF(boldPath.c_str(), 18.0f, nullptr, ranges.Data);
    }
    if (io.Fonts->Fonts.empty()) {
        io.Fonts->AddFontDefault();
    }
}

bool MenuWindow::Initialize(D3D11Context& d3d, const std::filesystem::path& configDirOverride, win::WinError& err) {
    d3d_ = &d3d;
    configOverride_ = configDirOverride;

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    // Keep imgui.ini in ProgramData rather than polluting whatever cwd launched the binary.
    if (auto root = win::FileJournal::ResolveRestorePointsRoot(err)) {
        storeRoot_ = *root;
        const auto iniFile = root->parent_path() / L"imgui.ini";
        iniPathStorage_ = win::WideToUtf8(iniFile.wstring());
        io.IniFilename = iniPathStorage_.c_str();
    } else {
        storeError_ = err.Describe();
        err.Clear();
        io.IniFilename = nullptr;
    }
    io.LogFilename = nullptr;

    LoadFonts();

    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 8.0f;
    style.ChildRounding = 6.0f;
    style.FrameRounding = 5.0f;
    style.PopupRounding = 8.0f;
    style.FramePadding = ImVec2(10.0f, 6.0f);
    style.ItemSpacing = ImVec2(8.0f, 8.0f);
    style.WindowPadding = ImVec2(16.0f, 14.0f);
    style.ScrollbarSize = 12.0f;
    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.065f, 0.072f, 0.090f, 1.0f);
    style.Colors[ImGuiCol_ChildBg] = ImVec4(0.088f, 0.098f, 0.122f, 1.0f);
    style.Colors[ImGuiCol_PopupBg] = ImVec4(0.10f, 0.11f, 0.14f, 0.98f);
    style.Colors[ImGuiCol_FrameBg] = ImVec4(0.13f, 0.145f, 0.18f, 1.0f);
    style.Colors[ImGuiCol_Header] = ImVec4(0.15f, 0.20f, 0.28f, 1.0f);
    style.Colors[ImGuiCol_HeaderHovered] = ImVec4(0.22f, 0.30f, 0.42f, 1.0f);
    style.Colors[ImGuiCol_Button] = ImVec4(0.16f, 0.21f, 0.29f, 1.0f);
    style.Colors[ImGuiCol_ButtonHovered] = ImVec4(0.24f, 0.33f, 0.46f, 1.0f);
    style.Colors[ImGuiCol_ButtonActive] = ImVec4(0.30f, 0.42f, 0.58f, 1.0f);
    style.Colors[ImGuiCol_Tab] = ImVec4(0.12f, 0.15f, 0.20f, 1.0f);
    style.Colors[ImGuiCol_TabSelected] = ImVec4(0.18f, 0.27f, 0.39f, 1.0f);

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

    cleanupDescs_ = win::TraceCleaner::DescribeTargets();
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

void MenuWindow::SelectNewestRestorableBackup() {
    selectedRestoreIndex_ = -1;
    for (size_t i = 0; i < restorePoints_.size(); ++i) {
        if (IsRestorable(restorePoints_[i])) {
            selectedRestoreIndex_ = static_cast<int>(i);
            return;
        }
    }
    if (!restorePoints_.empty()) {
        selectedRestoreIndex_ = 0;
    }
}

bool MenuWindow::HasRestorableBackup() const {
    for (const auto& s : restorePoints_) {
        if (IsRestorable(s)) return true;
    }
    return false;
}

const win::RestorePointSummary* MenuWindow::FirstIntegrityFailure() const {
    for (const auto& s : restorePoints_) {
        if (!s.integrityOk) return &s;
    }
    return nullptr;
}

bool MenuWindow::HasRecoverableInterrupted() const {
    for (const auto& s : restorePoints_) {
        if (s.integrityOk && (IsInFlightManifest(s.state) || s.state == ManifestState::PartialRollback ||
                              s.state == ManifestState::RestorePartialFailure)) {
            return true;
        }
    }
    return false;
}

bool MenuWindow::HasInterruptedStore() const {
    return FirstIntegrityFailure() != nullptr || HasRecoverableInterrupted();
}

bool MenuWindow::NeedsReboot() const {
    return nameState_.renamePendingReboot || (lastReport_ && lastReport_->rebootRequired);
}

void MenuWindow::RefreshMachineAndStore() {
    host_ = win::InspectHostPlatform();
    nameState_ = win::InspectComputerNameState();
    restorePoints_.clear();
    storeError_.clear();
    win::WinError err;
    if (auto list = win::FileJournal::ListRestorePoints(err)) {
        restorePoints_ = std::move(*list);
    } else {
        storeError_ = err.Describe();
    }
    SelectNewestRestorableBackup();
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
        profileLoadErrors_.push_back("Не найдены профили JSON в config\\profiles.");
        return;
    }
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
    activeTab_ = 0;
    statusLine_ = "Проверка плана: чтение реестра, томов, адаптеров и прошивки...";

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
            statusLine_ = "Не удалось загрузить профиль.";
        } else {
            loadedProfile_ = bundle.result.profile;
            profileLoadErrors_ = std::move(bundle.result.warnings);
            preview_ = win::TransactionEngine::PreviewPlan(*loadedProfile_, catalog, {});
            hasPreview_ = true;
            if (preview_.ok && !preview_.plan) {
                preview_.ok = false;
                preview_.errors.push_back("Внутренняя ошибка: движок не вернул материализованный план.");
            }
            statusLine_ = preview_.ok
                ? "План готов. Ничего не изменено — нажми «ПРИМЕНИТЬ (SPOOF)», чтобы выполнить."
                : "Предпроверка отклонена: исправь ошибки ниже перед применением.";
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
        statusLine_ = "Применение: бэкап оригиналов -> журнал -> проверенная запись...";
    } else if (action == PendingConfirm::Restore) {
        if (selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(restorePoints_.size())) {
            target = restorePoints_[static_cast<size_t>(selectedRestoreIndex_)].restorePointId;
        }
        statusLine_ = "Восстановление оригиналов в обратном порядке...";
    } else {
        statusLine_ = "Восстановление прерванных операций по журналу...";
    }

    const auto cfgDir = config_.configDir;
    const auto catalog = config_.catalog;
    const bool runCleanupAfter = (action == PendingConfirm::Apply) && cleanAfterApply_ && cleanupSel_.Any();
    const CleanupSelection postSel = cleanupSel_;
    if (worker_.joinable()) worker_.join();
    worker_ = std::thread([this, action, target, cfgDir, catalog, opts, runCleanupAfter, postSel]() mutable {
        TransactionReport report;
        std::optional<CleanupReport> postCleanup;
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
            if (runCleanupAfter) {
                if (report.outcome == TransactionOutcome::Success ||
                    report.outcome == TransactionOutcome::SuccessPendingReboot) {
                    {
                        std::scoped_lock lock(mutex_);
                        liveSteps_.push_back(StepLog{"cleanup.after_apply", "cleanup", StepPhase::Applying,
                            "Смена ID завершена — очистка выбранных следов...", std::nullopt, false});
                    }
                    postCleanup = win::TraceCleaner::Execute(postSel, [this](const CleanupItemResult& it) {
                        auto lg = MakeCleanupItemLog(it);
                        std::scoped_lock lock(mutex_);
                        liveSteps_.push_back(std::move(lg));
                    });
                } else {
                    std::scoped_lock lock(mutex_);
                    liveSteps_.push_back(StepLog{"cleanup.after_apply", "cleanup", StepPhase::SkippedUnsupported,
                        "Очистка пропущена: смена ID не применена (отказ предпроверки или откат).", std::nullopt, false});
                }
            }
        } else if (action == PendingConfirm::Restore) {
            report = win::TransactionEngine::Restore(target, opts);
        } else {
            const auto reports = win::TransactionEngine::RecoverInterrupted(opts);
            if (reports.empty()) {
                report.outcome = TransactionOutcome::NothingToRestore;
                report.summary = "Прерванных операций не найдено.";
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
            if (postCleanup) RecordCleanupLocked(*postCleanup, "cleanup.done");
            lastReport_ = report;
            statusLine_ = MakeJobStatus(report);
            if (postCleanup) statusLine_ += " | " + postCleanup->summary;
            if (needsReboot) confirmRebootBannerDismissed_ = false;
        }
        completedJobKind_.store(2);
        busy_.store(false);
    });
}

void MenuWindow::RecordCleanupLocked(const CleanupReport& report, const char* prefix) {
    lastCleanup_ = report;
    StepLog lg;
    lg.stepId = prefix;
    lg.category = "cleanup";
    lg.phase = (report.ok && report.logError.empty()) ? StepPhase::Verified : StepPhase::Failed;
    lg.message = report.summary;
    if (!report.logPath.empty()) lg.message += " Отчёт: " + report.logPath;
    liveSteps_.push_back(std::move(lg));
}

void MenuWindow::StartCleanupJob(bool dryRun) {
    if (busy_.exchange(true)) return;
    SetWindowCloseBlocked(true);
    activeTab_ = 0;
    const CleanupSelection sel = cleanupSel_;
    if (!dryRun) {
        liveSteps_.clear();
        liveSteps_.push_back(StepLog{"cleanup.start", "cleanup", StepPhase::Applying,
            "Очистка выбранных следов (занятые файлы и защищённые пути пропускаются)...", std::nullopt, false});
    }
    statusLine_ = dryRun ? "Сканирование следов: подсчёт файлов и объёма (ничего не удаляется)..."
                         : "Очистка следов: Temp / Recent / Prefetch / история Проводника...";

    if (worker_.joinable()) worker_.join();
    worker_ = std::thread([this, dryRun, sel]() {
        CleanupReport report;
        if (dryRun) {
            report = win::TraceCleaner::Scan(sel);
        } else {
            report = win::TraceCleaner::Execute(sel, [this](const CleanupItemResult& it) {
                auto lg = MakeCleanupItemLog(it);
                std::scoped_lock lock(mutex_);
                liveSteps_.push_back(std::move(lg));
            });
        }
        {
            std::scoped_lock lock(mutex_);
            if (dryRun) {
                cleanupScan_ = report;
                statusLine_ = report.summary;
            } else {
                RecordCleanupLocked(report, "cleanup.done");
                statusLine_ = report.summary;
            }
        }
        completedJobKind_.store(dryRun ? 3 : 4);
        busy_.store(false);
    });
}

void MenuWindow::ExportReportJson() {
    if (!machine_) {
        RefreshMachineAndStore();
    }
    if (!machine_) {
        statusLine_ = "Не удалось собрать отчёт: нет данных инспекции.";
        return;
    }
    rawJsonText_ = win::SerializeFullInspectionJson(*machine_, config_.catalog, config_.resolver,
                                                    config_.resolverHostNotes);
    wchar_t exePath[MAX_PATH]{};
    const DWORD len = ::GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::filesystem::path outDir = (len > 0 && len < MAX_PATH)
        ? std::filesystem::path(exePath).parent_path()
        : std::filesystem::current_path();
    const auto outPath = outDir / L"spoof_report.json";
    win::WinError werr;
    if (win::WriteUtf8TextFile(outPath, rawJsonText_, werr)) {
        statusLine_ = "Отчёт сохранён: " + win::WideToUtf8(outPath.wstring());
        showRawJsonModal_ = true;
        ImGui::OpenPopup("Отчёт JSON");
    } else {
        statusLine_ = "Не удалось записать отчёт: " + werr.Describe();
        showRawJsonModal_ = true;
        ImGui::OpenPopup("Отчёт JSON");
    }
}

void MenuWindow::ExecuteReboot() {
    // 5-second grace period so the user can finish reading / run `shutdown /a` if needed.
    const auto res = ::ShellExecuteW(nullptr, L"open", L"shutdown.exe", L"/r /t 5 /c \"Spoof: reboot to complete identifier changes\"",
                                     nullptr, SW_HIDE);
    if (reinterpret_cast<INT_PTR>(res) <= 32) {
        statusLine_ = "Не удалось запустить shutdown.exe. Выполни вручную: shutdown /r /t 0";
    } else {
        statusLine_ = "Перезагрузка через 5 секунд (отмена: shutdown /a).";
    }
}

void MenuWindow::PumpWorkerResults() {
    const int kind = completedJobKind_.exchange(0);
    if (kind == 0) return;
    if (worker_.joinable()) worker_.join();
    SetWindowCloseBlocked(false);
    if (kind == 2) {
        RefreshMachineAndStore();
        if (lastReport_ && lastReport_->outcome != TransactionOutcome::RefusedPreflight) {
            hasPreview_ = false;
        }
    }
}

void MenuWindow::DrawHeaderAndActions() {
    const bool busy = busy_.load();
    const auto* badBackup = FirstIntegrityFailure();
    const bool storeBlocked = HasInterruptedStore();
    const bool interrupted = HasRecoverableInterrupted();
    const bool rebootNeeded = NeedsReboot();
    const bool activeBackup = HasRestorableBackup();

    // ---- Header row: title + big state pill ----
    if (fontBold_) ImGui::PushFont(fontBold_);
    ImGui::TextUnformatted("SPOOF");
    if (fontBold_) ImGui::PopFont();
    ImGui::SameLine();
    ImGui::TextDisabled("user-mode · Windows 11 x64");

    const char* pillText = "ГОТОВ";
    ImVec4 pillColor = kGreen;
    if (busy) {
        pillText = "ВЫПОЛНЯЕТСЯ...";
        pillColor = kBlue;
    } else if (!storeError_.empty()) {
        pillText = "ОШИБКА ХРАНИЛИЩА";
        pillColor = kRed;
    } else if (badBackup != nullptr) {
        pillText = "ОШИБКА ПРОВЕРКИ БЭКАПА";
        pillColor = kRed;
    } else if (interrupted) {
        pillText = "НУЖНО ВОССТАНОВЛЕНИЕ";
        pillColor = kRed;
    } else if (rebootNeeded) {
        pillText = "НУЖНА ПЕРЕЗАГРУЗКА";
        pillColor = kAmber;
    } else if (lastReport_ && (lastReport_->outcome == TransactionOutcome::FailedCleanRollback ||
                               lastReport_->outcome == TransactionOutcome::RefusedPreflight)) {
        pillText = "НЕ ПРИМЕНЕНО";
        pillColor = kAmber;
    } else if (activeBackup) {
        pillText = "ИЗМЕНЕНИЯ АКТИВНЫ";
        pillColor = kAmber;
    }
    const float pillWidth = ImGui::CalcTextSize(pillText).x + 24.0f;
    ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - pillWidth + ImGui::GetStyle().WindowPadding.x);
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(pillColor.x * 0.22f, pillColor.y * 0.22f, pillColor.z * 0.22f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Text, pillColor);
    ImGui::Button(pillText, ImVec2(pillWidth - 8.0f, 0));
    ImGui::PopStyleColor(2);

    // ---- Machine summary line ----
    const std::string ubr = host_.osUbr ? std::to_string(*host_.osUbr) : "unset";
    const bool isWin11 = host_.osBuild >= 22000;
    ImGui::TextDisabled("%s", isWin11 ? "Windows 11" : "Windows");
    ImGui::SameLine();
    ImGui::Text("%lu.%s", static_cast<unsigned long>(host_.osBuild), ubr.c_str());
    ImGui::SameLine();
    ImGui::TextDisabled("·");
    ImGui::SameLine();
    ImGui::Text("ПК: %s", host_.computerName.c_str());
    ImGui::SameLine();
    ImGui::TextDisabled("·");
    ImGui::SameLine();
    ImGui::TextColored(host_.elevated ? kGreen : kRed, "%s", host_.elevated ? "Администратор" : "НЕТ ПРАВ АДМИНА");
    ImGui::SameLine();
    ImGui::TextDisabled("·");
    ImGui::SameLine();
    ImGui::TextUnformatted(host_.uefiMode ? "UEFI" : "Legacy BIOS");
    ImGui::SameLine();
    ImGui::TextDisabled("·");
    ImGui::SameLine();
    if (host_.secureBootKnown) {
        ImGui::TextColored(host_.secureBootEnabled ? kAmber : kMuted, "Secure Boot: %s",
                           host_.secureBootEnabled ? "вкл" : "выкл");
    } else {
        ImGui::TextDisabled("Secure Boot: н/д");
    }
    if (host_.domainJoined) {
        ImGui::SameLine();
        ImGui::TextColored(kAmber, "· Домен AD: %s", host_.domainName.c_str());
    }

    // ---- Banners (compact) ----
    if (!storeError_.empty()) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.32f, 0.07f, 0.07f, 1.0f));
        if (ImGui::BeginChild("##store_err", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::PushStyleColor(ImGuiCol_Text, kRed);
            ImGui::TextWrapped("Хранилище бэкапов: %s", storeError_.c_str());
            ImGui::PopStyleColor();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }
    if (rebootNeeded && !confirmRebootBannerDismissed_) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.30f, 0.21f, 0.05f, 1.0f));
        if (ImGui::BeginChild("##reboot_banner", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::TextColored(kAmber, "Требуется перезагрузка Windows, чтобы изменения вступили в силу.");
            ImGui::SameLine();
            ImGui::BeginDisabled(busy);
            if (ImGui::SmallButton("Перезагрузить ПК...")) {
                confirmAction_ = PendingConfirm::Reboot;
                ImGui::OpenPopup("Подтверждение");
            }
            ImGui::EndDisabled();
            ImGui::SameLine();
            if (ImGui::SmallButton("Позже")) confirmRebootBannerDismissed_ = true;
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }
    if (badBackup != nullptr) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.32f, 0.07f, 0.07f, 1.0f));
        if (ImGui::BeginChild("##integrity_banner", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::PushStyleColor(ImGuiCol_Text, kRed);
            ImGui::TextWrapped("Бэкап %s не прошёл проверку при чтении: %s. Новое применение заблокировано; "
                               "файл не перезаписывается.",
                               badBackup->restorePointId.c_str(), badBackup->error.c_str());
            ImGui::PopStyleColor();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    } else if (interrupted) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.32f, 0.07f, 0.07f, 1.0f));
        if (ImGui::BeginChild("##recovery_banner", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::PushStyleColor(ImGuiCol_Text, kRed);
            ImGui::TextWrapped("Найдена прерванная операция. Нажми «ВОССТАНОВЛЕНИЕ» перед новым применением.");
            ImGui::PopStyleColor();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    // ---- Profile bar (auto-height + compact vertical padding so no clipped inner scrollbar) ----
    const ImGuiWindowFlags profileFlags = showAdvanced_ ? 0 : ImGuiWindowFlags_NoScrollbar;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f, 8.0f));
    const bool profileOpen = ImGui::BeginChild("##profile_bar", ImVec2(0.0f, 0.0f),
                                               ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY, profileFlags);
    ImGui::PopStyleVar();
    if (profileOpen) {
        ImGui::BeginDisabled(busy);
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted("Профиль:");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(310.0f);
        std::vector<std::string> labels;
        labels.reserve(profiles_.size());
        for (const auto& p : profiles_) labels.push_back(ProfileDisplayName(p));
        const char* cur = labels.empty() ? "<нет профилей>"
            : (customProfilePath_[0] != '\0' ? "Свой JSON файл" : labels[static_cast<size_t>(selectedProfileIndex_)].c_str());
        if (ImGui::BeginCombo("##profile_combo", cur)) {
            for (size_t i = 0; i < labels.size(); ++i) {
                const bool sel = static_cast<int>(i) == selectedProfileIndex_ && customProfilePath_[0] == '\0';
                if (ImGui::Selectable(labels[i].c_str(), sel)) {
                    selectedProfileIndex_ = static_cast<int>(i);
                    customProfilePath_[0] = '\0';
                    LoadSelectedProfileForEdit();
                }
                if (sel) ImGui::SetItemDefaultFocus();
            }
            ImGui::EndCombo();
        }
        ImGui::SameLine();
        ImGui::Checkbox("Доп.", &showAdvanced_);
        ImGui::SameLine(0.0f, 18.0f);
        if (activeBackup && selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(restorePoints_.size())) {
            const auto& rp = restorePoints_[static_cast<size_t>(selectedRestoreIndex_)];
            ImGui::TextColored(kAmber, "Бэкап: %s (%s)", rp.profileName.c_str(), rp.createdUtc.c_str());
        } else {
            ImGui::TextDisabled("Активных изменений нет");
        }

        if (showAdvanced_) {
            ImGui::SetNextItemWidth(310.0f);
            ImGui::InputTextWithHint("##custom_path", "Путь к своему profile.json", customProfilePath_, sizeof(customProfilePath_));
            ImGui::SameLine();
            if (ImGui::Button("Загрузить JSON")) LoadSelectedProfileForEdit();
            ImGui::SameLine();
            if (ImGui::Button("Перечитать")) {
                ReloadConfiguration();
                RefreshMachineAndStore();
                LoadSelectedProfileForEdit();
            }
            ImGui::Checkbox("Разрешить повторное применение поверх активного бэкапа", &allowStacked_);
            ImGui::SameLine();
            if (!storeRoot_.empty() && ImGui::SmallButton("Открыть папку бэкапов")) {
                ::ShellExecuteW(nullptr, L"open", storeRoot_.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            if (host_.domainJoined) {
                ImGui::Checkbox("Разрешить смену имени ПК в домене AD", &allowDomainRename_);
            }
        }
        for (const auto& e : profileLoadErrors_) {
            ImGui::TextColored(kRed, "%s", e.c_str());
        }
        ImGui::EndDisabled();
    }
    ImGui::EndChild();

    // ---- 6 MAIN BUTTONS (3 x 2) ----
    const float avail = ImGui::GetContentRegionAvail().x;
    const float spacing = ImGui::GetStyle().ItemSpacing.x;
    const float bw = (avail - spacing * 2.0f) / 3.0f;
    const float bh = 42.0f;

    ImGui::BeginDisabled(busy || !config_.ok);

    // 1. PLAN
    ImGui::BeginDisabled(!loadedProfile_);
    if (ImGui::Button("1. ПЛАН\nЧто изменится", ImVec2(bw, bh))) {
        StartPreview();
    }

    // 2. APPLY (primary)
    ImGui::SameLine();
    ImGui::BeginDisabled(storeBlocked);
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.10f, 0.42f, 0.30f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.14f, 0.56f, 0.40f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.18f, 0.66f, 0.48f, 1.0f));
    if (ImGui::Button("2. ПРИМЕНИТЬ (SPOOF)\nБэкап + смена ID", ImVec2(bw, bh))) {
        if (hasPreview_ && !preview_.ok) {
            showPreflightErrorsModal_ = true;
            ImGui::OpenPopup("Предпроверка отклонена");
        } else {
            confirmAction_ = PendingConfirm::Apply;
            ImGui::OpenPopup("Подтверждение");
        }
    }
    ImGui::PopStyleColor(3);
    ImGui::EndDisabled(); // storeBlocked
    if (storeBlocked && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        ImGui::SetTooltip("%s", badBackup != nullptr
            ? "Сначала разберись с ошибкой проверки бэкапа (см. красный баннер выше)."
            : "Сначала нажми «5. ВОССТАНОВЛЕНИЕ» для завершения прерванной операции.");
    }
    ImGui::EndDisabled(); // !loadedProfile_

    // 3. RESTORE
    ImGui::SameLine();
    const bool canRestore = HasRestorableBackup();
    ImGui::BeginDisabled(!canRestore);
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.50f, 0.28f, 0.08f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.65f, 0.38f, 0.12f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.75f, 0.45f, 0.16f, 1.0f));
    if (ImGui::Button("3. ВЕРНУТЬ ОРИГИНАЛЫ\nОткат из бэкапа", ImVec2(bw, bh))) {
        SelectNewestRestorableBackup();
        confirmAction_ = PendingConfirm::Restore;
        ImGui::OpenPopup("Подтверждение");
    }
    ImGui::PopStyleColor(3);
    ImGui::EndDisabled();
    if (!canRestore && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        ImGui::SetTooltip("Пока нет применённого бэкапа — сначала нажми «ПРИМЕНИТЬ».");
    }

    // 4. CURRENT IDS
    if (ImGui::Button("4. ТЕКУЩИЕ ID\nПоказать значения", ImVec2(bw, bh))) {
        RefreshMachineAndStore();
        activeTab_ = 1;
    }

    // 5. RECOVER
    ImGui::SameLine();
    if (interrupted) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.58f, 0.12f, 0.12f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.72f, 0.18f, 0.18f, 1.0f));
    }
    if (ImGui::Button("5. ВОССТАНОВЛЕНИЕ\nПосле сбоя / перезагрузки", ImVec2(bw, bh))) {
        confirmAction_ = PendingConfirm::Recover;
        ImGui::OpenPopup("Подтверждение");
    }
    if (interrupted) ImGui::PopStyleColor(2);

    // 6. REPORT JSON
    ImGui::SameLine();
    if (ImGui::Button("6. ОТЧЁТ JSON\nСохранить диагностику", ImVec2(bw, bh))) {
        ExportReportJson();
    }

    ImGui::EndDisabled(); // busy || !config_.ok

    DrawCleanupStrip();
}

void MenuWindow::DrawCleanupStrip() {
    const bool busy = busy_.load();
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10.0f, 6.0f));
    const bool stripOpen = ImGui::BeginChild("##cleanup_strip", ImVec2(0.0f, 0.0f),
        ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY, ImGuiWindowFlags_NoScrollbar);
    ImGui::PopStyleVar();
    if (stripOpen) {
        ImGui::BeginDisabled(busy);
        ImGui::Checkbox("Чистить следы после Spoof", &cleanAfterApply_);
        ImGui::SameLine(0.0f, 12.0f);
        const std::string summary = CleanupShortSummaryRu(cleanupSel_);
        ImGui::TextDisabled("%s", summary.c_str());
        ImGui::EndDisabled();

        const float btnW = 235.0f;
        const float rightX = ImGui::GetWindowContentRegionMax().x - btnW + ImGui::GetStyle().WindowPadding.x;
        if (rightX > ImGui::GetCursorPosX() + 8.0f) {
            ImGui::SameLine(rightX);
        } else {
            ImGui::SameLine();
        }
        ImGui::BeginDisabled(busy);
        if (ImGui::Button("Очистка Temp / Recent / Prefetch...", ImVec2(btnW, 0))) {
            cleanupDescs_ = win::TraceCleaner::DescribeTargets();
            showCleanupModal_ = true;
            ImGui::OpenPopup("Очистка следов Windows");
        }
        ImGui::EndDisabled();
    }
    ImGui::EndChild();
}

void MenuWindow::DrawLogPanel() {
    if (!config_.ok) {
        ImGui::TextColored(kRed, "Ошибка загрузки конфигурации (%s):", win::WideToUtf8(config_.configDir.wstring()).c_str());
        for (const auto& e : config_.catalog.errors) ImGui::BulletText("catalog: %s", e.c_str());
        for (const auto& e : config_.resolver.errors) ImGui::BulletText("resolver: %s", e.c_str());
    }

    if (lastReport_) {
        const auto col = OutcomeColor(lastReport_->outcome);
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.10f, 0.12f, 0.15f, 1.0f));
        if (ImGui::BeginChild("##outcome_card", ImVec2(0.0f, 0.0f),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::TextColored(col, "%s", OutcomeTitleRu(lastReport_->outcome).c_str());
            ImGui::TextWrapped("%s", lastReport_->summary.c_str());
            if (!lastReport_->restorePointDir.empty()) {
                ImGui::TextDisabled("Бэкап: %s", lastReport_->restorePointDir.c_str());
                CopyButton("rp_path", lastReport_->restorePointDir);
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    if (lastCleanup_) {
        const ImVec4 col = (lastCleanup_->ok && lastCleanup_->logError.empty()) ? kBlue : kAmber;
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.09f, 0.12f, 0.16f, 1.0f));
        if (ImGui::BeginChild("##cleanup_card", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::TextColored(col, "Очистка следов%s", lastCleanup_->dryRun ? " (только скан)" : "");
            ImGui::SameLine();
            if (ImGui::SmallButton("Настроить / подробнее...")) {
                cleanupDescs_ = win::TraceCleaner::DescribeTargets();
                showCleanupModal_ = true;
                ImGui::OpenPopup("Очистка следов Windows");
            }
            ImGui::TextWrapped("%s", lastCleanup_->summary.c_str());
            if (!lastCleanup_->logPath.empty()) {
                ImGui::TextDisabled("Отчёт: %s", lastCleanup_->logPath.c_str());
                CopyButton("cln_path", lastCleanup_->logPath);
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    if (hasPreview_) {
        if (!preview_.ok) {
            ImGui::TextColored(kRed, "Предпроверка отклонена — ничего не изменено:");
            for (const auto& e : preview_.errors) ImGui::BulletText("%s", e.c_str());
        } else if (preview_.plan) {
            size_t willChange = 0, willSkip = 0;
            for (const auto& s : preview_.plan->steps) {
                if (s.support == SupportStatus::Supported || s.support == SupportStatus::SupportedRequiresReboot ||
                    s.support == SupportStatus::Unverified) {
                    ++willChange;
                } else {
                    ++willSkip;
                }
            }
            ImGui::TextColored(kGreen, "План проверен: %zu шаг(ов) к изменению, %zu только чтение / пропуск.",
                               willChange, willSkip);
            for (const auto& w : preview_.warnings) {
                ImGui::TextColored(kAmber, "Внимание: %s", w.c_str());
            }
            if (ImGui::CollapsingHeader("Подробная таблица плана (было -> станет)", ImGuiTreeNodeFlags_DefaultOpen)) {
                if (ImGui::BeginTable("##plan_table", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                      ImGuiTableFlags_ScrollY, ImVec2(0.0f, 215.0f))) {
                    ImGui::TableSetupColumn("Элемент", ImGuiTableColumnFlags_WidthFixed, 200.0f);
                    ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 150.0f);
                    ImGui::TableSetupColumn("Сейчас", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                    ImGui::TableSetupColumn("Станет", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                    ImGui::TableSetupColumn("Почему / примечание", ImGuiTableColumnFlags_WidthStretch, 1.1f);
                    ImGui::TableHeadersRow();
                    for (const auto& s : preview_.plan->steps) {
                        ImGui::TableNextRow();
                        ImGui::TableSetColumnIndex(0);
                        ImGui::TextWrapped("%s", s.stepId.c_str());
                        ImGui::TableSetColumnIndex(1);
                        ImGui::TextColored(SupportColor(s.support), "%s", SupportLabelRu(s.support));
                        if (!s.detail.empty() && ImGui::IsItemHovered()) {
                            ImGui::SetTooltip("%s", s.detail.c_str());
                        }
                        ImGui::TableSetColumnIndex(2);
                        ImGui::TextWrapped("%s", s.displayOriginal.c_str());
                        ImGui::TableSetColumnIndex(3);
                        ImGui::TextWrapped("%s", s.displayPlanned.c_str());
                        ImGui::TableSetColumnIndex(4);
                        const bool skippedOrGated =
                            s.support != SupportStatus::Supported &&
                            s.support != SupportStatus::SupportedRequiresReboot;
                        if (skippedOrGated && !s.detail.empty()) {
                            const std::string why = BlockReasonRu(s.detail);
                            ImGui::TextWrapped("%s", why.c_str());
                            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", s.detail.c_str());
                        } else {
                            ImGui::TextDisabled("—");
                        }
                    }
                    ImGui::EndTable();
                }
            }
        } else {
            ImGui::TextColored(kRed, "Ошибка: предпроверка прошла, но таблица плана пуста. Применение заблокировано.");
        }
    }

    ImGui::Separator();
    ImGui::TextColored(busy_.load() ? kBlue : kMuted, "%s", statusLine_.c_str());

    static const std::vector<StepLog> kNoSteps;
    const auto* steps = !liveSteps_.empty() ? &liveSteps_ : (lastReport_ ? &lastReport_->steps : &kNoSteps);
    if (steps->empty() && !busy_.load() && !hasPreview_ && !lastReport_) {
        ImGui::Spacing();
        ImGui::TextDisabled("Порядок работы:");
        ImGui::BulletText("1. Выбери профиль (по умолчанию — Стандартный).");
        ImGui::BulletText("2. Нажми «ПЛАН», чтобы увидеть, что именно поменяется (ничего не записывается).");
        ImGui::BulletText("3. Нажми «ПРИМЕНИТЬ (SPOOF)» — сначала создастся бэкап, затем применятся ID.");
        ImGui::BulletText("4. Кнопка «ВЕРНУТЬ ОРИГИНАЛЫ» откатит все ID обратно из бэкапа.");
        ImGui::BulletText("5. «Чистить следы после Spoof» — Temp, Recent, Prefetch (*.pf) и историю Проводника (необратимо).");
        ImGui::Spacing();
        ImGui::TextDisabled("«Стандартный» не трогает ProductId / SusClientId / имя ПК — они включены в профиле «Полный QA».");
        ImGui::TextDisabled("Если меняешь серийник диска D:, запускай программу с диска C: и закрой окна Проводника на D:.");
    }

    if (ImGui::BeginChild("##step_log", ImVec2(0, 0), false)) {
        for (const auto& s : *steps) {
            ImVec4 col = kMuted;
            const char* tag = "шаг";
            if (s.phase == StepPhase::Verified || s.phase == StepPhase::Restored || s.phase == StepPhase::RolledBack) {
                col = kGreen;
                tag = "OK";
            } else if (s.phase == StepPhase::Failed || s.phase == StepPhase::RollbackFailed || s.phase == StepPhase::RestoreFailed) {
                col = kRed;
                tag = "ОШИБКА";
            } else if (s.phase == StepPhase::SkippedUnsupported) {
                col = kMuted;
                tag = "пропуск";
            } else if (s.phase == StepPhase::Applying || s.phase == StepPhase::RollingBack) {
                col = kBlue;
                tag = "в работе";
            }
            ImGui::TextColored(col, "[%-8s]", tag);
            ImGui::SameLine();
            ImGui::TextUnformatted(s.stepId.c_str());
            if (!s.message.empty()) {
                ImGui::SameLine();
                ImGui::TextDisabled("— %s", s.message.c_str());
            }
        }
        if (busy_.load()) {
            ImGui::SetScrollHereY(1.0f);
        }
    }
    ImGui::EndChild();
}

void MenuWindow::DrawCurrentIdsPanel() {
    ImGui::BeginDisabled(busy_.load());
    if (ImGui::SmallButton("Обновить")) {
        RefreshMachineAndStore();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::TextDisabled("Только чтение текущего состояния системы");

    if (!machine_) return;
    if (ImGui::BeginChild("##ids_scroll", ImVec2(0, 0), false)) {
        if (ImGui::BeginTable("##ids_table", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Идентификатор", ImGuiTableColumnFlags_WidthFixed, 210);
            ImGui::TableSetupColumn("Текущее значение", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("##copy", ImGuiTableColumnFlags_WidthFixed, 95);
            ImGui::TableHeadersRow();

            auto row = [&](const std::string& label, const std::string& value) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(label.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::TextWrapped("%s", value.c_str());
                ImGui::TableSetColumnIndex(2);
                CopyButton(label.c_str(), value);
            };

            row("ComputerName", machine_->host.computerName.empty() ? "<нет>" : machine_->host.computerName);
            for (const auto& [cat, snap] : machine_->registryValues) {
                row(cat, RegistryValueShort(snap));
            }
            for (const auto& a : machine_->adapters) {
                if (!a.looksPhysical && a.configuredOverride == std::nullopt && a.activeMac == MacAddress{}) continue;
                std::string val = FormatMacColon(a.activeMac);
                if (a.configuredOverride) val += "  (override: " + FormatMacColon(*a.configuredOverride) + ")";
                val += "  — " + (a.friendlyName.empty() ? a.driverDesc : a.friendlyName);
                val += a.looksPhysical ? " [физич.]" : " [пропуск all_physical]";
                val += " ifType=" + std::to_string(a.ifType);
                if (!a.deviceInstanceId.empty()) val += " bus=" + PnpBusPrefix(a.deviceInstanceId);
                if (a.looksPhysical && a.classSubkey.empty()) val += " (нет ключа NET Class)";
                row("MAC: " + (a.netCfgInstanceId.size() > 13 ? a.netCfgInstanceId.substr(1, 8) : a.driverDesc), val);
            }
            for (const auto& v : machine_->volumes) {
                const std::string name = v.snapshot.rootPath.empty() ? v.snapshot.volumeGuidPath : v.snapshot.rootPath;
                std::string val = v.snapshot.fileSystem.empty()
                    ? "<недоступен>"
                    : (FormatVolumeSerial32(v.snapshot.serial32) + " (" + v.snapshot.fileSystem + ")");
                if (v.snapshot.bitLockerStatusKnown && v.snapshot.bitLockerProtected) {
                    val += " [BitLocker";
                    if (v.bitLockerProtectionStatus) {
                        val += " PS=" + std::to_string(*v.bitLockerProtectionStatus);
                    }
                    val += "]";
                } else if (v.bitLockerListedByProvider && v.bitLockerProtectionStatus) {
                    val += " [WMI PS=" + std::to_string(*v.bitLockerProtectionStatus) + "]";
                } else if (!v.snapshot.bitLockerStatusKnown && !v.snapshot.isSystemVolume) {
                    val += " [WMI: статус неизвестен / том не в списке]";
                }
                if (v.support != SupportStatus::Supported && !v.blockReason.empty()) {
                    val += " — " + BlockReasonRu(v.blockReason);
                }
                row("Том " + name, val);
            }
            ImGui::EndTable();
        }

        if (ImGui::CollapsingHeader("Оборудование / прошивка (только чтение и бэкап)")) {
            for (const auto& [cat, backup] : machine_->opaqueGroups) {
                const auto* ce = config_.catalog.Find(cat);
                const auto sup = ce ? ce->defaultSupport : SupportStatus::Unverified;
                ImGui::TextColored(SupportColor(sup), "[%s]", SupportLabelRu(sup));
                ImGui::SameLine();
                if (ImGui::TreeNode(static_cast<const void*>(&backup), "%s (%zu Б)",
                                    std::string(ToString(cat)).c_str(), backup.summaryJson.size())) {
                    ImGui::TextWrapped("%s", backup.summaryJson.c_str());
                    CopyButton("opaque", backup.summaryJson);
                    ImGui::TreePop();
                }
            }
            for (const auto& w : machine_->warnings) {
                ImGui::TextColored(kMuted, "• %s", w.c_str());
            }
        }
    }
    ImGui::EndChild();
}

void MenuWindow::DrawSupportPanel() {
    ImGui::TextWrapped("User-mode сборка меняет только то, что Windows позволяет менять легально без драйвера ядра. "
                       "SMBIOS, серийники SSD/NVMe, TPM, EDID и UEFI переменные считываются и сохраняются в бэкап, но не подменяются.");
    ImGui::Spacing();

    if (ImGui::BeginChild("##support_scroll", ImVec2(0, 0), false)) {
        if (ImGui::CollapsingHeader("Что меняет программа", ImGuiTreeNodeFlags_DefaultOpen)) {
            ImGui::TextColored(kGreen, "• Реестр: MachineGuid, HwProfileGuid, SQM MachineId, ProductId, SusClientId (по профилю)");
            ImGui::TextColored(kGreen, "• MAC-адрес физических адаптеров — только если драйвер принял override (проверяется чтением)");
            ImGui::TextColored(kGreen, "• Серийники несистемных томов NTFS / FAT / exFAT (кроме системного C: и BitLocker)");
            ImGui::TextColored(kAmber, "• Имя ПК (ComputerName) — вступает в силу после перезагрузки");
            ImGui::Spacing();
            ImGui::TextWrapped("Разница профилей: «Стандартный» меняет MachineGuid, HwProfileGuid, SQM, MAC и несистемные тома. "
                               "«Полный QA» дополнительно включает ProductId, SusClientId и имя ПК (перезагрузка).");
        }
        if (ImGui::CollapsingHeader("Очистка следов (Temp / Recent / Prefetch / MRU)", ImGuiTreeNodeFlags_DefaultOpen)) {
            ImGui::TextWrapped("Запускается кнопкой «Очистка Temp / Recent / Prefetch...» (есть предварительный подсчёт) "
                               "или автоматически после успешного Spoof, если включена галочка.");
            ImGui::TextColored(kAmber, "• Удалённые временные файлы НЕ восстанавливаются из бэкапа (в отличие от ID).");
            ImGui::TextColored(kGreen, "• Temp пользователя, Windows\\Temp, Recent + Jump Lists (SHAddToRecentDocs + файлы), Prefetch только *.pf");
            ImGui::TextColored(kGreen, "• HKCU Explorer MRU: RecentDocs, RunMRU, TypedPaths, WordWheelQuery, ComDlg32");
            ImGui::TextDisabled("• WER и Корзина — только при явном включении (по умолчанию выключены).");
            ImGui::TextDisabled("• Защищено: %%ProgramData%%\\Spoof (бэкапы/WAL/отчёты), папка .exe, config, junction/symlink, занятые файлы.");
            ImGui::TextDisabled("• Не делается: SysMain не отключается, explorer.exe не убивается, Event Log / Defender / USBSTOR / Enum / игры не трогаются.");
            ImGui::TextDisabled("• JSON-отчёт каждой очистки: %%ProgramData%%\\Spoof\\CleanupLogs\\cleanup_<UTC>.json");
            for (const char* sid : {"R-CLN-01", "R-CLN-02", "R-CLN-03", "R-CLN-04", "R-CLN-05", "R-CLN-06"}) {
                if (const auto* src = config_.catalog.FindSource(sid)) {
                    ImGui::BulletText("%s: %s", src->id.c_str(), src->title.c_str());
                    CopyButton(src->id.c_str(), src->url);
                }
            }
        }
        if (ImGui::CollapsingHeader("Что НЕ меняется без драйвера ядра / прошивки", ImGuiTreeNodeFlags_DefaultOpen)) {
            ImGui::TextColored(kPurple, "• SMBIOS (UUID материнской платы, серийники BIOS/плат/ОЗУ) — только чтение");
            ImGui::TextColored(kPurple, "• Аппаратные серийники дисков SSD/NVMe/HDD (Storage HWID) — только чтение");
            ImGui::TextColored(kPurple, "• GPU LUID / PCI ID — только чтение");
            ImGui::TextColored(kMuted, "• CHID / HKLM\\HARDWARE (пересоздаются из SMBIOS при загрузке), UEFI NVRAM, EDID монитора, TPM EK");
        }
        const std::string sourcesHeader = "Источники и рецепты проверки (" +
                                          std::to_string(config_.catalog.sources.size()) + " ссылки)";
        if (ImGui::CollapsingHeader(sourcesHeader.c_str())) {
            for (const auto& e : config_.catalog.entries) {
                ImGui::TextColored(SupportColor(e.defaultSupport), "[%s]", SupportLabelRu(e.defaultSupport));
                ImGui::SameLine();
                const std::string header = std::string(ToString(e.category)) + " — " + e.displayName;
                if (ImGui::TreeNode(static_cast<const void*>(&e), "%s", header.c_str())) {
                    ImGui::BulletText("Проверка: %s", e.verificationStatus.c_str());
                    ImGui::BulletText("Чтение: %s", e.readPath.c_str());
                    ImGui::BulletText("Запись: %s", e.writePath.c_str());
                    ImGui::TextWrapped("%s", e.notes.c_str());
                    ImGui::TextWrapped("Ручная проверка: %s", e.manualVerificationRecipe.c_str());
                    for (const auto& id : e.readSourceIds) {
                        if (const auto* src = config_.catalog.FindSource(id)) {
                            ImGui::BulletText("%s: %s", src->id.c_str(), src->title.c_str());
                            CopyButton(src->id.c_str(), src->url);
                        }
                    }
                    ImGui::TreePop();
                }
            }
        }
    }
    ImGui::EndChild();
}

void MenuWindow::DrawConfirmModal() {
    if (ImGui::BeginPopupModal("Подтверждение", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        if (confirmAction_ == PendingConfirm::Apply) {
            ImGui::TextColored(kGreen, "Применить профиль?");
            ImGui::Separator();
            if (loadedProfile_) {
                ImGui::Text("Профиль: %s", loadedProfile_->name.c_str());
                ImGui::Text("Включено групп изменений: %zu", CountEnabledMutations(*loadedProfile_));
            }
            ImGui::Spacing();
            ImGui::BulletText("Оригиналы сохранятся в защищённый бэкап ДО любых изменений.");
            ImGui::BulletText("Сеть кратковременно отключится на несколько секунд (перезапуск адаптера).");
            ImGui::BulletText("Несистемные диски будут заблокированы — закрой на них Проводник и программы.");
            ImGui::BulletText("При любой ошибке шаги ID автоматически откатываются назад.");
            ImGui::BulletText("SMBIOS / серийники SSD / TPM / EDID / EFI не изменяются (только бэкап).");
            if (cleanAfterApply_ && cleanupSel_.Any()) {
                ImGui::Spacing();
                ImGui::TextColored(kAmber, "После успешной смены ID: очистка (%s)",
                                   CleanupShortSummaryRu(cleanupSel_).c_str());
                ImGui::BulletText("Удалённые временные файлы безвозвратны (бэкапы Spoof и папка программы защищены).");
                if (cleanupSel_.recycleBin) {
                    ImGui::TextColored(kRed, "Включена Корзина: файлы в Корзине будут удалены навсегда!");
                }
            }
        } else if (confirmAction_ == PendingConfirm::Restore) {
            ImGui::TextColored(kAmber, "Вернуть оригинальные значения?");
            ImGui::Separator();
            std::vector<std::string> rpLabels;
            for (const auto& s : restorePoints_) {
                std::string lbl = s.createdUtc + " · " + s.profileName + " [" + std::string(ToString(s.state)) + "]";
                if (!s.integrityOk) lbl += " ПОВРЕЖДЁН";
                rpLabels.push_back(std::move(lbl));
            }
            if (!rpLabels.empty() && selectedRestoreIndex_ >= 0 && selectedRestoreIndex_ < static_cast<int>(rpLabels.size())) {
                ImGui::TextUnformatted("Бэкап для отката:");
                ImGui::SetNextItemWidth(460.0f);
                if (ImGui::BeginCombo("##rp_modal_combo", rpLabels[static_cast<size_t>(selectedRestoreIndex_)].c_str())) {
                    for (size_t i = 0; i < rpLabels.size(); ++i) {
                        const bool sel = static_cast<int>(i) == selectedRestoreIndex_;
                        if (ImGui::Selectable(rpLabels[i].c_str(), sel)) selectedRestoreIndex_ = static_cast<int>(i);
                        if (sel) ImGui::SetItemDefaultFocus();
                    }
                    ImGui::EndCombo();
                }
            }
            ImGui::BulletText("Каждый изменённый шаг вернётся в обратном порядке с проверкой чтения.");
            ImGui::BulletText("Сеть может кратковременно отключиться.");
        } else if (confirmAction_ == PendingConfirm::Recover) {
            ImGui::TextColored(kRed, "Восстановление после сбоя");
            ImGui::Separator();
            ImGui::TextWrapped("Будет проверен журнал транзакций (WAL) в %%ProgramData%%\\Spoof\\RestorePoints. "
                               "Любые прерванные изменения будут безопасно откачены к оригиналам.");
        } else if (confirmAction_ == PendingConfirm::Reboot) {
            ImGui::TextColored(kAmber, "Перезагрузить компьютер сейчас?");
            ImGui::Separator();
            ImGui::TextWrapped("Сохрани открытые документы. Перезагрузка начнётся через 5 секунд.\n"
                               "Отменить в консоли до перезагрузки: shutdown /a");
        } else if (confirmAction_ == PendingConfirm::Cleanup) {
            ImGui::TextColored(kAmber, "Очистить выбранные следы Windows?");
            ImGui::Separator();
            ImGui::TextWrapped("Категории: %s", CleanupShortSummaryRu(cleanupSel_).c_str());
            ImGui::BulletText("Удаление необратимо: временные файлы НЕ попадают в бэкап Spoof.");
            ImGui::BulletText("Занятые файлы, junction/symlink, бэкапы Spoof и папка программы пропускаются.");
            ImGui::BulletText("Служба SysMain, журналы событий Windows, Defender и игры не затрагиваются.");
            ImGui::BulletText("Отчёт сохранится в %%ProgramData%%\\Spoof\\CleanupLogs.");
            if (cleanupSel_.recycleBin) {
                ImGui::TextColored(kRed, "ВНИМАНИЕ: включена Корзина — её содержимое будет уничтожено навсегда!");
            }
        }

        ImGui::Spacing();
        const char* okLabel = "Подтвердить";
        if (confirmAction_ == PendingConfirm::Apply) okLabel = "Применить";
        else if (confirmAction_ == PendingConfirm::Restore) okLabel = "Вернуть оригиналы";
        else if (confirmAction_ == PendingConfirm::Recover) okLabel = "Восстановить";
        else if (confirmAction_ == PendingConfirm::Reboot) okLabel = "Перезагрузить";
        else if (confirmAction_ == PendingConfirm::Cleanup) okLabel = "Очистить безвозвратно";

        const float okW = (confirmAction_ == PendingConfirm::Cleanup) ? 210.0f : 180.0f;
        if (ImGui::Button(okLabel, ImVec2(okW, 34))) {
            const auto action = confirmAction_;
            confirmAction_ = PendingConfirm::None;
            ImGui::CloseCurrentPopup();
            if (action == PendingConfirm::Reboot) {
                ExecuteReboot();
            } else if (action == PendingConfirm::Cleanup) {
                StartCleanupJob(false);
            } else {
                StartConfirmedAction(action);
            }
            if (reopenCleanupModal_) {
                reopenCleanupModal_ = false;
                showCleanupModal_ = true;
                ImGui::OpenPopup("Очистка следов Windows");
            }
        }
        ImGui::SameLine();
        if (ImGui::Button("Отмена", ImVec2(140, 34))) {
            confirmAction_ = PendingConfirm::None;
            ImGui::CloseCurrentPopup();
            if (reopenCleanupModal_) {
                reopenCleanupModal_ = false;
                showCleanupModal_ = true;
                ImGui::OpenPopup("Очистка следов Windows");
            }
        }
        ImGui::EndPopup();
    }

    if (ImGui::BeginPopupModal("Предпроверка отклонена", &showPreflightErrorsModal_, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextColored(kRed, "Применение невозможно, пока не устранены ошибки:");
        ImGui::Separator();
        for (const auto& e : preview_.errors) ImGui::BulletText("%s", e.c_str());
        ImGui::Spacing();
        if (ImGui::Button("Проверить снова", ImVec2(180, 30))) {
            showPreflightErrorsModal_ = false;
            ImGui::CloseCurrentPopup();
            StartPreview();
        }
        ImGui::SameLine();
        if (ImGui::Button("Закрыть", ImVec2(140, 30))) {
            showPreflightErrorsModal_ = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    if (ImGui::BeginPopupModal("Отчёт JSON", &showRawJsonModal_, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextWrapped("%s", statusLine_.c_str());
        if (ImGui::Button("Копировать JSON", ImVec2(180, 0))) ImGui::SetClipboardText(rawJsonText_.c_str());
        ImGui::SameLine();
        if (ImGui::Button("Закрыть", ImVec2(140, 0))) {
            showRawJsonModal_ = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::InputTextMultiline("##json_view", rawJsonText_.data(), rawJsonText_.size() + 1,
                                  ImVec2(760, 420), ImGuiInputTextFlags_ReadOnly);
        ImGui::EndPopup();
    }
}

void MenuWindow::DrawCleanupModal() {
    if (showCleanupModal_ && !ImGui::IsPopupOpen("Очистка следов Windows")) {
        ImGui::OpenPopup("Очистка следов Windows");
    }
    ImGui::SetNextWindowSizeConstraints(ImVec2(780.0f, 0.0f), ImVec2(960.0f, 760.0f));
    if (ImGui::BeginPopupModal("Очистка следов Windows", &showCleanupModal_, ImGuiWindowFlags_AlwaysAutoResize)) {
        const bool busy = busy_.load();
        ImGui::TextColored(kAmber, "Удалённые временные файлы НЕ восстанавливаются из бэкапа.");
        ImGui::TextWrapped("Сначала нажми «Посчитать», чтобы увидеть объём. Бэкапы Spoof (%%ProgramData%%\\Spoof), папка программы, "
                           "junction/symlink и занятые файлы пропускаются. SysMain и журналы событий не трогаются.");
        ImGui::Spacing();

        ImGui::BeginDisabled(busy);
        if (ImGui::SmallButton("Стандартный набор")) {
            cleanupSel_ = CleanupSelection::Default();
            cleanupScan_.reset();
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("Снять все")) {
            cleanupSel_ = CleanupSelection::None();
            cleanupScan_.reset();
        }
        ImGui::SameLine();
        ImGui::Checkbox("Выполнять после успешного Spoof", &cleanAfterApply_);
        ImGui::EndDisabled();
        ImGui::Separator();

        if (cleanupDescs_.empty()) cleanupDescs_ = win::TraceCleaner::DescribeTargets();
        ImGui::BeginDisabled(busy);
        for (const auto& d : cleanupDescs_) {
            bool enabled = cleanupSel_.Enabled(d.target);
            ImGui::PushID(static_cast<int>(d.target));
            const bool risky = (d.target == CleanupTarget::RecycleBin);
            if (risky) ImGui::PushStyleColor(ImGuiCol_Text, enabled ? kRed : kAmber);
            if (ImGui::Checkbox(d.labelRu.c_str(), &enabled)) {
                cleanupSel_.Set(d.target, enabled);
                cleanupScan_.reset();
            }
            if (risky) ImGui::PopStyleColor();
            if (ImGui::IsItemHovered()) {
                ImGui::SetTooltip("%s", d.hintRu.c_str());
            }
            std::string paths;
            for (const auto& p : d.resolvedPaths) {
                if (!paths.empty()) paths += " ; ";
                paths += p;
            }
            ImGui::TextDisabled("    %s", paths.c_str());
            ImGui::PopID();
        }
        ImGui::EndDisabled();

        // Show the latest view (scan or executed run) by ISO-8601 UTC timestamp.
        const CleanupReport* view = nullptr;
        if (cleanupScan_ && lastCleanup_) {
            view = (lastCleanup_->createdUtc >= cleanupScan_->createdUtc) ? &*lastCleanup_ : &*cleanupScan_;
        } else if (lastCleanup_) {
            view = &*lastCleanup_;
        } else if (cleanupScan_) {
            view = &*cleanupScan_;
        }

        ImGui::Separator();
        if (busy) {
            ImGui::TextColored(kBlue, "Выполняется... закрытие окна временно заблокировано.");
        } else if (view) {
            ImGui::TextColored(view->dryRun ? kGreen : (view->ok ? kBlue : kAmber), "%s", view->summary.c_str());
            if (ImGui::BeginTable("##cleanup_results", 6,
                                  ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY,
                                  ImVec2(0, 165))) {
                ImGui::TableSetupColumn("Категория", ImGuiTableColumnFlags_WidthFixed, 215);
                ImGui::TableSetupColumn("Найдено", ImGuiTableColumnFlags_WidthFixed, 85);
                ImGui::TableSetupColumn("Объём", ImGuiTableColumnFlags_WidthFixed, 90);
                ImGui::TableSetupColumn("Удалено", ImGuiTableColumnFlags_WidthFixed, 95);
                ImGui::TableSetupColumn("Занято", ImGuiTableColumnFlags_WidthFixed, 75);
                ImGui::TableSetupColumn("Ошибки", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                for (const auto& it : view->items) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextUnformatted(std::string(CleanupTargetLabelRu(it.target)).c_str());
                    if (!it.rootDisplay.empty() && ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("%s\n%s", it.rootDisplay.c_str(), it.note.c_str());
                    }
                    ImGui::TableSetColumnIndex(1);
                    ImGui::Text("%llu", static_cast<unsigned long long>(it.candidateFiles));
                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextUnformatted(FormatBytesHuman(it.candidateBytes).c_str());
                    ImGui::TableSetColumnIndex(3);
                    if (view->dryRun) ImGui::TextDisabled("—");
                    else ImGui::Text("%llu (%s)", static_cast<unsigned long long>(it.deletedFiles),
                                     FormatBytesHuman(it.deletedBytes).c_str());
                    ImGui::TableSetColumnIndex(4);
                    ImGui::Text("%llu", static_cast<unsigned long long>(it.skippedLocked));
                    ImGui::TableSetColumnIndex(5);
                    if (it.failed > 0 || !it.errors.empty()) {
                        ImGui::TextColored(kRed, "%llu", static_cast<unsigned long long>(it.failed));
                        if (ImGui::IsItemHovered() && !it.errors.empty()) {
                            ImGui::SetTooltip("%s", it.errors.front().c_str());
                        }
                    } else {
                        ImGui::TextDisabled("0");
                    }
                }
                ImGui::EndTable();
            }
        } else {
            ImGui::TextDisabled("Сканирование ещё не запускалось — ничего не удалено.");
        }

        ImGui::Spacing();
        ImGui::BeginDisabled(busy || !cleanupSel_.Any());
        if (ImGui::Button("1. Посчитать (без удаления)", ImVec2(220, 32))) {
            StartCleanupJob(true);
        }
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.50f, 0.28f, 0.08f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.65f, 0.38f, 0.12f, 1.0f));
        if (ImGui::Button("2. Очистить выбранное...", ImVec2(220, 32))) {
            reopenCleanupModal_ = true;
            showCleanupModal_ = false;
            ImGui::CloseCurrentPopup();
            confirmAction_ = PendingConfirm::Cleanup;
            ImGui::OpenPopup("Подтверждение");
        }
        ImGui::PopStyleColor(2);
        ImGui::EndDisabled();

        ImGui::SameLine();
        if (ImGui::SmallButton("Папка отчётов")) {
            win::WinError lerr;
            if (const auto dir = win::TraceCleaner::CleanupLogsRoot(lerr, false)) {
                if (::GetFileAttributesW(dir->c_str()) != INVALID_FILE_ATTRIBUTES) {
                    ::ShellExecuteW(nullptr, L"open", dir->c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                } else {
                    statusLine_ = "Отчётов очистки пока нет (папка создастся после первой очистки).";
                }
            }
        }
        ImGui::SameLine();
        ImGui::BeginDisabled(busy);
        if (ImGui::Button("Закрыть", ImVec2(110, 32))) {
            showCleanupModal_ = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndDisabled();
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
            DrawHeaderAndActions();
            ImGui::Spacing();

            if (ImGui::BeginChild("##bottom_panel", ImVec2(0, 0), true)) {
                if (ImGui::BeginTabBar("##main_tabs")) {
                    if (ImGui::BeginTabItem("Журнал и план")) {
                        activeTab_ = 0;
                        DrawLogPanel();
                        ImGui::EndTabItem();
                    }
                    const bool openIds = (activeTab_ == 1);
                    if (ImGui::BeginTabItem("Текущие ID", nullptr, openIds ? ImGuiTabItemFlags_SetSelected : 0)) {
                        activeTab_ = 1;
                        DrawCurrentIdsPanel();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("Что поддерживается")) {
                        activeTab_ = 2;
                        DrawSupportPanel();
                        ImGui::EndTabItem();
                    }
                    ImGui::EndTabBar();
                }
            }
            ImGui::EndChild();
            DrawCleanupModal();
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
