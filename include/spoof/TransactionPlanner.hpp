#pragma once

#include "spoof/RestorePoint.hpp"
#include "spoof/Types.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace spoof {

enum class JournalOp {
    TransactionBegin,
    StepBegin,
    StepEndOk,
    StepEndFail,
    RollbackStepBegin,
    RollbackStepEnd,
    TransactionCommitted,
    RollbackCommitted,
    RestoreCommitted
};

struct JournalEntry {
    JournalOp op = JournalOp::TransactionBegin;
    size_t stepIndex = 0;
    std::string stepId;
    std::string timestampUtc;
};

enum class RecoveryAction {
    None,
    RollbackInterruptedApply,
    ResumeInterruptedRestore,
    RefuseCorruptJournal
};

struct RecoveryPlan {
    RecoveryAction action = RecoveryAction::None;
    // Indices into RestorePoint::steps that may have been mutated, in strict reverse execution order.
    std::vector<size_t> stepsToRevert;
    bool unknownInFlightStep = false;
    std::string reason;
};

JournalEntry ParseJournalLine(std::string_view line, bool* ok = nullptr);
std::string FormatJournalLine(const JournalEntry& entry);

// Pure crash-recovery state machine: combines the last durable manifest with the append-only WAL
// to decide exactly which steps may have taken effect and must be reverted.
RecoveryPlan ComputeRecoveryPlan(const RestorePoint& rp, const std::vector<JournalEntry>& journal);

// Steps to revert during an in-process rollback after step `failedStepIndex` failed,
// or during an explicit user Restore of a committed restore point.
std::vector<size_t> ComputeRollbackOrder(const RestorePoint& rp, size_t failedStepIndex);
std::vector<size_t> ComputeRestoreOrder(const RestorePoint& rp);

bool CanTransitionManifest(ManifestState from, ManifestState to);

} // namespace spoof
