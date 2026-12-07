#include "spoof/TransactionPlanner.hpp"

#include "JsonUtil.hpp"

#include <algorithm>

namespace spoof {

namespace {

using jsonutil::Json;

std::string_view OpName(JournalOp op) {
    switch (op) {
    case JournalOp::TransactionBegin: return "tx_begin";
    case JournalOp::StepBegin: return "step_begin";
    case JournalOp::StepEndOk: return "step_end_ok";
    case JournalOp::StepEndFail: return "step_end_fail";
    case JournalOp::RollbackStepBegin: return "rollback_step_begin";
    case JournalOp::RollbackStepEnd: return "rollback_step_end";
    case JournalOp::TransactionCommitted: return "tx_committed";
    case JournalOp::RollbackCommitted: return "rollback_committed";
    case JournalOp::RestoreCommitted: return "restore_committed";
    }
    return "unknown";
}

std::optional<JournalOp> OpFromName(std::string_view s) {
    if (s == "tx_begin") return JournalOp::TransactionBegin;
    if (s == "step_begin") return JournalOp::StepBegin;
    if (s == "step_end_ok") return JournalOp::StepEndOk;
    if (s == "step_end_fail") return JournalOp::StepEndFail;
    if (s == "rollback_step_begin") return JournalOp::RollbackStepBegin;
    if (s == "rollback_step_end") return JournalOp::RollbackStepEnd;
    if (s == "tx_committed") return JournalOp::TransactionCommitted;
    if (s == "rollback_committed") return JournalOp::RollbackCommitted;
    if (s == "restore_committed") return JournalOp::RestoreCommitted;
    return std::nullopt;
}

bool PhaseMayHaveMutated(StepPhase p) {
    switch (p) {
    case StepPhase::Applying:
    case StepPhase::Applied:
    case StepPhase::Verified:
    case StepPhase::RollingBack:
    case StepPhase::Failed:
    case StepPhase::RollbackFailed:
    case StepPhase::RestoreFailed:
        return true;
    case StepPhase::Planned:
    case StepPhase::Prepared:
    case StepPhase::RolledBack:
    case StepPhase::SkippedUnsupported:
    case StepPhase::Restored:
        return false;
    }
    return false;
}

} // namespace

JournalEntry ParseJournalLine(std::string_view line, bool* ok) {
    JournalEntry entry;
    const std::string trimmed = TrimAscii(line);
    if (trimmed.empty()) {
        if (ok) *ok = false;
        return entry;
    }
    const Json j = Json::parse(trimmed, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        if (ok) *ok = false;
        return entry;
    }
    std::vector<std::string> errors;
    const auto opStr = jsonutil::ReqString(j, "op", "journal", errors);
    const auto op = OpFromName(opStr);
    if (!op || !errors.empty()) {
        if (ok) *ok = false;
        return entry;
    }
    entry.op = *op;
    entry.stepIndex = static_cast<size_t>(jsonutil::OptU32(j, "step_index", "journal", errors).value_or(0));
    entry.stepId = jsonutil::OptString(j, "step_id", "", "journal", errors);
    entry.timestampUtc = jsonutil::OptString(j, "ts", "", "journal", errors);
    if (ok) *ok = errors.empty();
    return entry;
}

std::string FormatJournalLine(const JournalEntry& entry) {
    Json j = Json::object();
    j["op"] = OpName(entry.op);
    j["step_index"] = entry.stepIndex;
    j["step_id"] = entry.stepId;
    j["ts"] = entry.timestampUtc;
    return j.dump();
}

RecoveryPlan ComputeRecoveryPlan(const RestorePoint& rp, const std::vector<JournalEntry>& journal) {
    RecoveryPlan plan;
    if (rp.state == ManifestState::RolledBack || rp.state == ManifestState::Restored) {
        plan.reason = "restore point already finalized";
        return plan;
    }
    if (rp.state == ManifestState::Applied) {
        plan.reason = "profile committed; awaiting explicit Restore";
        return plan;
    }

    std::vector<bool> touched(rp.steps.size(), false);
    for (size_t i = 0; i < rp.steps.size(); ++i) {
        const auto& s = rp.steps[i];
        if (IsMutableStep(s.kind) && PhaseMayHaveMutated(s.phase)) {
            touched[i] = true;
        }
    }

    for (const auto& e : journal) {
        if (e.stepIndex >= rp.steps.size() &&
            (e.op == JournalOp::StepBegin || e.op == JournalOp::StepEndOk || e.op == JournalOp::StepEndFail ||
             e.op == JournalOp::RollbackStepBegin || e.op == JournalOp::RollbackStepEnd)) {
            plan.unknownInFlightStep = true;
            plan.action = RecoveryAction::RefuseCorruptJournal;
            plan.reason = "journal references step index outside manifest bounds";
            return plan;
        }
        if (e.op == JournalOp::StepBegin || e.op == JournalOp::StepEndOk || e.op == JournalOp::StepEndFail) {
            if (!rp.steps[e.stepIndex].stepId.empty() && !e.stepId.empty() && rp.steps[e.stepIndex].stepId != e.stepId) {
                plan.unknownInFlightStep = true;
                plan.action = RecoveryAction::RefuseCorruptJournal;
                plan.reason = "journal step_id does not match manifest step_id";
                return plan;
            }
            touched[e.stepIndex] = IsMutableStep(rp.steps[e.stepIndex].kind);
        } else if (e.op == JournalOp::RollbackStepEnd) {
            touched[e.stepIndex] = false;
        } else if (e.op == JournalOp::RollbackCommitted || e.op == JournalOp::RestoreCommitted) {
            std::fill(touched.begin(), touched.end(), false);
        }
    }

    for (size_t i = rp.steps.size(); i-- > 0;) {
        if (touched[i]) {
            plan.stepsToRevert.push_back(i);
        }
    }

    if (rp.state == ManifestState::Restoring || rp.state == ManifestState::PartialRollback ||
        rp.state == ManifestState::RestorePartialFailure) {
        plan.action = RecoveryAction::ResumeInterruptedRestore;
        plan.reason = plan.stepsToRevert.empty() ? "no remaining mutated steps" : "resume interrupted restore/rollback";
    } else {
        plan.action = RecoveryAction::RollbackInterruptedApply;
        plan.reason = plan.stepsToRevert.empty() ? "apply interrupted before any mutation" : "roll back interrupted apply";
    }
    return plan;
}

std::vector<size_t> ComputeRollbackOrder(const RestorePoint& rp, size_t failedStepIndex) {
    std::vector<size_t> out;
    const size_t upper = std::min(failedStepIndex, rp.steps.empty() ? 0 : rp.steps.size() - 1);
    if (rp.steps.empty()) {
        return out;
    }
    for (size_t i = upper + 1; i-- > 0;) {
        const auto& s = rp.steps[i];
        if (IsMutableStep(s.kind) && PhaseMayHaveMutated(s.phase)) {
            out.push_back(i);
        }
    }
    return out;
}

std::vector<size_t> ComputeRestoreOrder(const RestorePoint& rp) {
    std::vector<size_t> out;
    for (size_t i = rp.steps.size(); i-- > 0;) {
        const auto& s = rp.steps[i];
        if (IsMutableStep(s.kind) && PhaseMayHaveMutated(s.phase)) {
            out.push_back(i);
        }
    }
    return out;
}

bool CanTransitionManifest(ManifestState from, ManifestState to) {
    if (from == to) {
        return true;
    }
    switch (from) {
    case ManifestState::Prepared:
        return to == ManifestState::Applying || to == ManifestState::RolledBack;
    case ManifestState::Applying:
        return to == ManifestState::Applied || to == ManifestState::RollingBack;
    case ManifestState::RollingBack:
        return to == ManifestState::RolledBack || to == ManifestState::PartialRollback;
    case ManifestState::PartialRollback:
        return to == ManifestState::Restoring || to == ManifestState::RollingBack;
    case ManifestState::Applied:
        return to == ManifestState::Restoring;
    case ManifestState::Restoring:
        return to == ManifestState::Restored || to == ManifestState::RestorePartialFailure;
    case ManifestState::RestorePartialFailure:
        return to == ManifestState::Restoring;
    case ManifestState::RolledBack:
    case ManifestState::Restored:
        return false;
    }
    return false;
}

} // namespace spoof
