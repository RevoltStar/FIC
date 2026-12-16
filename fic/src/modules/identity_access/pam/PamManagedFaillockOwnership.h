#pragma once

#include "modules/identity_access/pam/PamPlatformComposition.h"
#include "rollback/MutationJournal.h"

#include <set>

namespace fic::identity::pam {

// Runtime admission requires a completed owner. Pre-attach validation also
// accepts recoverable active records under its existing package contract.
inline bool proveManagedFaillockJournalOwnership(
    std::uint64_t mutationId,
    const std::optional<fic::platform::PamFaillockStrategy>& activeStrategy,
    const fic::platform::PamCapabilityConfig& capability,
    const std::filesystem::path& mutationJournalFile,
    std::string& detail, bool requireApplied) {
    // Witness-aware READ-ONLY persistent-state proof: virgin state, lost
    // journal, corrupted witness and the pending-migration state (existing
    // journal without witness) all fail closed instead of being healed.
    fic::rollback::MutationJournal journal(mutationJournalFile);
    std::string journalError;
    if (!journal.validatePersistentStateReadOnly(journalError)) {
        detail =
            "mutation journal persistent state is not proven (fail closed): " +
            journalError;
        return false;
    }

    const fic::rollback::MutationRecord* match = nullptr;
    for (const fic::rollback::MutationRecord& record : journal.records()) {
        if (record.id == mutationId) {
            match = &record;
            break;
        }
    }
    if (match == nullptr) {
        detail =
            "active FIC PAM slots reference journal mutation " +
            std::to_string(mutationId) +
            " with no matching journal record";
        return false;
    }
    if (!match->isActive() || (requireApplied &&
        (match->status != fic::rollback::MutationStatus::Applied || !match->error.empty()))) {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " is not active (status " +
            fic::rollback::mutationStatusToString(match->status) +
            "); it cannot prove the active slot state";
        return false;
    }
    // Exact journal identity: the record must be the PAM capability mutation
    // itself, not a foreign-policy record reusing the same id.
    if (match->policy.moduleName != "IDENTITY_ACCESS" ||
        match->policy.submoduleName != "PAM" ||
        match->policy.policyName != "enable_authentication_lockout") {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " proves a different policy identity (expected "
            "IDENTITY_ACCESS/PAM/enable_authentication_lockout)";
        return false;
    }
    if (match->resource != "capability/enable_authentication_lockout") {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " proves a different resource (expected "
            "capability/enable_authentication_lockout)";
        return false;
    }
    if (match->undo.backend != fic::rollback::MutationBackend::Pam) {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " does not belong to the PAM backend";
        return false;
    }
    const auto* payload =
        std::get_if<fic::rollback::UndoDisablePamCapability>(&match->undo.payload);
    if (payload == nullptr) {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " carries no PAM capability ownership payload";
        return false;
    }
    if (payload->capability != "enable_authentication_lockout" ||
        payload->topology != fic::rollback::PamTopologyKind::PamAuthUpdate) {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " proves a different PAM capability or topology";
        return false;
    }
    // The recorded ownership domain must exactly match the managed-slot
    // activation domain of the CURRENT platform profile: a partial, extended
    // or legacy domain is not a provenance for this topology.
    const std::vector<std::string> domain =
        activationIdentifiers(capability);
    const std::set<std::string> recorded(
        payload->activationIdentifiers.begin(),
        payload->activationIdentifiers.end());
    const std::set<std::string> expected(domain.begin(), domain.end());
    if (domain.empty() || recorded != expected) {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " proves a different FIC PAM activation domain";
        return false;
    }
    // Physical strategy binding: the recorded target strategy must be the
    // exact physical strategy carried by the active slots themselves.
    if (!activeStrategy.has_value()) {
        detail =
            "active FIC PAM slots report no physical faillock strategy; "
            "journal provenance cannot be bound to the slot state";
        return false;
    }
    if (!payload->targetStrategy.has_value() ||
        *payload->targetStrategy !=
            fic::platform::pamFaillockStrategyName(*activeStrategy)) {
        detail =
            "journal record for mutation " + std::to_string(mutationId) +
            " proves a different physical faillock strategy than the "
            "active slots";
        return false;
    }
    detail =
        "active FIC PAM slots are bound to active journal mutation " +
        std::to_string(mutationId);
    return true;
}

} // namespace fic::identity::pam
