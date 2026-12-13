#include "rollback/PamRollback.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"

#include "modules/identity_access/IdentityAccessPolicy.h"
#include "modules/identity_access/pam/PamPlatformComposition.h"

#include "modules/identity_access/pam/PamSddmRootInspection.h"
#include "modules/identity_access/pam/PamConfiguration.h"
#include <fic/core/fs/SecureStateFile.h>
#include <algorithm>
#include <sys/stat.h>
#include <unistd.h>
#include <set>

namespace fic::rollback {
namespace {

using fic::identity::pam::PamTopologyState;

// C2 joint password topology journal domain: the managed password slot
// writers journal with the FIC-owned activation PROFILE identifiers
// (fic-password-*-hook), never with the legacy platform activation
// identifiers and never with the physical slot filenames. The identity set
// is closed: quality, history consumer (dual-stack hook) and history
// initial.
bool managedPasswordSlotDomain(const UndoDisablePamCapability& undo) {
    if (undo.topology != PamTopologyKind::PamAuthUpdate ||
        (undo.capability != "enable_password_quality" &&
         undo.capability != "enable_password_history")) {
        return false;
    }
    static const std::set<std::string> c2Identifiers{
        "fic-password-quality-hook",
        "fic-password-history-hook",
        "fic-password-history-initial-hook"};
    if (undo.activationIdentifiers.size() != 1) {
        return false;
    }
    return c2Identifiers.count(undo.activationIdentifiers.front()) == 1;
}

// Rollback of one C2 password-domain journal record: ONE joint semantic
// topology transition to the rollback target joint state.
//
// Rollback target semantics: the released capability's request becomes
// false; the SURVIVING password capability keeps its CURRENT configuration
// intent (the rollback runs while the disabled policy is still ENABLE in
// the configuration, so the intent is read as "which password capability
// remains requested"). A joint transition — never a raw removal of the
// single recorded activation identifier — is what keeps the surviving
// domain valid (e.g. releasing quality under a requested history performs
// the planner variant switch instead of orphaning the history consumer).
//
// Invariants:
//  - no generated common-password restore, no foreign producer removal
//    (C2 executor semantics);
//  - selected-but-unowned identities are never detached and unsafe states
//    fail closed (C2 executor semantics);
//  - the whole semantic transition serializes with policy apply through
//    the shared identity configuration mutex;
//  - failure is reported honestly (including unproven partial changes) so
//    the originating journal record is NEVER marked RolledBack on a
//    transition or compensation failure.
PamRollbackResult undoPamPasswordTopology(
    const PamRollbackOptions& options, MutationId mutationId,
    const UndoDisablePamCapability& undo) {
    if (mutationId == 0) {
        return {PamRollbackState::Conflict,
                "C2 password slot rollback requires a non-zero journal id"};
    }
    if (!options.jointTransition || !options.jointRequestedState) {
        return {PamRollbackState::Conflict,
                "C2 password rollback wiring (joint transition / joint "
                "requested state) is unavailable: fail closed"};
    }
    const bool releasedQuality = undo.capability == "enable_password_quality";
    bool survivorQuality = false;
    bool survivorHistory = false;
    std::string error;
    if (!options.jointRequestedState(
            survivorQuality, survivorHistory, error)) {
        return {PamRollbackState::Conflict,
                "joint password requested state is unknown: " + error};
    }
    const bool targetQuality = releasedQuality ? false : survivorQuality;
    const bool targetHistory = releasedQuality ? survivorHistory : false;
    {
        // Serialize with policy apply: inspect/plan/mutate/proof of the
        // whole semantic transition under the same identity mutex.
        const std::lock_guard<std::mutex> lock(
            IdentityAccessPolicy::configurationMutex());
        const PamRollbackOptions::JointTransitionOutcome outcome =
            options.jointTransition(targetQuality, targetHistory, error);
        if (!outcome.success) {
            return {PamRollbackState::Failed,
                    "C2 joint password topology rollback transition failed "
                    "(topology NOT proven restored): " +
                        (outcome.error.empty() ? error : outcome.error)};
        }
        if (outcome.changedSystemState) {
            return {PamRollbackState::Released,
                    "FIC joint password topology released through the C2 "
                    "joint transition"};
        }
    }
    return {PamRollbackState::AlreadyReleased,
            "joint password topology already matches the rollback target"};
}

bool managedFaillockSlotDomain(const UndoDisablePamCapability& undo) {
    if (undo.capability != "enable_authentication_lockout" ||
        undo.topology != PamTopologyKind::PamAuthUpdate) {
        return false;
    }
    static const std::set<std::string> expected{
        "fic-faillock-hook-preauth",
        "fic-faillock-hook-authfail",
        "fic-faillock-hook-authsucc",
        "fic-faillock-hook-account"};
    return std::set<std::string>(
               undo.activationIdentifiers.begin(),
               undo.activationIdentifiers.end()) == expected;
}

bool resolve(const PamRollbackOptions& options, const std::string& name,
             const fic::platform::PamCapabilityConfig*& capability,
             const std::vector<std::string>*& services,
             std::string& error) {
    fic::platform::PamCapability kind;
    if (name == "enable_authentication_lockout") {
        kind = fic::platform::PamCapability::AuthenticationLockout;
    } else if (name == "enable_password_history") {
        kind = fic::platform::PamCapability::PasswordHistory;
    } else if (name == "enable_password_quality") {
        kind = fic::platform::PamCapability::PasswordQuality;
    } else {
        error = "unsupported PAM capability rollback: " + name;
        return false;
    }
    return fic::identity::pam::resolveCapability(
        options.platform, kind, capability, services, error);
}

// SDDM apply has no durable undo record. Only prove that release is unnecessary.
PamRollbackResult inspectSddmRootDisable(const fic::platform::PamPlatformConfig& platform) {
    using namespace fic::identity::pam;
    PamRollbackResult report;
    const auto* contract = sddm::rootSddmContract(platform, report.message);
    if (!contract) return report;
    const auto& path = *contract->source;
    struct stat parent {};
    if (!path.is_absolute() || path.lexically_normal() != path || path.filename() != "sddm" ||
        path.native().find('\0') != std::string::npos ||
        ::lstat(path.parent_path().c_str(), &parent) != 0 || !S_ISDIR(parent.st_mode) ||
        (parent.st_mode & 0022)) {
        report.message = "Cannot prove trusted SDDM PAM directory";
        return report;
    }
    fic::core::SecureStateFileExpectation expected;
    expected.parentOwner = expected.owner = ::geteuid();
    expected.exactParentMode = parent.st_mode & 07777;
    expected.forbiddenMode = S_IWGRP | S_IWOTH;
    expected.requireSingleLink = true;
    const auto file = fic::core::readSecureFileBounded(path, expected, 1024 * 1024);
    if (file.status == fic::core::SecureStateReadStatus::Unprovable) {
        report.message = file.detail;
        return report;
    }
    if (file.status == fic::core::SecureStateReadStatus::Proven) {
        std::vector<PamRule> rules;
        if (file.content.find('\0') != std::string::npos)
            return {PamRollbackState::Failed, "SDDM PAM service file contains a NUL byte"};
        if (!PamConfiguration::parseRulesContent(path, file.content, rules, report.message)) {
            report.message = "Invalid SDDM PAM service file: " + report.message;
            return report;
        }
        const auto inspection = sddm::inspectContent(file.content, *contract, report.message);
        if (inspection.state == sddm::RuleState::Conflict) return report;
        if (inspection.state == sddm::RuleState::Compliant) {
            report.state = PamRollbackState::Conflict;
            report.message = "SDDM root exclusion is enforced but ownership is unproven";
            return report;
        }
        // Extended controls, optional module prefixes and continuations must
        // not hide a second exclusion from the physical-line editor.
        for (const auto& rule : rules) {
            if (rule.group == PamManagementGroup::Auth &&
                std::filesystem::path(rule.module).filename() == contract->module &&
                std::find(rule.arguments.begin(), rule.arguments.end(), "root") != rule.arguments.end() &&
                (inspection.state != sddm::RuleState::Upgradeable ||
                 rule.line != inspection.ruleIndex + 1 || rule.endLine != rule.line)) {
                report.message = "Unclassified SDDM root exclusion";
                return report;
            }
        }
    }
    return {PamRollbackState::AlreadyReleased, "No enforced SDDM root exclusion to release"};
}
} // namespace

PamRollbackResult undoPamCapability(
    const PamRollbackOptions& options,
    MutationId mutationId,
    const UndoDisablePamCapability& undo) {
    if (undo.capability == fic::identity::pam::emptyPasswordPolicy) {
        if (mutationId == 0 || undo.topology != PamTopologyKind::PamAuthUpdate ||
            undo.activationIdentifiers != std::vector<std::string>{fic::identity::pam::emptyPasswordHook}) {
            return {PamRollbackState::Conflict, "invalid empty-password release domain"};
        }
        bool changed = false;
        std::string error;
        if (!fic::identity::pam::releaseEmptyPasswordLogin(
                options.platform, mutationId, changed, error))
            return {PamRollbackState::Conflict, error};
        return {changed ? PamRollbackState::Released : PamRollbackState::AlreadyReleased,
                "empty-password PAM slot is neutral"};
    }
    if (undo.capability == fic::identity::pam::systemMfaPolicy) {
        const std::vector<std::string> expected{
            fic::identity::pam::systemMfaBeforeProfile,
            fic::identity::pam::systemMfaGuardProfile,
            fic::identity::pam::systemMfaAfterProfile};
        const bool sssdDomain =
            undo.activationIdentifiers ==
            std::vector<std::string>{expected[0], expected[1], expected[2],
                                     fic::identity::pam::systemMfaSssdProfile};
        if (mutationId == 0 || undo.topology != PamTopologyKind::PamAuthUpdate ||
            (undo.activationIdentifiers != expected && !sssdDomain)) {
            return {PamRollbackState::Conflict, "invalid system MFA release domain"};
        }
        if (!options.systemMfaRelease)
            return {PamRollbackState::Failed, "system MFA release hook unavailable"};
        bool changed = false;
        std::string error;
        if (!options.systemMfaRelease(mutationId, undo.activationIdentifiers, changed, error))
            return {PamRollbackState::Conflict, error};
        return {changed ? PamRollbackState::Released : PamRollbackState::AlreadyReleased,
                "system MFA PAM topology released"};
    }
    // C2 joint password topology domain: the rollback is ONE joint
    // semantic transition through the C2 planner/executor, never the
    // legacy per-profile disable path and never the old two-profile
    // manager. Checked before the legacy manager factory gate: the C2
    // path never uses the legacy topology manager.
    if (managedPasswordSlotDomain(undo)) {
        return undoPamPasswordTopology(options, mutationId, undo);
    }
    if (!options.managerFactory)
        return {PamRollbackState::Failed, "PAM manager factory unavailable"};
    const fic::platform::PamCapabilityConfig* capability = nullptr;
    const std::vector<std::string>* services = nullptr;
    std::string error;
    if (!resolve(options, undo.capability, capability, services, error))
        return {PamRollbackState::Failed, error};
    const auto kind = capability->topology ==
            fic::platform::PamTopologyStrategyKind::PamAuthUpdate
        ? PamTopologyKind::PamAuthUpdate : PamTopologyKind::AltTcbManaged;
    if (capability->topology ==
            fic::platform::PamTopologyStrategyKind::StaticVerifyOnly ||
        (kind != undo.topology &&
         !(kind == PamTopologyKind::AltTcbManaged &&
           undo.topology == PamTopologyKind::AltTcbJournalBoundV1)) ||
        fic::identity::pam::activationIdentifiers(*capability) !=
            undo.activationIdentifiers) {
        return {PamRollbackState::Conflict,
                "PAM journal ownership domain differs from current profile"};
    }
    auto manager = options.managerFactory(*capability, *services, error);
    if (!manager) return {PamRollbackState::Failed, error};

    if (undo.topology == PamTopologyKind::AltTcbJournalBoundV1) {
        if (!manager->journalBindsPhysicalOwnership() || mutationId == 0 ||
            !manager->bindJournalMutationId(mutationId, error)) {
            return {PamRollbackState::Conflict, "ALT PAM release has no journal binding: " + error};
        }
        fic::identity::pam::PamTopologyStatus before;
        if (manager->inspectForRelease(before, error) &&
            before.state == PamTopologyState::Disabled) {
            if (!manager->confirmDurable(error))
                return {PamRollbackState::Failed, "ALT PAM release durability unproven: " + error};
            return {PamRollbackState::AlreadyReleased, "ALT PAM topology absent"};
        }
        // The manager checks every present block under its mutation lock,
        // including exact-ID subsets left by interrupted publication.
        if (!manager->disable(error))
            return {PamRollbackState::Conflict, "ALT PAM release refused: " + error};
        fic::identity::pam::PamTopologyStatus after;
        if (!manager->inspectForRelease(after, error) ||
            after.state != PamTopologyState::Disabled || !manager->confirmDurable(error))
            return {PamRollbackState::Failed, "ALT PAM release unproven: " + error};
        return {PamRollbackState::Released, "Journal-bound ALT PAM topology released"};
    }

    if (managedFaillockSlotDomain(undo)) {
        if (mutationId == 0 ||
            !manager->bindJournalMutationId(mutationId, error)) {
            return {PamRollbackState::Conflict,
                    "PAM managed-slot rollback has no matching journal id: " +
                        error};
        }

        fic::identity::pam::PamTopologyStatus classified;
        std::string classificationError;
        const bool classifiedOk =
            manager->inspect(classified, classificationError);
        if (classifiedOk &&
            (classified.state == PamTopologyState::Disabled ||
             (classified.state == PamTopologyState::Enabled &&
              !classified.manageable))) {
            if (!manager->confirmDurable(error))
                return {PamRollbackState::Failed,
                        "PAM release durability unconfirmed: " + error};
            return {PamRollbackState::AlreadyReleased,
                    "FIC PAM managed slots are neutral"};
        }
        if (classifiedOk && classified.ownershipMutationId.has_value() &&
            *classified.ownershipMutationId != mutationId) {
            return {PamRollbackState::Conflict,
                    "FIC PAM managed slots belong to another journal mutation"};
        }

        // A crash can leave a strict partial set of exact markers. inspect()
        // correctly classifies that as Broken, but disable() is allowed to
        // neutralize only exact markers carrying this record id. Malformed
        // markers or another id are still refused by the manager.
        if (!manager->disable(error)) {
            return {PamRollbackState::Conflict,
                    "FIC PAM managed-slot release refused: " + error};
        }
        if (!manager->confirmDurable(error))
            return {PamRollbackState::Failed,
                    "PAM release durability unconfirmed: " + error};
        return {PamRollbackState::Released,
                "FIC PAM managed slots released"};
    }

    // Legacy pam-auth-update ownership is still profile-selection based.
    // semantic equality of the generated PAM graph. A structurally ambiguous
    // graph (for example concurrent distro pwquality + fic-pwquality) must not
    // block release of the exact FIC identifiers, and rollback must never
    // restore a snapshot over administrator selections.
    if (kind == PamTopologyKind::PamAuthUpdate) {
        fic::identity::pam::PamTopologyStatus classified;
        std::string classificationError;
        if (!manager->inspect(classified, classificationError)) {
            return {PamRollbackState::Conflict,
                    "legacy pam-auth-update ownership is indeterminate: " +
                        classificationError};
        }
        if (classified.state == PamTopologyState::Disabled ||
            (classified.state == PamTopologyState::Enabled &&
             !classified.manageable)) {
            if (!manager->confirmDurable(error))
                return {PamRollbackState::Failed,
                        "PAM release durability unconfirmed: " + error};
            return {PamRollbackState::AlreadyReleased,
                    "FIC pam-auth-update selection absent"};
        }
        // A profile identifier plus an Applied journal record is still not a
        // physical causal witness: old versions could promote a race-created
        // exact selection to Applied without a FIC native mutation. Until
        // PasswordQuality/PasswordHistory get their own marker/slot ownership,
        // automatic destructive release is forbidden.
        return {PamRollbackState::Conflict,
                "legacy pam-auth-update selection is present but causal "
                "ownership is not physically proven"};
    }

    fic::identity::pam::PamTopologyStatus before;
    if (!manager->inspectForRelease(before, error))
        return {PamRollbackState::Conflict, "PAM topology drift: " + error};
    if (before.state == PamTopologyState::Disabled) {
        if (!manager->confirmDurable(error))
            return {PamRollbackState::Failed,
                    "PAM release durability unconfirmed: " + error};
        return {PamRollbackState::AlreadyReleased, "FIC PAM topology absent"};
    }
    if (before.state != PamTopologyState::Enabled)
        return {PamRollbackState::Conflict, "PAM topology is not proven"};
    if (!before.manageable || before.ownershipMutationId) {
        return {PamRollbackState::Conflict, "PAM topology is foreign"};
    }
    if (!manager->disable(error))
        return {PamRollbackState::Failed, "PAM release failed: " + error};
    fic::identity::pam::PamTopologyStatus after;
    if (!manager->inspectForRelease(after, error) ||
        after.state != PamTopologyState::Disabled) {
        return {PamRollbackState::Failed,
                "PAM release postcondition failed: " + error};
    }
    if (!manager->confirmDurable(error))
        return {PamRollbackState::Failed,
                "PAM release durability unconfirmed: " + error};
    return {PamRollbackState::Released, "FIC PAM topology released"};
}

PamRollbackResult inspectUnrecordedPamCapability(
    const PamRollbackOptions& options, const std::string& policyName) {
    if (policyName == "disable_root_sddm_login")
        return inspectSddmRootDisable(options.platform);
    if (policyName == fic::identity::pam::systemMfaPolicy) {
        if (!options.systemMfaPresent)
            return {PamRollbackState::Failed, "system MFA inspection hook unavailable"};
        bool present = false;
        std::string error;
        if (!options.systemMfaPresent(present, error))
            return {PamRollbackState::Conflict, error};
        if (present)
            return {PamRollbackState::Conflict,
                    "FIC-owned system MFA topology has no active journal provenance"};
        return {PamRollbackState::AlreadyReleased,
                "no system MFA PAM profile is selected"};
    }
    if (policyName == fic::identity::pam::emptyPasswordPolicy) {
        bool changed = false;
        std::string error;
        if (!fic::identity::pam::releaseEmptyPasswordLogin(options.platform, 0, changed, error))
            return {PamRollbackState::Conflict, error};
        return {PamRollbackState::AlreadyReleased, "no managed empty-password PAM slot"};
    }
    const fic::platform::PamCapabilityConfig* capability = nullptr;
    const std::vector<std::string>* services = nullptr;
    std::string error;
    if (!resolve(options, policyName, capability, services, error))
        return {PamRollbackState::Failed, error};
    if (capability->topology ==
        fic::platform::PamTopologyStrategyKind::StaticVerifyOnly)
        return {PamRollbackState::AlreadyReleased,
                "Static PAM topology is not FIC-owned"};
    if (!options.managerFactory)
        return {PamRollbackState::Failed, "PAM manager factory unavailable"};
    auto manager = options.managerFactory(*capability, *services, error);
    if (!manager) return {PamRollbackState::Failed, error};
    fic::identity::pam::PamTopologyStatus status;
    // After ALT history release, an independent included provider must not
    // turn proven own-block absence into a conflict. A present orphan still
    // returns Enabled/manageable below and is never adopted or removed.
    const bool altHistory = capability->topology ==
        fic::platform::PamTopologyStrategyKind::AltTcbManaged &&
        capability->capability == fic::platform::PamCapability::PasswordHistory;
    if (!(altHistory ? manager->inspectForRelease(status, error)
                     : manager->inspect(status, error)))
        return {PamRollbackState::Conflict,
                "PAM topology cannot be classified: " + error};
    if (status.state == PamTopologyState::Enabled && status.manageable)
        return {PamRollbackState::Conflict,
                "FIC-owned PAM topology has no active journal provenance"};
    if (status.state == PamTopologyState::Disabled ||
        (status.state == PamTopologyState::Enabled && !status.manageable))
        return {PamRollbackState::AlreadyReleased,
                "No journal-backed FIC PAM topology to release"};
    return {PamRollbackState::Conflict, "PAM topology is indeterminate"};
}

} // namespace fic::rollback
