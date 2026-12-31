#include "modules/identity_access/pam/PamNopasswdloginPackageProof.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "modules/net/ssh/SshResourceLock.h"
#include "modules/net/ssh/SshMfaPolicy.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "modules/identity_access/pam/PamMfaCompatibility.h"
#include "modules/identity_access/pam/PamProviderManagedLock.h"
#include "modules/dac/sudo/SudoersAuthenticationTransaction.h"
#include "rollback/UnrecordedResourceInspection.h"
#include "rollback/RollbackExecutor.h"
#include "service/sssd/SssdTransactionCoordinator.h"
#include "rollback/ScopeTransition.h"

#include <fic/core/config/ModuleConfigFileHandler.h>
#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include "policy/registry/PolicyRegistry.h"
#include "service/ssh/SshVerifiedInputClosure.h"

#include "modules/dac/sudo/SudoersConfiguration.h"
#include "modules/dac/sudo/SudoersGlobalDefaultsTransaction.h"
#include "modules/dac/sudo/SudoProviderCapabilities.h"
#include "modules/dac/sudo/SudoersScopedDefaultsTransaction.h"
#include "modules/firewall/FirewallPolicies.h"
#include "modules/net/ssh/SshConfigFile.h"
#include "modules/net/ssh/SshManagedBlock.h"
#include "modules/net/ssh/SshRollback.h"
#include "modules/sysctl/SysctlConfiguration.h"
#include "modules/sysctl/SysctlKey.h"
#include "modules/sysctl/SysctlRuntime.h"
#include "modules/sysctl/SysctlTransaction.h"
#include "modules/sysctl/SysctlSystemd.h"
#include <fic/core/logging/Logger.h>
#include "rollback/DaemonMutationJournal.h"
#include "modules/identity_access/pam/PamPasswordTopologyCoordinator.h"
#include "rollback/PamRollback.h"
#ifdef FIC_MFA_V2_BACKEND
#include "SystemLogin.h"
#endif
#include "modules/identity_access/pam/PamProviderRollback.h"
#include "modules/identity_access/IdentityAccessPolicy.h"
#include "modules/identity_access/user_creation/UserCreationManagedTransaction.h"
#include "modules/identity_access/alt_groups/AltGroupTransaction.h"

#include <algorithm>
#include <fstream>
#include <map>
#include <mutex>
#include <utility>

namespace fic::rollback {

// Step 7F: managed provider rollback backend (fic::identity::pam).
using fic::identity::pam::PamProviderRollbackOptions;
using fic::identity::pam::PamProviderRollbackResult;
using fic::identity::pam::inspectUnrecordedPamProviderManagedState;
using fic::identity::pam::pamProviderManagedPolicyFeature;
using fic::identity::pam::pamProviderRollbackRouteForFeature;
using fic::identity::pam::undoPamProviderManagedEntry;
using fic::identity::pam::undoPamProviderManagedFlag;

namespace {

// Serializes concurrent sysctl/sudoers backend access with policy apply.
std::mutex& rollbackBackendMutex() {
    static std::mutex mutex;
    return mutex;
}

bool isDcCategoryFeature(const std::string& feature) {
    return feature == "block_usb_storage" ||
           feature == "block_printers_scanners" ||
           feature == "block_optical_drives";
}

bool isSupportedFirewallPolicy(const std::string& policyName) {
    return policyName == "block_rdp" ||
           policyName == "block_ftp" ||
           policyName == "custom_rules";
}

// Explicit whitelist: a future SUDO policy must never become automatically
// rollback-supported without its own journal integration and undo action.
// Explicit whitelist of rollback-supported SUDO policies. A NEW future SUDO
// policy never inherits rollback support: it needs its own journal
// integration and undo payload first.
bool isSupportedSudoPolicy(const std::string& policyName) {
    return policyName == "sudo_env_reset" ||
           policyName == "sudo_passwd_tries" ||
           policyName == "sudo_securepath" ||
           policyName == "sudo_timeout" ||
           policyName == "sudo_exempt_group_disable" ||
           policyName == "sudo_disable_scoped_defaults" ||
           policyName == "sudo_require_authentication";
}

// The scoped-Defaults blocker is owned through FIC_SUDO_DISABLED wrappers,
// not through a managed Defaults key, so it has its own undo path.
bool isScopedDefaultsSudoPolicy(const PolicyRef& policy) {
    return policy.moduleName == "DAC" &&
           policy.submoduleName == "SudoEdit" &&
           policy.policyName == "sudo_disable_scoped_defaults";
}

// Explicit whitelist: a future NET/SshEdit policy must never become
// automatically rollback-supported without its own journal integration and
// undo action.
bool isSupportedSshPolicy(const std::string& policyName) {
    return policyName == "ssh_port" ||
           policyName == "ssh_max_auth_tries" ||
           policyName == "ssh_root_login" ||
           policyName == "ssh_pubkey_auth" ||
           policyName == "ssh_use_pam";
}

// Explicit whitelist of the currently existing GRUB policies: a new GRUB
// policy must be explicitly enrolled together with its journal integration
// and undo action — never implicitly.
bool isSupportedGrubPolicy(const std::string& policyName) {
    return policyName == "grub_timeout" ||
           policyName == "grub_cmdline_linux" ||
           policyName == "grub_disable_recovery";
}

// Explicit whitelists: any future SSSD/Kerberos policy must never become
// automatically rollback-supported without its own journal integration and
// undo action.
bool isSupportedSssdPolicy(const std::string& policyName) {
    return policyName == "sssd_offline_credentials_expiration"||
           policyName == "sssd_cache_credentials"||policyName == "sssd_account_cache_expiration";
}

bool isSupportedKerberosPolicy(const std::string& policyName) {
    return policyName == "kerberos_ticket_lifetime";
}

bool isSupportedPamPolicy(const std::string& policyName) {
    return policyName == "disable_nopasswdlogin" ||
           policyName == "deny_empty_password_login" ||
           policyName == "enable_authentication_lockout" ||
           policyName == "enable_password_history" ||
           policyName == "enable_password_quality" ||
           // Debian 13 system MFA core: the policy is not user-activatable yet
           // (no registry registration), but resources created by the
           // production backend/tests must stay releasable through the
           // journal-backed domain.
           policyName == "mfa_required";
}

bool isSupportedUserCreationPolicy(const std::string& policyName) {
    return policyName == "user_home_base_directory" ||
           policyName == "user_create_home" ||
           policyName == "user_skeleton_directory" ||
           policyName == "user_default_shell" ||
           policyName == "user_create_private_group" ||
           policyName == "user_default_primary_group" ||
           policyName == "user_default_supplementary_groups";
}

bool isSharedLoginDefsPolicy(const PolicyRef& policy) {
    return policy.moduleName == "IDENTITY_ACCESS" &&
        (policy.submoduleName == "PASSWORD_AGING"
             ? policy.policyName == "password_min_age_days" ||
                   policy.policyName == "password_max_age_days" ||
                   policy.policyName == "password_expiration_warning_days" ||
                   policy.policyName == "regular_user_uid_min" ||
                   policy.policyName == "regular_user_uid_max"
             : policy.submoduleName == "USER_CREATION" &&
                   (policy.policyName == "user_create_home" ||
                       policy.policyName == "user_create_private_group"));
}

std::string sharedLoginDefsPathFor(const PolicyRef& policy,
                                   const RollbackExecutorDeps& deps) {
    return policy.submoduleName == "USER_CREATION"
        ? deps.userCreationPlatform.loginDefsPath.string()
        : deps.passwordAgingPlatform.loginDefsPath.string();
}

fic::identity::login_defs::IdentityLoginDefsSemantics
sharedLoginDefsSemantics(const RollbackExecutorDeps& deps) {
    fic::identity::login_defs::IdentityLoginDefsSemantics semantics;
    semantics.missingKey.minDays =
        deps.passwordAgingPlatform.missingKeySemantics.minDays;
    semantics.missingKey.maxDays =
        deps.passwordAgingPlatform.missingKeySemantics.maxDays;
    return semantics;
}

PamRollbackOptions pamOptions(const RollbackExecutorDeps& deps) {
    PamRollbackOptions options{deps.pamPlatform, deps.pamManagerFactory};
    options.jointTransition = deps.pamPasswordTopologyTransition;
    options.jointRequestedState = deps.pamPasswordRequestedState;
    options.systemMfaRelease = deps.systemMfaRelease;
    options.systemMfaPresent = deps.systemMfaPresent;
    return options;
}

MutationRollbackOutcome outcomeFromOperation(
    MutationId id,
    const std::string& resource,
    const SysctlOperationResult& operation) {
    MutationRollbackOutcome outcome;
    outcome.id = id;
    outcome.resource = resource;
    if (operation.ok && operation.conflict) {
        outcome.status = RollbackStatus::Conflict;
    } else if (operation.ok && operation.targetMissing) {
        outcome.status = RollbackStatus::NothingToDo;
    } else if (operation.ok) {
        outcome.status = RollbackStatus::Success;
    } else if (operation.conflict) {
        outcome.status = RollbackStatus::Conflict;
    } else {
        outcome.status = RollbackStatus::Failed;
    }
    outcome.message = operation.message;
    return outcome;
}

MutationRollbackOutcome undoSysctlSetting(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const UndoRemoveManagedSetting&) {
    SysctlConfigurationOptions options=deps.sysctlOptions?deps.sysctlOptions():SysctlConfigurationOptions{};
    std::string error;auto* journal=DaemonMutationJournal::instance().tryGet(error);
    if(!journal)return {record.id,record.resource,RollbackStatus::Failed,error};
    const auto released=releaseSysctlOwned(*journal,record.id,options,deps.reapplySysctl);
    for(const auto& diagnostic:released.diagnostics)Logger::log(diagnostic,logLevel::WARN,"rollback");
    return outcomeFromOperation(record.id,record.resource,released);
}

MutationRollbackOutcome undoSudoSetting(
    const RollbackExecutorDeps&,
    const MutationRecord& record,
    const UndoRemoveManagedSetting&) {
    return {record.id, record.resource, RollbackStatus::Conflict,
        "Legacy SUDO global mutation lacks shared-container ownership provenance; explicit resolution required"};
}

// True when the current sudoers graph still carries at least one
// FIC_SUDO_DISABLED wrapper of the policy. Used as the unrecorded-ownership
// proof: without an active journal record such a wrapper cannot be attributed
// and rollback must fail closed.
bool sudoScopedDefaultsOwnsWrappers(
    SudoersConfiguration& configuration,
    const std::string& policyName) {
    fic::sudoers::ScopedDefaultsTransaction transaction(configuration, policyName);
    std::vector<fic::sudoers::ScopedDefaultsTransaction::OwnedWrapper> inventory;
    std::string error;
    // A malformed marker structure also counts as "owns something we cannot
    // attribute" and therefore fails closed.
    if (!transaction.globalInventory(inventory, error)) {
        return true;
    }
    for (const auto& owned : inventory) {
        if (owned.wrapper.policy == policyName) {
            return true;
        }
    }
    return false;
}

// SUDO scoped-Defaults ownership-release undo: unwraps only the FIC-owned
// wrappers of the policy that the journal payload proves. Wrappers that
// disappeared externally are an already released subset and are never
// reconstructed; an unknown id or drifted markers are a Conflict.
MutationRollbackOutcome undoSudoScopedDefaults(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const fic::rollback::UndoReleaseSudoScopedDefaults& undo) {
    // The SHARED SUDO mutation mutex, matching the apply path.
    const std::lock_guard<std::mutex> lock(SudoersConfiguration::mutationMutex());

    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;

    SudoersConfigurationOptions options = deps.sudoersOptions
        ? deps.sudoersOptions()
        : SudoersConfigurationOptions{};
    SudoersConfiguration configuration(options);
    std::string error;
    auto* journal = DaemonMutationJournal::instance().tryGet(error);
    if (!journal || !fic::sudoers::GlobalDefaultsTransaction(options, *journal).verifyNoOwnedSetting("", error, true)) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "Shared SUDO global ownership is not proven: " + error;
        return outcome;
    }
    if (!configuration.load(error)) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "Не удалось проанализировать sudoers: " + error;
        return outcome;
    }

    // Ownership release over the whole graph. The payload proves each wrapper
    // by id AND payload digest, so a hand-edited body becomes a Conflict with
    // zero writes instead of silently activated foreign content.
    fic::sudoers::ScopedDefaultsTransaction transaction(
        configuration, undo.policyName);
    fic::sudoers::SudoScopedDefaultsHooks hooks;
    hooks.validate = [&configuration](std::string& e) {
        return configuration.validateConfiguration(e);
    };
    hooks.reloadAndVerify = [&configuration](std::string& e) {
        return configuration.load(e);
    };
    const std::vector<fic::rollback::SudoScopedDefaultsWrapperProof> proofs(
        undo.targetProofs.begin(), undo.targetProofs.end());
    bool authenticationRequested = false, scopedRequested = false;
    if (!deps.sudoRequestedState || !deps.sudoRequestedState(authenticationRequested, scopedRequested, error) ||
        !fic::sudoers::AuthenticationTransaction(options, *journal).verifyOwnership(error) ||
        !fic::sudoers::guardScopedAuthenticationRelease(configuration, proofs, authenticationRequested, error)) {
        outcome.status = RollbackStatus::Conflict;
        outcome.message = "Scoped release refused: " + error;
        return outcome;
    }
    const fic::sudoers::SudoScopedDefaultsTransactionResult restoration =
        transaction.release(proofs, hooks);
    outcome.message = restoration.operation.message;
    for (const std::string& diagnostic : restoration.operation.diagnostics) {
        outcome.message += ". " + diagnostic;
    }
    // Success and NothingToDo are security-sensitive RESOLUTIONS, not just
    // reports: Success marks the journal record resolved, and NothingToDo
    // proves the wrappers are gone. Both are only valid for the graph that was
    // actually loaded, so @includedir membership is re-proved before the
    // status is decided. A brand-new member may carry a copied FIC wrapper
    // that no capture path knows about.
    if (deps.beforeSudoRollbackTopologyGuard) {
        deps.beforeSudoRollbackTopologyGuard();
    }
    std::string topologyError;
    if (!fic::sudoers::GlobalDefaultsTransaction(options, *journal).verifyNoOwnedSetting("", topologyError, true)) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "Shared SUDO global ownership changed during scoped rollback: " + topologyError;
        return outcome;
    }
    if (!configuration.verifyIncludedDirectoryTopologyUnchanged(topologyError)) {
        outcome.status = RollbackStatus::Failed;
        outcome.message =
            "топология @includedir изменилась, rollback не разрешён: " +
            topologyError;
        return outcome;
    }
    if (restoration.operation.conflict) {
        outcome.status = RollbackStatus::Conflict;
    } else if (restoration.ok() && restoration.operation.targetMissing) {
        outcome.status = RollbackStatus::NothingToDo;
    } else if (restoration.ok()) {
        outcome.status = RollbackStatus::Success;
    } else {
        // A PARTIAL release (one wrapper unwrapped, another still wrapped) must
        // never be reported as a completed rollback: Failed/RollbackFailed keeps
        // the journal record active so the provenance is preserved.
        outcome.status = RollbackStatus::Failed;
        if (fic::sudoers::leavesOwnedState(restoration.filesystemState)) {
            outcome.message +=
                ". Часть обёрток не восстановлена; владение остаётся за "
                "активной записью journal";
        }
    }
    return outcome;
}

// GRUB ownership-release undo: dispatches to the topology-specific backend
// (owned drop-in vs ALT EOF managed block) through the SHARED GRUB backend
// mutex — the same lock the apply path holds. No distro switches here.
MutationRollbackOutcome undoGrubSetting(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const UndoRemoveGrubManagedSetting& undo) {
    const std::lock_guard<std::mutex> lock(grubBackendMutex());

    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;
    if (!deps.grubOptions) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "GRUB rollback backend не настроен";
        return outcome;
    }
    const GrubRollbackResult result =
        undoGrubManagedSetting(deps.grubOptions(), undo);
    if (result.ok) {
        outcome.status = RollbackStatus::Success;
    } else if (result.nothingToDo) {
        outcome.status = RollbackStatus::NothingToDo;
    } else if (result.conflict) {
        outcome.status = RollbackStatus::Conflict;
    } else {
        outcome.status = RollbackStatus::Failed;
    }
    outcome.message = result.message;
    for (const std::string& diagnostic : result.diagnostics) {
        outcome.message += ". " + diagnostic;
    }
    return outcome;
}

MutationRollbackOutcome undoSshManagedPolicy(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const UndoRemoveSshManagedPolicy& undo) {
    const std::lock_guard<std::mutex> lock(rollbackBackendMutex());

    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;
    if (!deps.sshOptions) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "SSH rollback backend не настроен";
        return outcome;
    }
    SshRollbackOptions options = deps.sshOptions();
    if(options.verifiedRelease) {
        std::string error;
        options.journal=DaemonMutationJournal::instance().tryGet(error);
        options.mutationId=record.id;options.releaseContext=deps.sshReleaseContext;
        options.remainingRequestedState=[&deps,name=record.policy.policyName](auto& selections,auto& detail) {
            if(!deps.sshRequestedState){detail="authoritative remaining SSH selections unavailable";return false;}
            return deps.sshRequestedState(name,selections,detail);
        };
    }
    if (options.executables == nullptr || options.configPath.empty()) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "SSH rollback backend настроен неполно: путь к "
                          "sshd_config или resolver executables не задан";
        return outcome;
    }

    const SshRollbackResult result = undoSshManagedPolicyMutation(options, undo);
    outcome.awaitingPolicyDisable=result.ok&&options.verifiedRelease&&options.releaseContext==SshReleaseContext::PolicyDisable;
    outcome.message = result.message;
    if (result.ok) {
        outcome.status = RollbackStatus::Success;
    } else if (result.nothingToDo) {
        // The recorded mutation is already factually rolled back (e.g. a
        // crash after a successful undo but before the journal update).
        outcome.status = RollbackStatus::NothingToDo;
    } else if (result.conflict) {
        outcome.status = RollbackStatus::Conflict;
    } else {
        outcome.status = RollbackStatus::Failed;
    }
    return outcome;
}

MutationRollbackOutcome undoFirewallPolicyMutation(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const UndoRemoveFirewallPolicy& undo) {
    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;
    if (!deps.undoFirewallPolicy) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "FIREWALL undo backend не настроен";
        return outcome;
    }
    std::string error;
    if (!deps.undoFirewallPolicy(undo.policyName, error)) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "Не удалось удалить managed firewall policy '" +
                          undo.policyName + "': " + error;
        return outcome;
    }
    outcome.status = RollbackStatus::Success;
    outcome.message = "Managed firewall policy '" + undo.policyName +
                      "' удалена из nftables";
    return outcome;
}

MutationRollbackOutcome undoKerberosScalarMutation(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const UndoRestoreKerberosScalar& undo) {
    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;
    if (!deps.kerberosOptions) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = "Kerberos rollback backend не настроен";
        return outcome;
    }
    const KerberosRollbackResult result = undoKerberosScalar(
        deps.kerberosOptions(), undo);
    outcome.status = result.conflict
        ? RollbackStatus::Conflict
        : (result.nothingToDo ? RollbackStatus::NothingToDo
                              : (result.ok ? RollbackStatus::Success
                                           : RollbackStatus::Failed));
    outcome.message = result.message;
    return outcome;
}

MutationRollbackOutcome mapPamProviderRollbackResult(
    const PamProviderRollbackResult& result,
    MutationRollbackOutcome& outcome) {
    if (result.ok && result.nothingToDo) {
        outcome.status = RollbackStatus::NothingToDo;
    } else if (result.ok) {
        outcome.status = RollbackStatus::Success;
    } else if (result.conflict) {
        outcome.status = RollbackStatus::Conflict;
    } else {
        outcome.status = RollbackStatus::Failed;
    }
    outcome.message = result.message;
    return outcome;
}

// Step 7F backend wrappers: the typed PamProviderRollbackResult is mapped
// here (status mapping / journal lifecycle stay in the executor; the PAM
// physical proof lives in the dedicated backend).
MutationRollbackOutcome undoPamProviderManagedEntryMutation(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const UndoRemovePamProviderManagedEntry& undo) {
    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;
    PamProviderRollbackOptions options;
    options.platform = deps.pamPlatform;
    std::string journalError;
    MutationJournal* journal =
        DaemonMutationJournal::instance().tryGet(journalError);
    if (journal == nullptr) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = journalError.empty()
            ? "Mutation journal недоступен"
            : journalError;
        return outcome;
    }
    const PamProviderRollbackResult result =
        undoPamProviderManagedEntry(options, *journal, record, undo);
    return mapPamProviderRollbackResult(result, outcome);
}

MutationRollbackOutcome undoPamProviderManagedFlagMutation(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record,
    const UndoRemovePamProviderManagedFlag& undo) {
    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;
    PamProviderRollbackOptions options;
    options.platform = deps.pamPlatform;
    std::string journalError;
    MutationJournal* journal =
        DaemonMutationJournal::instance().tryGet(journalError);
    if (journal == nullptr) {
        outcome.status = RollbackStatus::Failed;
        outcome.message = journalError.empty()
            ? "Mutation journal недоступен"
            : journalError;
        return outcome;
    }
    const PamProviderRollbackResult result =
        undoPamProviderManagedFlag(options, *journal, record, undo);
    return mapPamProviderRollbackResult(result, outcome);
}

MutationRollbackOutcome undoMutation(
    const RollbackExecutorDeps& deps,
    const MutationRecord& record) {
    if (record.undo.backend == MutationBackend::PamSuppression) {
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        if (!journal || deps.pamPlatform.passwordlessLoginTargets.empty()) {
            return {record.id, record.resource, RollbackStatus::Failed,
                    error.empty() ? "PAM suppression release route unavailable" : error};
        }
        auto options = fic::identity::pam::productionNopasswdloginOptions(deps.pamPlatform);
        fic::identity::pam::PamNopasswdloginTransaction transaction(std::move(options), *journal);
        const bool success = transaction.release(record, error);
        return {record.id, record.resource, success ? RollbackStatus::Success : RollbackStatus::Failed,
                success ? "PAM suppression ownership released" : error};
    }
    if (record.undo.backend == MutationBackend::AltGroups) {
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        const bool released = deps.userCreationPlatform.altGroupPolicies && journal &&
            fic::identity::alt_groups::release(record, *journal, error);
        return {record.id, record.resource, released ? RollbackStatus::Success : RollbackStatus::Failed,
                released ? "ALT group policy ownership released" :
                    (error.empty() ? "ALT group policy rollback is unavailable" : error)};
    }
    if (std::holds_alternative<UndoReleaseSudoGlobalDefault>(record.undo.payload)) {
        const std::lock_guard<std::mutex> lock(SudoersConfiguration::mutationMutex());
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        if (!journal || !deps.sudoersOptions)
            return {record.id, record.resource, RollbackStatus::Failed,
                    error.empty() ? "SUDO journal or route unavailable" : error};
        fic::sudoers::GlobalDefaultsTransaction transaction(deps.sudoersOptions(), *journal);
        const auto released = transaction.release(record);
        const auto status = released.conflict ? RollbackStatus::Conflict
            : !released.ok ? RollbackStatus::Failed
            : released.targetMissing && !released.changed ? RollbackStatus::NothingToDo
            : RollbackStatus::Success;
        return {record.id, record.resource, status, released.message};
    }
    if (std::holds_alternative<UndoRemoveDisplayManagerBlock>(record.undo.payload)) {
        return {record.id, record.resource, RollbackStatus::Unsupported, "DM block requires verified joint release"};
    }
    if (std::holds_alternative<UndoRestoreDesktopScalar>(record.undo.payload) ||
        std::holds_alternative<UndoOwnDesktopArtifact>(record.undo.payload)) {
        return {record.id, record.resource, RollbackStatus::Unsupported,
            "DE shared resource requires the joint policy-owner release route; individual record close is refused"};
    }
    if (const auto* setting =
            std::get_if<UndoRemoveManagedSetting>(&record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Sysctl) {
            return undoSysctlSetting(deps, record, *setting);
        }
        if (record.undo.backend == MutationBackend::Sudo) {
            return undoSudoSetting(deps, record, *setting);
        }
    }
    if (const auto* auth = std::get_if<UndoReleaseSudoAuthentication>(&record.undo.payload)) {
        const std::lock_guard<std::mutex> lock(SudoersConfiguration::mutationMutex());
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        if (!journal || !deps.sudoersOptions) return {record.id, record.resource, RollbackStatus::Failed, error};
        fic::sudoers::AuthenticationHooks hooks;
        hooks.requestedScopedState = [&](bool& scoped, std::string& e) {
            bool authentication;
            return deps.sudoRequestedState && deps.sudoRequestedState(authentication, scoped, e);
        };
        const auto release = fic::sudoers::AuthenticationTransaction(deps.sudoersOptions(), *journal, hooks).release(*auth);
        const auto status = release.ok ? (release.targetMissing ? RollbackStatus::NothingToDo : RollbackStatus::Success)
            : (release.conflict ? RollbackStatus::Conflict : RollbackStatus::Failed);
        return {record.id, record.resource, status, release.message};
    }
    if (const auto* scopedDefaults =
            std::get_if<UndoReleaseSudoScopedDefaults>(&record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Sudo) {
            return undoSudoScopedDefaults(deps, record, *scopedDefaults);
        }
    }
    if (const auto* sshPolicy =
            std::get_if<UndoRemoveSshManagedPolicy>(&record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Ssh) {
            return undoSshManagedPolicy(deps, record, *sshPolicy);
        }
    }
    if (std::get_if<UndoRemoveUserCreationManagedPolicy>(
            &record.undo.payload)) {
        if (record.undo.backend == MutationBackend::UserCreation) {
            MutationRollbackOutcome outcome;
            outcome.id = record.id;
            outcome.resource = record.resource;
            std::string journalError;
            MutationJournal* journal =
                DaemonMutationJournal::instance().tryGet(journalError);
            if (journal == nullptr) {
                outcome.status = RollbackStatus::Failed;
                outcome.message = journalError;
                return outcome;
            }
            const std::lock_guard<std::mutex> lock(
                IdentityAccessPolicy::configurationMutex());
            std::string error;
            const auto result =
                fic::identity::user_creation::releaseManagedPolicy(
                    deps.userCreationPlatform, record, *journal, error);
            outcome.status = result ==
                    fic::identity::user_creation::ReleaseStatus::Success
                ? RollbackStatus::Success
                : result == fic::identity::user_creation::ReleaseStatus::NothingToDo
                    ? RollbackStatus::NothingToDo
                    : result == fic::identity::user_creation::ReleaseStatus::Conflict
                        ? RollbackStatus::Conflict : RollbackStatus::Failed;
            outcome.message = error.empty() ? "USER_CREATION ownership released"
                                            : error;
            return outcome;
        }
    }
    if (std::get_if<UndoRemoveIdentityLoginDefsManagedPolicy>(
            &record.undo.payload)) {
        if (record.undo.backend == MutationBackend::IdentityLoginDefs) {
            MutationRollbackOutcome outcome;
            outcome.id = record.id;
            outcome.resource = record.resource;
            std::string journalError;
            MutationJournal* journal =
                DaemonMutationJournal::instance().tryGet(journalError);
            if (journal == nullptr) {
                outcome.status = RollbackStatus::Failed;
                outcome.message = journalError;
                return outcome;
            }
            const std::lock_guard<std::mutex> lock(
                IdentityAccessPolicy::configurationMutex());
            std::string error;
            const auto result = fic::identity::login_defs::releaseManagedPolicy(
                sharedLoginDefsPathFor(record.policy, deps), record, *journal,
                sharedLoginDefsSemantics(deps), error);
            outcome.status =
                result == fic::identity::login_defs::ReleaseStatus::Success
                ? RollbackStatus::Success
                : result == fic::identity::login_defs::ReleaseStatus::
                        NothingToDo
                    ? RollbackStatus::NothingToDo
                    : result == fic::identity::login_defs::ReleaseStatus::
                            Conflict
                        ? RollbackStatus::Conflict : RollbackStatus::Failed;
            outcome.message = error.empty()
                ? "shared login.defs ownership released"
                : error;
            return outcome;
        }
    }
    if (const auto* grubSetting =
            std::get_if<UndoRemoveGrubManagedSetting>(&record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Grub) {
            return undoGrubSetting(deps, record, *grubSetting);
        }
    }
    if (std::get_if<UndoRemoveSssdManagedSetting>(&record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Sssd) {
            MutationRollbackOutcome outcome;
            outcome.id=record.id;outcome.resource=record.resource;outcome.status=RollbackStatus::Failed;
            outcome.message="Legacy SSSD ownership is retained; no production legacy writer/restart fallback";
            return outcome;
        }
    }
    if (const auto* kerberosScalar =
            std::get_if<UndoRestoreKerberosScalar>(&record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Kerberos) {
            return undoKerberosScalarMutation(deps, record, *kerberosScalar);
        }
    }
    if (const auto* pam =
            std::get_if<UndoDisablePamCapability>(&record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Pam) {
            MutationRollbackOutcome outcome;
            outcome.id = record.id;
            outcome.resource = record.resource;
            const PamRollbackResult result =
                undoPamCapability(pamOptions(deps), record.id, *pam);
            outcome.status = result.state == PamRollbackState::Released
                ? RollbackStatus::Success
                : result.state == PamRollbackState::AlreadyReleased
                    ? RollbackStatus::NothingToDo
                    : result.state == PamRollbackState::Conflict
                        ? RollbackStatus::Conflict : RollbackStatus::Failed;
            outcome.message = result.message;
            return outcome;
        }
    }
    if (const auto* providerEntry = std::get_if<UndoRemovePamProviderManagedEntry>(
            &record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Pam) {
            return undoPamProviderManagedEntryMutation(deps, record,
                                                       *providerEntry);
        }
    }
    if (const auto* providerFlag = std::get_if<UndoRemovePamProviderManagedFlag>(
            &record.undo.payload)) {
        if (record.undo.backend == MutationBackend::Pam) {
            return undoPamProviderManagedFlagMutation(deps, record,
                                                      *providerFlag);
        }
    }
    if (const auto* container = std::get_if<UndoOwnPamProviderContainer>(
            &record.undo.payload)) {
        (void)container;
        // The container provenance is NEVER a user-policy rollback action
        // (Step 7F §46): it is resolved as part of the release of the last
        // provider entry/flag (inside PamProviderRollback) and by the
        // package-release final sweep. A container record surfacing in the
        // per-policy dispatch is a journal identity error — fail closed.
        MutationRollbackOutcome outcome;
        outcome.id = record.id;
        outcome.resource = record.resource;
        outcome.status = RollbackStatus::Unsupported;
        outcome.message =
            "UndoOwnPamProviderContainer не является пользовательской "
            "policy rollback операцией; container provenance разрешается "
            "только внутри release последнего provider entry/flag или "
            "package release final sweep";
        return outcome;
    }
    if (const auto* firewallPolicy =
            std::get_if<UndoRemoveFirewallPolicy>(&record.undo.payload)) {
        return undoFirewallPolicyMutation(deps, record, *firewallPolicy);
    }
    MutationRollbackOutcome outcome;
    outcome.id = record.id;
    outcome.resource = record.resource;
    outcome.status = RollbackStatus::Unsupported;
    outcome.message = "Undo action не поддерживается rollback executor'ом";
    return outcome;
}

RollbackReport provenanceUnavailable(const PolicyRef& policy) {
    RollbackReport report;
    report.status = RollbackStatus::Unsupported;
    report.message = "Rollback provenance unavailable for legacy-applied policy " +
                     formatPolicyRef(policy) +
                     ". Automatic rollback is not possible.";
    return report;
}

} // namespace

std::string rollbackStatusToString(RollbackStatus status) {
    switch (status) {
    case RollbackStatus::Success: return "success";
    case RollbackStatus::NothingToDo: return "nothing_to_do";
    case RollbackStatus::Conflict: return "conflict";
    case RollbackStatus::Unsupported: return "unsupported";
    case RollbackStatus::Failed: return "failed";
    case RollbackStatus::Partial: return "partial";
    }
    return "unknown";
}

RollbackEnrollment rollbackEnrollment(const PolicyRef& policy) {
    if (policy == fic::identity::alt_groups::ldapPolicy || policy == fic::identity::alt_groups::rolePolicy) {
        return RollbackEnrollment::Supported;
    }
    if (policy.moduleName == "OSS" && policy.submoduleName == "DisplayManager") {
        if (policy.policyName == "controlled_display_managers" || policy.policyName == "absence_of_uncontrolled_display_managers") return RollbackEnrollment::NotEnrolled;
        if (policy.policyName == "disable_autologin") return RollbackEnrollment::Supported;
        return RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "OSS" && policy.submoduleName == "DesktopEnvironment") {
        if (policy.policyName == "controlled_desktop_environments" ||
            policy.policyName == "absence_of_uncontrolled_desktop_environments" ||
            policy.policyName == "disable_kde_lock_screen_media_controls")
            return RollbackEnrollment::NotEnrolled;
        if (policy.policyName == "screenlock_timeout") return RollbackEnrollment::Supported;
        return RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "SYSCTL") {
        return RollbackEnrollment::Supported;
    }
    if (policy.moduleName == "DAC" &&
        policy.submoduleName == "Mode_and_Owner") {
        return RollbackEnrollment::NotEnrolled;
    }
    if (policy.moduleName == "DAC" && policy.submoduleName == "SudoEdit") {
        return isSupportedSudoPolicy(policy.policyName)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "FIREWALL" && policy.submoduleName == "HostFiltering") {
        if (policy.policyName == "incident_quarantine") {
            // This setting controls exceptions, never the mandatory profile.
            // Its status can be changed without an ordinary kernel undo.
            return RollbackEnrollment::NotEnrolled;
        }
        if (policy.policyName == "exclusive_firewall_control") {
            return RollbackEnrollment::Unsupported;
        }
        // No default-positive enrollment for unknown firewall policies.
        return isSupportedFirewallPolicy(policy.policyName)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "NET" && policy.submoduleName == "SshEdit") {
        // No default-positive enrollment for unknown SSH policies: the shared
        // main sshd_config must only be rolled back through the recorded
        // reverse delta of an integrated policy.
        return (isSupportedSshPolicy(policy.policyName) || policy.policyName == sshMfaPolicy)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "OSS" && policy.submoduleName == "Fstab") {
        // Known policies intentionally preserve fstab and mount state on disable.
        // Future policies require an explicit lifecycle decision.
        const bool nonReverting =
            policy.policyName == "fstab_tmp_profile" ||
            policy.policyName == "fstab_var_tmp_profile" ||
            policy.policyName == "fstab_dev_shm_profile" ||
            policy.policyName == "fstab_home_profile" ||
            policy.policyName == "fstab_removable_media_profile" ||
            policy.policyName == "fstab_var_log_secure_options" ||
            policy.policyName == "fstab_var_log_audit_secure_options" ||
            policy.policyName == "fstab_boot_profile" ||
            policy.policyName == "fstab_boot_efi_profile" ||
            policy.policyName == "fstab_srv_profile" ||
            policy.policyName == "fstab_opt_profile";
        return nonReverting ? RollbackEnrollment::NotEnrolled
                            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "OSS" && policy.submoduleName == "Grub") {
        // Explicit whitelist: a new GRUB policy needs its own journal
        // integration and undo payload before it becomes rollback-supported.
        return isSupportedGrubPolicy(policy.policyName)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "SSSD") {
        return isSupportedSssdPolicy(policy.policyName)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "KERBEROS") {
        return isSupportedKerberosPolicy(policy.policyName)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "PAM") {
        return isSupportedPamPolicy(policy.policyName)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "USER_CREATION") {
        return isSupportedUserCreationPolicy(policy.policyName)
            ? RollbackEnrollment::Supported
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "PASSWORD_AGING") {
        // Static enrollment: the five scalar login.defs policies own their
        // managed state through the shared IdentityLoginDefs backend; the
        // two operational policies mutate live account state (chage) and
        // stay outside the journal-backed rollback this stage. Unknown
        // future PASSWORD_AGING policies never get a default-positive
        // enrollment.
        const bool scalar =
            policy.policyName == "password_min_age_days" ||
            policy.policyName == "password_max_age_days" ||
            policy.policyName == "password_expiration_warning_days" ||
            policy.policyName == "regular_user_uid_min" ||
            policy.policyName == "regular_user_uid_max";
        const bool operational =
            policy.policyName == "password_aging_apply_to_existing_accounts" ||
            policy.policyName == "password_aging_enforce_for_root";
        return scalar ? RollbackEnrollment::Supported
            : operational ? RollbackEnrollment::NotEnrolled
                          : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "DC" && policy.submoduleName == "DeviceControl") {
        return isDcCategoryFeature(policy.policyName)
            ? RollbackEnrollment::NotEnrolled
            : RollbackEnrollment::Unsupported;
    }
    if (policy.moduleName == "GLOBAL" && policy.submoduleName == "lock_settings" &&
        policy.policyName == "lock_exempt_fic_members")
        return RollbackEnrollment::NotEnrolled; // Configuration flag; no inverse OS mutation.
    return RollbackEnrollment::NotEnrolled;
}

RollbackEnrollment effectiveRollbackEnrollment(const PolicyRef& policy,
                                               const RollbackExecutorDeps& deps) {
    if (policy == fic::identity::alt_groups::ldapPolicy || policy == fic::identity::alt_groups::rolePolicy) {
        return deps.userCreationPlatform.altGroupPolicies ? RollbackEnrollment::Supported
                                                          : RollbackEnrollment::NotEnrolled;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "USER_CREATION" &&
        policy.policyName == "user_default_supplementary_groups" &&
        deps.userCreationPlatform.supplementaryGroupsProvider ==
            fic::platform::UserSupplementaryGroupsProviderKind::Unsupported) {
        return RollbackEnrollment::NotEnrolled;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "PAM") {
        // PAM submodule: evaluate the Step 7F contextual managed-provider
        // route BEFORE the static PAM whitelist, because the static branch
        // answers Unsupported for every non-capability PAM policy. The
        // routing proof is the SAME typed helper the apply path uses
        // (pamProviderManagedEntryPlacement via
        // pamProviderRollbackRouteForFeature) — there is no third whitelist.
        const fic::platform::PamPolicyFeature* feature =
            pamProviderManagedPolicyFeature(policy.policyName);
        if (feature != nullptr) {
            PamProviderRollbackOptions options;
            options.platform = deps.pamPlatform;
            std::string routeMessage;
            if (pamProviderRollbackRouteForFeature(options, *feature,
                                                   routeMessage)
                    .has_value()) {
                return RollbackEnrollment::Supported;
            }
            // A known managed policy whose route is ABSENT on the current
            // platform (D12 pwhistory ModuleArguments, ALT pwhistory
            // AltTcbManaged) keeps its legacy disable behavior:
            // NotEnrolled, never a disable-refusing Unsupported.
            return RollbackEnrollment::NotEnrolled;
        }
        // Unknown future PAM policies keep the exact static answer
        // (Unsupported refuses the disable fail-closed — never a silent
        // default-positive enrollment).
        return rollbackEnrollment(policy);
    }
    // All non-PAM policies keep their static enrollment exactly as before.
    return rollbackEnrollment(policy);
}

namespace {

// Fail-safe provenance check for a supported policy without active journal
// records: the FIC-owned artifact must not contain the policy resource.
RollbackReport checkUnrecordedOwnership(
    const PolicyRef& policy,
    const std::string& resourceHint,
    const RollbackExecutorDeps& deps,
    MutationJournal* journal) {
    RollbackReport report;
    report.status = RollbackStatus::NothingToDo;
    report.message = "Active mutation records отсутствуют; FIC не владеет "
                     "изменениями этой политики";
    if (policy == fic::identity::alt_groups::ldapPolicy || policy == fic::identity::alt_groups::rolePolicy) {
        return report;
    }

    std::string inspectionError;
    const auto inspection=inspectUnrecordedResource(policy,deps,*journal,inspectionError);
    if(inspection==UnrecordedResourceState::UnprovenOwnership) {
        report=provenanceUnavailable(policy);report.message+=" "+inspectionError;return report;
    }
    if(inspection==UnrecordedResourceState::Error) {
        report.status=RollbackStatus::Failed;report.message=inspectionError;return report;
    }
    if(inspection==UnrecordedResourceState::ProvenEmpty) {
        report.message="No active domain ownership; physical FIC artifacts and staging are proven absent";
        return report;
    }


    if (policy.moduleName == "IDENTITY_ACCESS" &&
        isSharedLoginDefsPolicy(policy)) {
        // Shared /etc/login.defs backend no-record guard: an owned
        // same-policy sub-block without an active journal record is
        // unattributable owned state and must fail closed; a malformed
        // FIC container fails closed too.
        std::string error;
        const auto status = fic::identity::login_defs::inspectUnrecordedState(
            sharedLoginDefsPathFor(policy, deps), policy, *journal, error);
        report.status = status ==
                fic::identity::login_defs::InspectStatus::NothingToDo
            ? RollbackStatus::NothingToDo
            : status == fic::identity::login_defs::InspectStatus::Conflict
                ? RollbackStatus::Conflict : RollbackStatus::Failed;
        report.message = error.empty()
            ? "Active mutation records отсутствуют; FIC-owned sub-block в "
              "login.defs отсутствует"
            : error;
        return report;
    }

    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "USER_CREATION") {
        fic::identity::user_creation::PolicyRoute route;
        std::string error;
        if (!fic::identity::user_creation::policyRoute(
                deps.userCreationPlatform, policy.policyName, route, error)) {
            report.status = RollbackStatus::Failed;
            report.message = error;
            return report;
        }
        AtomicTargetState snapshot;
        if (!AtomicFileWriter::captureTargetState(route.path, snapshot, &error)) {
            report.status = RollbackStatus::Failed;
            report.message = error;
            return report;
        }
        fic::identity::user_creation::ManagedConfigModel model;
        if (!fic::identity::user_creation::parseManagedConfig(
                snapshot.content, route.kind, model, error)) {
            report.status = RollbackStatus::Conflict;
            report.message = error;
            return report;
        }
        if (fic::identity::user_creation::findPolicyBlock(
                model, policy.policyName) != nullptr) {
            report.status = RollbackStatus::Conflict;
            report.message = "USER_CREATION FIC block exists without journal provenance";
        }
        return report;
    }

    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "PAM" &&
        pamProviderManagedPolicyFeature(policy.policyName) != nullptr) {
        // Step 7F no-journal guard (§58): a managed provider policy without
        // an active journal record must not have orphan physical FIC state.
        // Orphan markers are never adopted and never removed. This branch
        // MUST come before the generic capability inspector: capability
        // inspectors only understand enable_* policy names, so a managed
        // provider option policy that falls into the generic branch would
        // silently lose the no-record/orphan check.
        PamProviderRollbackOptions options;
        options.platform = deps.pamPlatform;
        const PamProviderRollbackResult result =
            inspectUnrecordedPamProviderManagedState(options,
                                                     policy.policyName);
        report.status = result.ok && result.nothingToDo
            ? RollbackStatus::NothingToDo
            : result.conflict ? RollbackStatus::Conflict
                              : RollbackStatus::Failed;
        report.message = result.message;
        return report;
    }

    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "PAM") {
        const PamRollbackResult result = inspectUnrecordedPamCapability(
            pamOptions(deps), policy.policyName);
        report.status = result.state == PamRollbackState::AlreadyReleased
            ? RollbackStatus::NothingToDo
            : result.state == PamRollbackState::Conflict
                ? RollbackStatus::Conflict : RollbackStatus::Failed;
        report.message = result.message;
        return report;
    }

    if (policy.moduleName == "SYSCTL") {
        if (resourceHint.empty()) {
            return provenanceUnavailable(policy);
        }
        SysctlConfigurationOptions options = deps.sysctlOptions
            ? deps.sysctlOptions()
            : SysctlConfigurationOptions{};
        SysctlConfiguration configuration(options);
        std::string error;
        if (!configuration.loadManaged(error)) {
            report.status = RollbackStatus::Failed;
            report.message = "Не удалось проанализировать конфигурацию sysctl: " + error;
            return report;
        }
        // Legacy provenance check uses the FIC managed artifact content, not
        // the effective source: an entry shadowed by an external file is
        // still FIC-owned persistent state and must not be silently kept.
        const SysctlValueObservation managed =
            configuration.inspectManagedValue(resourceHint);
        if (managed.found) {
            return provenanceUnavailable(policy);
        }
        return report;
    }
    if (policy.moduleName == "DAC" && policy.submoduleName == "SudoEdit" && policy.policyName == fic::sudoers::kAuthenticationPolicy) {
        const std::lock_guard<std::mutex> lock(SudoersConfiguration::mutationMutex());
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        if (!journal || !deps.sudoersOptions ||
            !fic::sudoers::AuthenticationTransaction(deps.sudoersOptions(), *journal).verifyOwnership(error)) return provenanceUnavailable(policy);
        return report;
    }
    if (isScopedDefaultsSudoPolicy(policy)) {
        const std::lock_guard<std::mutex> lock(SudoersConfiguration::mutationMutex());
        // Provenance for the scoped-Defaults blocker lives in the
        // FIC_SUDO_DISABLED wrappers inside the foreign sudoers files: a
        // wrapper of this policy without an active journal record is
        // unattributable owned state and must fail closed. Absent wrappers
        // prove that FIC owns nothing there.
        SudoersConfigurationOptions options = deps.sudoersOptions
            ? deps.sudoersOptions()
            : SudoersConfigurationOptions{};
        SudoersConfiguration configuration(options);
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        if (!journal || !fic::sudoers::GlobalDefaultsTransaction(options, *journal).verifyNoOwnedSetting("", error, true)) {
            RollbackReport report;
            report.status = RollbackStatus::Failed;
            report.message = "Shared SUDO global ownership is not proven: " + error;
            return report;
        }
        if (!configuration.load(error)) {
            RollbackReport report;
            report.status = RollbackStatus::Failed;
            report.message = "Не удалось проанализировать sudoers: " + error;
            return report;
        }
        if (sudoScopedDefaultsOwnsWrappers(configuration, policy.policyName)) {
            return provenanceUnavailable(policy);
        }
        RollbackReport report;
        report.status = RollbackStatus::NothingToDo;
        report.message = "Active mutation records отсутствуют; обёртки "
                         "FIC_SUDO_DISABLED политики отсутствуют";
        return report;
    }
    if (policy.moduleName == "DAC" && policy.submoduleName == "SudoEdit") {
        const std::lock_guard<std::mutex> lock(SudoersConfiguration::mutationMutex());
        if (resourceHint.empty()) {
            return provenanceUnavailable(policy);
        }
        SudoersConfigurationOptions options = deps.sudoersOptions
            ? deps.sudoersOptions()
            : SudoersConfigurationOptions{};
        SudoersConfiguration configuration(options);
        std::string error;
        if (!configuration.load(error)) {
            report.status = RollbackStatus::Failed;
            report.message = "Не удалось проанализировать sudoers: " + error;
            return report;
        }
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        if (!journal) return provenanceUnavailable(policy);
        fic::sudoers::GlobalDefaultsTransaction transaction(options, *journal);
        if (!transaction.verifyNoOwnedSetting(resourceHint, error)) {
            return provenanceUnavailable(policy);
        }
        return report;
    }
    if (policy.moduleName == "NET" && policy.submoduleName == "SshEdit") {
        SshRollbackOptions options = deps.sshOptions
            ? deps.sshOptions()
            : SshRollbackOptions{};
        if (options.executables == nullptr || options.configPath.empty()) {
            RollbackReport report;
            report.status = RollbackStatus::Failed;
            report.message = "SSH rollback backend настроен неполно: путь к "
                             "sshd_config или resolver executables не задан";
            return report;
        }
        SshConfigFileHandler handler(options.configPath.string());
        if (!handler.loadConfig()) {
            RollbackReport report;
            report.status = RollbackStatus::Failed;
            report.message = "Не удалось проанализировать sshd_config: " +
                             options.configPath.string();
            return report;
        }
        // Provenance for SSH lives in the FIC markers of the main
        // sshd_config itself: a managed policy sub-block or a FIC_DISABLED
        // wrapper of this policy without an active journal record is
        // unattributable owned state and must fail closed. Absent markers
        // prove that FIC owns nothing there.
        SshManagedModel model;
        std::string modelError;
        if (parseSshManagedModel(handler.lines(), model, modelError) !=
            SshManagedParseStatus::Ok) {
            RollbackReport report;
            report.status = RollbackStatus::Failed;
            report.message = "Структура FIC-маркеров sshd_config повреждена: " +
                             modelError;
            return report;
        }
        if (sshManagedModelHasPolicy(model, policy.policyName) ||
            sshManagedModelHasDisabledForPolicy(model, policy.policyName)) {
            return provenanceUnavailable(policy);
        }
        RollbackReport report;
        report.status = RollbackStatus::NothingToDo;
        report.message = "Active mutation records отсутствуют; FIC-маркеры "
                         "политики в sshd_config отсутствуют";
        return report;
    }
    if (policy.moduleName == "OSS" && policy.submoduleName == "Grub") {
        if (resourceHint.empty()) {
            return provenanceUnavailable(policy);
        }
        if (!deps.grubOptions) {
            RollbackReport report;
            report.status = RollbackStatus::Failed;
            report.message = "GRUB rollback backend не настроен";
            return report;
        }
        GrubRollbackOptions options = deps.grubOptions();
        GrubManagedConfigurationOptions inspectOptions;
        inspectOptions.managedPath = options.platform.managedConfigPath;
        inspectOptions.sharedDefaultsPath = options.platform.sharedDefaultsPath;
        inspectOptions.baseDefaultsPath = options.platform.baseDefaultsPath;
        inspectOptions.enforceOwnership = options.enforceOwnership;
        // The journal payload carries the GRUB key as the resource hint; a
        // FIC-owned managed value without an active record is
        // unattributable owned state and must fail closed.
        const GrubValueObservation managed =
            inspectGrubManagedValue(inspectOptions, resourceHint);
        if (!managed.valid) {
            RollbackReport report;
            report.status = RollbackStatus::Failed;
            report.message = "Не удалось проанализировать FIC managed GRUB "
                             "артефакт: " + managed.error;
            return report;
        }
        if (managed.found) {
            return provenanceUnavailable(policy);
        }
        RollbackReport report;
        report.status = RollbackStatus::NothingToDo;
        report.message = "Active mutation records отсутствуют; FIC managed "
                         "GRUB значение '" + resourceHint + "' отсутствует";
        return report;
    }
    if (policy.moduleName == "IDENTITY_ACCESS" &&
        policy.submoduleName == "KERBEROS") {
        // Kerberos ownership exists ONLY through an active journal record:
        // without one, FIC owns no ticket_lifetime mutation. A root/external
        // definition of the target is never implicit FIC provenance (a
        // legitimate no-op apply records nothing, and a completed rollback
        // resolves its record before the policy status update) — so there is
        // nothing to inspect and nothing to guess. No foreign Kerberos file
        // is parsed here.
        RollbackReport report;
        report.status = RollbackStatus::NothingToDo;
        report.message = "Active mutation records отсутствуют; без активной "
                         "записи journal FIC не владеет изменениями Kerberos "
                         "(foreign relation не является provenance FIC)";
        return report;
    }
    // FIREWALL and DC: no cheap safe ownership check without the journal.
    return provenanceUnavailable(policy);
}

} // namespace

RollbackReport rollbackPolicyBeforeDisable(
    const PolicyRef& policy,
    const std::string& resourceHint,
    const RollbackExecutorDeps& deps) {
    std::unique_lock<std::mutex> sysctlLock(SysctlConfiguration::mutationMutex(),std::defer_lock);
    if(policy.moduleName=="SYSCTL")sysctlLock.lock();

    const bool guardedFaillock = policy == PolicyRef{"IDENTITY_ACCESS","PAM","enable_authentication_lockout"} &&
        static_cast<bool>(deps.releaseFaillockMfaGuard);
    std::unique_lock<std::mutex> identityLock(IdentityAccessPolicy::configurationMutex(),std::defer_lock);
    const bool sddmRoot = policy == PolicyRef{"IDENTITY_ACCESS", "PAM", "disable_root_sddm_login"};
    if (guardedFaillock || sddmRoot) identityLock.lock();
    std::unique_lock<std::mutex> sshLock(sshResourceMutex(), std::defer_lock);
    const bool sshResource = policy.moduleName == "NET" && policy.submoduleName == "SshEdit";
    if (sshResource || guardedFaillock) sshLock.lock();
    fic::identity::pam::PamProviderManagedLock::Handle pamLock;
    if (guardedFaillock) {
        std::string detail;
        if (!fic::identity::pam::PamProviderManagedLock::acquire(pamLock,detail) ||
            !deps.releaseFaillockMfaGuard(detail)) {
            RollbackReport report; report.status=RollbackStatus::Conflict; report.message=detail; return report;
        }
    }
    const RollbackEnrollment enrollment =
        effectiveRollbackEnrollment(policy, deps);
    if (enrollment == RollbackEnrollment::NotEnrolled) {
        RollbackReport report;
        report.status = RollbackStatus::Success;
        report.message = "Policy не участвует в системе rollback";
        return report;
    }
    if (enrollment == RollbackEnrollment::Unsupported && !sddmRoot) {
        RollbackReport report;
        report.status = RollbackStatus::Unsupported;
        report.message = "RollbackUnsupported: automatic rollback is not "
                         "supported for policy " + formatPolicyRef(policy) +
                         ". Disable is refused to avoid masking a live mutation.";
        return report;
    }

    std::string journalError;
    MutationJournal* journal =
        DaemonMutationJournal::instance().tryGet(journalError);
    if (journal == nullptr) {
        RollbackReport report;
        report.status = RollbackStatus::Failed;
        report.message = journalError.empty()
            ? "Mutation journal недоступен"
            : journalError;
        return report;
    }

    if (sddmRoot) {
        if (!journal->usable() || !journal->activeRecords(policy).empty()) {
            RollbackReport report;
            report.status = RollbackStatus::Conflict;
            report.message = "Cannot prove absence of SDDM root exclusion ownership";
            return report;
        }
        return checkUnrecordedOwnership(policy, resourceHint, deps, journal);
    }

    if (policy == PolicyRef{"NET", "SshEdit", sshMfaPolicy}) {
        RollbackReport report;
        const bool uninstall = deps.sshReleaseContext == SshReleaseContext::Uninstall;
        if (!deps.sshRequestedState || !deps.sshRegistry ||
            (uninstall && (!deps.sshUninstallFence || !deps.sshUninstallFence(report.message)))) {
            report.status = RollbackStatus::Failed;
            report.message = "SSH MFA release authority unavailable: " + report.message;
            return report;
        }
        if (uninstall && journal->activeRecords(policy).empty()) {
            const auto proof = inspectUnrecordedResource(policy, deps, *journal, report.message,
                                                         ResourceInspectionPhase::UninstallFinal);
            report.status = proof == UnrecordedResourceState::ProvenEmpty
                ? RollbackStatus::NothingToDo : RollbackStatus::Failed;
            return report;
        }
        fic::ssh::SshMfaReleaseIntent intent;
        intent.context = deps.sshReleaseContext;
        intent.uninstallFence = deps.sshUninstallFence;
        try {
            const auto configuration = fic::ssh::captureMfaConfiguration();
            intent.path = configuration.netPath; intent.generation = configuration.net;
            if (!deps.sshRequestedState(sshMfaPolicy, intent.survivingPolicies, report.message)) {
                report.status = RollbackStatus::Failed; return report;
            }
        } catch (const std::exception& failure) {
            report.status = RollbackStatus::Failed; report.message = failure.what(); return report;
        }
        const auto result = fic::ssh::releaseSshMfa(*journal, intent);
        report.status = result.ok ? RollbackStatus::Success :
            result.nothingToDo ? RollbackStatus::NothingToDo : RollbackStatus::Failed;
        report.message = result.message;
        return report;
    }

    if(policy.moduleName=="IDENTITY_ACCESS"&&policy.submoduleName=="SSSD") {
        namespace s=fic::service::sssd;
        RollbackReport report;report.status=RollbackStatus::Failed;
        s::SssdTransactionCoordinator coordinator(*journal);
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(60);
        const auto active=journal->activeRecords(policy);
        if(active.empty()) {
            if(coordinator.provePolicyUnowned(policy,deadline,report.message))report.status=RollbackStatus::NothingToDo;
            return report;
        }
        if(active.size()!=1||!std::holds_alternative<SssdJournalOwnership>(active.front().undo.payload)) {
            report.message="Legacy/mixed SSSD ownership cannot be released by I6; provenance retained; explicit administrative resolution required";
            return report;
        }
        const auto& owned=std::get<SssdJournalOwnership>(active.front().undo.payload);
        if(owned.transition&&owned.transition->release&&owned.transition->phase==SssdTransitionPhase::ReleasedAwaitingDisable) {
            if(deps.sssdUninstall){report.message="SSSD pending administrative disable must be acknowledged before uninstall";return report;}
            report.status=RollbackStatus::Success;report.message="SSSD physical release awaits durable DISABLE and acknowledgement";
            report.outcomes.push_back({active.front().id,active.front().resource,RollbackStatus::Success,report.message,true});
            return report;
        }
        if(!deps.sssdUninstall&&!deps.sssdRegistry) {report.message="current production SSSD registry unavailable";return report;}
        const auto parameter=policy.policyName=="sssd_cache_credentials"?s::SssdManagedParameter::CacheCredentials:
            policy.policyName=="sssd_account_cache_expiration"?s::SssdManagedParameter::AccountCacheExpiration:s::SssdManagedParameter::OfflineCredentialsExpiration;
        const auto released=coordinator.release({policy,parameter,deps.sssdUninstall?SssdReleaseIntent::ReleaseOnly:SssdReleaseIntent::DisableRelease,
            deadline,deps.sssdRegistry});
        const bool awaiting=released.status==s::SssdReleaseStatus::ReleasedAwaitingDisable&&released.physicalReleased&&released.durable;
        if(released.success()||awaiting)report.status=RollbackStatus::Success;
        report.message=released.diagnostic;
        report.outcomes.push_back({released.mutation,active.front().resource,report.status,report.message,awaiting});
        return report;
    }

    if (sshResource) {
        RollbackReport blocked;
        blocked.status = RollbackStatus::Failed;
        if (!deps.sshOptions) { blocked.message = "SSH rollback options unavailable"; return blocked; }
        const auto options = deps.sshOptions();
        if (!options.configPath.is_absolute()) { blocked.message="SSH rollback requires an absolute resource path"; return blocked; }
        const auto prefix = "ssh:" + options.configPath.string() + ":";
        for (const auto& record : journal->records()) {
            if (record.undo.backend == MutationBackend::Ssh &&
                (record.status == MutationStatus::Prepared ||
                 (std::get_if<UndoRemoveSshManagedPolicy>(&record.undo.payload) &&
                  sshTransitionPending(std::get<UndoRemoveSshManagedPolicy>(record.undo.payload)))) && record.resource.rfind(prefix, 0) == 0) {
                const auto* ssh=std::get_if<UndoRemoveSshManagedPolicy>(&record.undo.payload);
                if(options.verifiedRelease&&record.policy==policy&&ssh&&sshReleaseAwaitingDisable(*ssh)&&record.error.empty())continue;
                blocked.message = "SSH recovery required: unresolved Prepared mutation " + std::to_string(record.id);
                return blocked;
            }
        }
    }

    if (policy.moduleName == "OSS" && policy.submoduleName == "DisplayManager") {
        RollbackReport report;
        if (!deps.releaseDisplayManagers) { report.status=RollbackStatus::Unsupported; report.message="DM release route unavailable"; return report; }
        if (!deps.releaseDisplayManagers(*journal, journalError, true) ||
            !ScopeTransition(*journal, ScopeTransition::Domain::DisplayManager).invalidate("DM policy owner release",journalError) ||
            !deps.releaseDisplayManagers(*journal, journalError, false)) {
            report.status=RollbackStatus::Failed; report.message=journalError; return report;
        }
        report.status=RollbackStatus::Success; report.message="DM ownership released independently of active DM/scope"; return report;
    }
    if (policy.moduleName == "OSS" && policy.submoduleName == "DesktopEnvironment") {
        RollbackReport report;
        if (!deps.releaseDesktopOwner) {
            report.status = RollbackStatus::Unsupported; report.message = "DE joint release route unavailable"; return report;
        }
        if (!deps.releaseDesktopOwner(policy, *journal, journalError, true) ||
            !deps.releaseDesktopOwner(policy, *journal, journalError, false)) {
            report.status = RollbackStatus::Failed; report.message = journalError; return report;
        }
        report.status = RollbackStatus::Success; report.message = "DE policy owner released with surviving owners preserved";
        return report;
    }

    const std::vector<MutationRecord> active = journal->activeRecords(policy);
    if (active.empty()) {
        return checkUnrecordedOwnership(policy, resourceHint, deps, journal);
    }

    RollbackReport report;
    std::size_t succeeded = 0;
    std::size_t failed = 0;
    for (const MutationRecord& record : active) {
        MutationRollbackOutcome outcome = undoMutation(deps, record);
        report.outcomes.push_back(outcome);

        const MutationRecord* current=nullptr;
        for(const auto& candidate:journal->records())if(candidate.id==record.id){current=&candidate;break;}
        if(record.undo.backend==MutationBackend::Sysctl&&current&&current->status==MutationStatus::RolledBack) {
            if(outcome.status==RollbackStatus::Success||outcome.status==RollbackStatus::NothingToDo)++succeeded;
            else ++failed;
            continue;
        }
        const auto* suppression = current
            ? std::get_if<UndoRestorePamSuppression>(&current->undo.payload) : nullptr;
        if (suppression && suppression->releasing) {
            const bool succeededOutcome = outcome.status == RollbackStatus::Success ||
                                          outcome.status == RollbackStatus::NothingToDo;
            if (succeededOutcome && journal->usable() &&
                current->status == MutationStatus::RolledBack) {
                ++succeeded;
            } else {
                ++failed;
                if (succeededOutcome) {
                    report.outcomes.back().status = RollbackStatus::Failed;
                    report.outcomes.back().message += "; PAM suppression release not finalized";
                }
            }
            // Only the backend may finish its typed release after physical and
            // durability proof. Preserve Prepared on publication/journal errors.
            continue;
        }
        const auto* sysctl=current?std::get_if<UndoRemoveManagedSetting>(&current->undo.payload):nullptr;
        if(record.undo.backend==MutationBackend::Sysctl&&sysctl&&sysctl->sysctl&&sysctl->sysctl->release) {
            ++failed; // Preserve typed release intent, never overwrite with RollbackFailed.
            continue;
        }
        const auto* ssh=current?std::get_if<UndoRemoveSshManagedPolicy>(&current->undo.payload):nullptr;
        if(ssh&&ssh->transition&&ssh->transition->intent==SshTransitionIntent::Release) {
            const bool succeededOutcome=outcome.status==RollbackStatus::Success||outcome.status==RollbackStatus::NothingToDo;
            const bool closed=current->status==MutationStatus::RolledBack&&ssh->transition->phase==SshTransitionPhase::Completed;
            const bool awaiting=current->status==MutationStatus::Prepared&&sshReleaseAwaitingDisable(*ssh)&&outcome.awaitingPolicyDisable;
            if(succeededOutcome&&journal->usable()&&(closed||awaiting))++succeeded;
            else {
                ++failed;
                if(succeededOutcome){report.outcomes.back().status=RollbackStatus::Failed;report.outcomes.back().message+="; typed SSH release not finalized/acknowledgeable";}
            }
            // Neither generic RolledBack nor RollbackFailed may replace typed
            // partial-release provenance, including journal uncertainty.
            continue;
        }

        std::string journalUpdateError;
        if (outcome.status == RollbackStatus::Success ||
            outcome.status == RollbackStatus::NothingToDo) {
            ++succeeded;
            if (!journal->setStatus(
                    record.id, MutationStatus::RolledBack, journalUpdateError)) {
                // Fail closed: provenance must reflect the actual state.
                outcome.status = RollbackStatus::Failed;
                outcome.message += ". Ошибка обновления mutation journal: " +
                                   journalUpdateError;
                report.outcomes.back() = outcome;
                ++failed;
                --succeeded;
            }
        } else {
            ++failed;
            if (!journal->setStatusWithMessage(
                    record.id, MutationStatus::RollbackFailed,
                    outcome.message, journalUpdateError)) {
                outcome.message += ". Ошибка обновления mutation journal: " +
                                   journalUpdateError;
                report.outcomes.back() = outcome;
            }
        }
    }

    if (failed == 0) {
        const bool allNothingToDo =
            std::all_of(report.outcomes.begin(), report.outcomes.end(),
                        [](const MutationRollbackOutcome& outcome) {
                            return outcome.status == RollbackStatus::NothingToDo;
                        });
        if (allNothingToDo) {
            // Every active mutation turned out to be already resolved or owned
            // by a foreign source: report it explicitly instead of a fake
            // success, so callers can distinguish "no work" from real undo.
            report.status = RollbackStatus::NothingToDo;
            report.message =
                "Активные mutation не требуют отката: FIC не владеет текущим состоянием";
        } else {
            report.status = RollbackStatus::Success;
            report.message = "Rollback выполнен для " + std::to_string(succeeded) +
                             " mutation";
        }
    } else if (succeeded > 0) {
        report.status = RollbackStatus::Partial;
        report.message = "Rollback выполнен частично: успешно " +
                         std::to_string(succeeded) + ", с ошибками " +
                         std::to_string(failed);
    } else {
        const RollbackStatus firstStatus = report.outcomes.front().status;
        report.status = firstStatus == RollbackStatus::Conflict
            ? RollbackStatus::Conflict
            : (firstStatus == RollbackStatus::Unsupported
                   ? RollbackStatus::Unsupported
                   : RollbackStatus::Failed);
        report.message = report.outcomes.front().message;
    }
    return report;
}

RollbackExecutorDeps productionRollbackDeps(
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables,PolicyRegistry* registry) {
    RollbackExecutorDeps deps;
    deps.sssdRegistry=registry;
    deps.userCreationPlatform = platform.userCreation;
    deps.passwordAgingPlatform = platform.passwordAging;
    deps.pamPlatform = platform.pam;
    // Debian 13 mandatory system MFA release/absence hooks. The transaction
    // owns the single pam-auth-update generation; the journal record id is
    // the ownership proof required by the disable path.
    if (platform.id=="debian-13") deps.releaseFaillockMfaGuard=[platform](std::string& detail) {
        auto* journal=DaemonMutationJournal::instance().tryGet(detail);
        return journal && fic::identity::pam::checkMfaFaillockCompatibility(*journal,std::nullopt,detail,
            [platform](const auto& record,auto requested,auto& error) {
                return fic::identity::pam::proveSystemMfaFaillockCompatibility(platform,record,requested,error);
            });
    };
#ifdef FIC_MFA_V2_BACKEND
    if (platform.pam.experimentalSystemMfaLocal) deps.releaseFaillockMfaGuard=[](std::string& detail) {
        using fic::identity::pam::mfa_v2::admin::SystemLogin;
        auto* journal = DaemonMutationJournal::instance().tryGet(detail);
        return journal && fic::identity::pam::checkMfaFaillockCompatibility(
            *journal,std::nullopt,detail,{},&SystemLogin::policy);
    };
#endif
    deps.disableMfa = [platform, &executables](std::string& detail, bool& saved, bool& applied) {
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        if (!journal) { detail = error; return false; }
        const auto result = fic::identity::pam::disableMfa(platform, executables, *journal);
        detail = result.detail; saved = result.saved; applied = result.applied;
        return result.ok;
    };
    deps.systemMfaPresent = [platform](bool& present, std::string& error) {
        const auto inspection = fic::identity::pam::inspectSystemMfa(
            platform, "/usr/share/pam-configs", "/var/lib/pam");
        if (inspection.state == fic::identity::pam::PamSystemMfaState::Unprovable) {
            error = "system MFA state is unprovable: " + inspection.detail;
            return false;
        }
        present = inspection.state != fic::identity::pam::PamSystemMfaState::Absent;
        error.clear();
        return true;
    };
    deps.systemMfaRelease = [platform, &executables](
                                std::uint64_t id,
                                const std::vector<std::string>& domain,
                                bool& changed, std::string& error) {
        fic::identity::pam::PamSystemMfaTransactionOptions options;
        options.activationStateFile =
            fic::identity::pam::MfaActivationPaths::production().file;
        return fic::identity::pam::releaseSystemMfa(
            platform, executables, id, domain, options, changed, error);
    };
    const fic::platform::SysctlPlatformConfig sysctlConfig = platform.sysctl;
    deps.reapplySysctl=[&executables](const std::string& key,std::string& error){return reapplySysctlPrefix(executables,key,error);};
    deps.sysctlOptions = [sysctlConfig]() {
        SysctlConfigurationOptions options;
        options.platform = sysctlConfig;
        return options;
    };

    const fic::platform::SudoPlatformConfig sudoConfig = platform.sudo;
    deps.sudoersOptions = [sudoConfig, &executables]() {
        SudoersConfigurationOptions options;
        options.mainPath = sudoConfig.mainConfigPath;
        options.managedPath = sudoConfig.managedConfigPath;
        options.managedFileMode = sudoConfig.managedFileMode;
        options.requireValidator = true;
        std::string error;
        fic::sudoers::SudoProviderCapabilities capabilities;
        if (fic::sudoers::detectSudoProviderCapabilities(sudoConfig, executables, capabilities, error)) {
            options.validatorPath = capabilities.validator.string();
            options.releaseOwnedUnsupportedSetting = capabilities.exemptGroupDisabled ==
                fic::sudoers::SudoCapabilityGuarantee::VerifiedByConstruction;
            options.verifyProviderUnchanged = [sudoConfig, &executables, capabilities](std::string& error) {
                fic::sudoers::SudoProviderCapabilities current;
                if (!fic::sudoers::detectSudoProviderCapabilities(sudoConfig, executables, current, error)) return false;
                if (current.provider != capabilities.provider || current.version != capabilities.version ||
                    current.executable != capabilities.executable || current.validator != capabilities.validator) {
                    error = "Active SUDO provider changed during rollback";
                    return false;
                }
                return true;
            };
        }
        return options;
    };

    const fic::platform::SshPlatformConfig sshConfig = platform.ssh;
    deps.sshRegistry = registry;
    if (platform.ssh.sshMfaRequiredSupported)
        deps.sshMfaPamDirectories = platform.pam.configDirectories;
    deps.sshOptions = [sshConfig, platformId=platform.id, &executables]() {
        SshRollbackOptions options;
        options.verifiedRelease=sshConfig.applyContract!=fic::platform::SshApplyContract::Legacy;
        options.offlineRelease=sshConfig.applyContract==fic::platform::SshApplyContract::AltVerified?SshOfflineReleaseProfile::AltService:
            sshConfig.applyContract==fic::platform::SshApplyContract::UbuntuSocketVerified?SshOfflineReleaseProfile::UbuntuSocket:SshOfflineReleaseProfile::None;
        options.configPath = sshConfig.configPath;
        options.includeBasePath = sshConfig.includeBasePath;
        options.includeDirectory = sshConfig.verifiedIncludeDirectory;
        options.serviceUnits = sshConfig.serviceUnits;
        options.executables = &executables;
        if (platformId == "debian-13") {
            options.requiredMfa = [generation=std::optional<AtomicTargetState>{}, identity=std::optional<AtomicTargetState>{}]() mutable {
                std::string error;
                const auto path = (fic::core::FicRuntimePaths::get().configDir / "NET.conf").string();
                if (!generation) {
                    AtomicTargetState first;
                    if (!AtomicFileWriter::captureTargetState(path, first, &error) || first.owner != 0 || (first.mode & 0022))
                        throw std::runtime_error("trusted SSH MFA obligation unavailable: " + error);
                    generation = std::move(first);
                }
                auto* journal = DaemonMutationJournal::instance().tryGet(error);
                if (!journal) throw std::runtime_error(error);
                return fic::ssh::requiredMfaForOperation(*journal, path, *generation, &identity);
            };
        }
        return options;
    };
    if(registry)deps.sshRequestedState=[registry](const std::string& excluded,auto& selected,std::string& error) {
        selected.clear();
        for(const auto* id:{"ssh_root_login","ssh_pubkey_auth","ssh_use_pam","ssh_max_auth_tries","ssh_port"})
            if(!registry->findPolicy({"NET","SshEdit",id})){error="complete SSH registry unavailable";return false;}
        const auto path=(fic::core::FicRuntimePaths::get().configDir/"NET.conf").string();
        AtomicTargetState generation;
        if(!AtomicFileWriter::captureTargetState(path,generation,&error)||generation.owner!=0||(generation.mode&0022)) {
            error="trusted current NET configuration unavailable: "+error;return false;
        }
        FileHandlerOptions readonly;readonly.writeOptions.createIfMissing=false;readonly.writeOptions.rejectSymlink=true;
        ConfigFileHandler current(path,"=",readonly);
        if(!current.loadConfig()){error="current NET configuration unreadable";return false;}
        for(const auto& ref:registry->policyRefs()) {
            if(ref.moduleName!="NET"||ref.submoduleName!="SshEdit"||ref.policyName==excluded||
               ref.policyName==sshMfaPolicy)continue;
            auto* policy=registry->findPolicy(ref);if(!policy){error="remaining SSH policy unavailable";return false;}
            const auto statusKey=ref.policyName+".status";
            const auto status=current.isParameterExists(statusKey)?current.getValue(statusKey):"DISABLE";
            if(status!="ENABLE"&&status!="DISABLE"){error="invalid remaining SSH status: "+ref.policyName;return false;}
            std::string capturedPath;AtomicTargetState cached;
            if(!policy->captureConfigurationVersion(capturedPath,cached,error)||capturedPath!=path||
               cached.identity.device!=generation.identity.device||cached.identity.inode!=generation.identity.inode||
               cached.mode!=generation.mode||cached.owner!=generation.owner||cached.group!=generation.group||cached.content!=generation.content||
               policy->isEnabled()!=(status=="ENABLE")) {
                error="remaining SSH policy registry/configuration generation changed: "+ref.policyName+"; "+error;return false;
            }
            if(status=="DISABLE")continue;
            if(!isSupportedSshPolicy(ref.policyName)){error="unsupported enabled remaining SSH policy: "+ref.policyName;return false;}
            const auto value=policy->getValue();if(!value){error="remaining SSH value unavailable: "+ref.policyName;return false;}
            selected.emplace(ref.policyName,*value);
        }
        if(!AtomicFileWriter::targetStateMatches(path,generation,&error))return false;
        try {fic::service::ssh::detail::validatePolicies(selected,fic::service::ssh::SshActivationIntent::ConfigurationRelease);}
        catch(const std::exception& failure){error=failure.what();return false;}
        return true;
    };

    // GRUB ownership-release rollback: the CURRENT platform topology (owned
    // drop-in vs ALT EOF managed block) decides where the FIC setting lives.
    const fic::platform::GrubPlatformConfig grubConfig = platform.grub;
    deps.grubOptions = [grubConfig, &executables]() {
        GrubRollbackOptions options;
        options.platform = grubConfig;
        options.executables = &executables;
        options.enforceOwnership = true;
        return options;
    };

    // SSSD ownership-release rollback: the FIC-owned drop-in location and
    // the snippet topology come from the production SssdConfigurationOptions.
    deps.sssdOptions = [&executables]() {
        SssdRollbackOptions options;
        options.configuration =
            fic::identity::sssd::SssdConfigurationOptions::production();
        options.executables = &executables;
        return options;
    };

    // Kerberos reversible structured edit rollback: the root /etc/krb5.conf
    // location comes from the production KerberosConfigurationOptions.
    deps.kerberosOptions = []() {
        KerberosRollbackOptions options;
        options.configuration =
            fic::identity::kerberos::KerberosConfigurationOptions::production();
        return options;
    };

    deps.undoFirewallPolicy =
        [&executables](const std::string& policyName, std::string& error) {
            fic::firewall::FirewallBackend backend(executables);
            // Release only this resource. A disable must never instantiate
            // another enabled policy merely because its table is missing.
            return backend.removePolicy(policyName, error);
        };


    // C2 joint password topology rollback wiring (see PamRollbackOptions):
    // the rollback transition goes through the production coordinator over
    // the daemon mutation journal — the C2 planner/executor stays the only
    // semantic source; the joint requested state comes from the
    // IDENTITY_ACCESS configuration intent.
    deps.pamPasswordTopologyTransition =
        [&executables, &platform](bool qualityRequested, bool historyRequested,
                       std::string& error) {
            PamRollbackOptions::JointTransitionOutcome outcome;
            std::unique_ptr<fic::identity::pam::PamPasswordTopologyCoordinator>
                coordinator = fic::identity::pam::
                    PamPasswordTopologyCoordinator::makeProduction(
                        executables, platform, error);
            if (!coordinator) {
                outcome.error = error;
                return outcome;
            }
            // Step 6: the rollback target keeps the SURVIVING capability's
            // current configuration intent INCLUDING the managed history
            // options, so a rollback variant switch re-attaches the
            // history slot rendered from the current configured options,
            // never from a stale default.
            fic::identity::pam::PamPasswordRequestedState requested;
            if (!fic::identity::pam::readJointPasswordDesiredState(
                    requested, platform.pam, error)) {
                outcome.error =
                    "joint password desired state (options included) is "
                    "unknown: " +
                    error;
                return outcome;
            }
            requested.qualityRequested = qualityRequested;
            requested.historyRequested = historyRequested;
            outcome.success = coordinator->transition(requested, error);
            outcome.changedSystemState =
                coordinator->lastResult().changedSystemState;
            outcome.error = error;
            return outcome;
        };
    deps.sudoRequestedState = fic::sudoers::readSudoRequestedState;
    deps.pamPasswordRequestedState =
        [](bool& qualityRequested, bool& historyRequested,
           std::string& error) {
            fic::identity::pam::PamPasswordRequestedState requested;
            if (!fic::identity::pam::readJointPasswordConfigIntent(
                    requested, error)) {
                return false;
            }
            qualityRequested = requested.qualityRequested;
            historyRequested = requested.historyRequested;
            return true;
        };
    return deps;
}

} // namespace fic::rollback
