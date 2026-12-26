#include "modules/identity_access/pam/policies/PamMfaRequiredPolicy.h"

#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "rollback/DaemonMutationJournal.h"

#include <fic/policy/PolicyTypeValue.h>
#include <fic/core/i18n/LocalizationManager.h>
#ifdef FIC_MFA_V2_BACKEND
#include <fic/ipc/MfaApplyDiagnostic.h>
#endif
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/MfaEnrollment.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "modules/oss/display_manager/DisplayManagerConfigTransaction.h"
#include "modules/identity_access/pam/PamNopasswdloginPackageProof.h"

PamMfaRequiredPolicy::PamMfaRequiredPolicy(
    fic::platform::PlatformProfile platform,
    const fic::platform::PlatformExecutableResolver& executables)
    : IdentityAccessPolicy("PAM"), platform_(std::move(platform)), executables_(executables) {
#ifdef FIC_MFA_V2_BACKEND
    addRecommendedDependency({"DAC","Mode_and_Owner","mode_and_owner_profiles"});
    addRecommendedDependency({"OSS","DisplayManager","disable_autologin"});
    if (!platform_.pam.passwordlessLoginTargets.empty())
        addRecommendedDependency({"IDENTITY_ACCESS","PAM","disable_nopasswdlogin"});
#endif
    policyName = fic::identity::pam::systemMfaPolicy;
    policyTypeValue = std::make_unique<FixedPolicyTypeValue>("ENABLE");
}

bool PamMfaRequiredPolicy::apply() {
    const auto value = getValue();
    if (!isEnabled() || !value) return false;
    const auto& expectedValue = *value;
    std::string error;
    if (expectedValue != "ENABLE") {
        log("mfa_required policy requires ENABLE", logLevel::ERROR);
        return false;
    }
    auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(error);
#ifdef FIC_MFA_V2_BACKEND
    const auto refuse = [&](std::string code) {
        const auto key = "[mfa2:" + code + "]";
        log(key + " " + LocalizationManager::getLang(key), logLevel::ERROR);
        return false;
    };
    if (!journal) return refuse("Journal");
#else
    if (!journal) { log(error, logLevel::ERROR); return false; }
#endif
    const auto admission = [&](std::string& detail) {
        using namespace fic::identity::pam;
#ifdef FIC_MFA_V2_BACKEND
        // SystemLogin proves the actual password routes before publication
        // and binds them to the live graph, including on reapply.
        (void)detail;
        return true;
#else
        if (journal->activeRecords({"IDENTITY_ACCESS","PAM","mfa_required"}).empty() &&
            journal->activeRecords({"NET","SshEdit","ssh_mfa_required"}).empty() &&
            !MfaEnrollment{}.ready(detail)) return false;
        DisplayManagerSnapshot snapshot;
        SystemDisplayManagerInventory inventory(executables_, platform_.displayManager);
        if (!inventory.inspect(snapshot,detail) || !snapshot.complete) {
            detail = "MFA display manager inventory unproven: " + detail + snapshot.diagnostic;
            return false;
        }
        DisplayManagerConfigTransaction dm(executables_, platform_.displayManager);
        for (const auto& [name,state] : snapshot.managers) {
            if (!(state.installed || state.selected || state.running)) continue;
            if (!state.configurationSupported || !dm.verifyAutologinDisabled(name,*journal,detail)) {
                detail = name + ": apply disable_autologin before MFA. " + detail;
                return false;
            }
        }
        PamNopasswdloginTransaction pam(productionNopasswdloginOptions(platform_.pam), *journal);
        if (!pam.verifyDisabled(detail)) return false;
        PamSystemMfaTransactionOptions preview;
        preview.publishUnlockTransactions=true;
        preview.preflightOnly=true;
        return applySystemMfa(platform_,executables_,*journal,preview,detail);
#endif
    };
    const auto result = fic::identity::pam::applyMfa(platform_, executables_, *journal, admission);
#ifdef FIC_MFA_V2_BACKEND
    if (!result.ok) {
        if (result.detail == "JournalWriter") return refuse("Journal");
        if (result.detail == "UnexpectedOwner" || result.detail == "LegacySystemOwner" ||
            result.detail == "SshOwner" || result.detail == "SystemOwner") return refuse("Ownership");
        if (result.detail.find("enabled SSH policy conflicts with required MFA:") == 0)
            return refuse("MfaSshPolicy");
        return refuse(fic::mfa::applyDiagnostic(result.detail) ? result.detail : "Authority");
    }
    if (result.detail == "[mfa2:GraceFallback]")
        log(LocalizationManager::getLang(result.detail), logLevel::WARN);
#else
    if (!result.ok) log(result.detail, logLevel::ERROR);
#endif
    return result.ok;
}

namespace {
struct GraceMinutes final : IntPolicyTypeValue {
    GraceMinutes() : IntPolicyTypeValue(-1,60,0) {}
    bool validate(const std::string& value) override {
        return fic::identity::pam::parseUnlockGracePeriod(value).has_value();
    }
};
}
PamMfaGracePolicy::PamMfaGracePolicy(fic::platform::PlatformProfile platform)
    : IdentityAccessPolicy("PAM"), platform_(std::move(platform)) {
    policyName="mfa_unlock_grace_period";
    policyTypeValue=std::make_unique<GraceMinutes>();
}

bool PamMfaGracePolicy::apply() {
    std::string detail;
    auto* journal=fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
    if (!journal) { log(detail,logLevel::ERROR); return false; }
    const auto result=fic::identity::pam::applyMfaUnlockGracePeriod(platform_,*journal);
    if (!result.ok) log(result.detail,logLevel::ERROR);
    return result.ok;
}
