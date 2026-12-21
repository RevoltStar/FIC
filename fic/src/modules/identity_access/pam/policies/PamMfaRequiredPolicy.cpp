#include "modules/identity_access/pam/policies/PamMfaRequiredPolicy.h"

#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "rollback/DaemonMutationJournal.h"

#include <fic/policy/PolicyTypeValue.h>
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/MfaEnrollment.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "modules/oss/display_manager/DisplayManagerConfigTransaction.h"
#include "modules/identity_access/pam/PamNopasswdloginPackageProof.h"

PamMfaRequiredPolicy::PamMfaRequiredPolicy(
    fic::platform::PlatformProfile platform,
    const fic::platform::PlatformExecutableResolver& executables)
    : IdentityAccessPolicy("PAM"), platform_(std::move(platform)), executables_(executables) {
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
    if (!journal) { log(error, logLevel::ERROR); return false; }
    const auto admission = [&](std::string& detail) {
        using namespace fic::identity::pam;
#ifndef FIC_MFA_V2_BACKEND
        if (journal->activeRecords({"IDENTITY_ACCESS","PAM","mfa_required"}).empty() &&
            journal->activeRecords({"NET","SshEdit","ssh_mfa_required"}).empty() &&
            !MfaEnrollment{}.ready(detail)) return false;
#endif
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
#ifdef FIC_MFA_V2_BACKEND
        return true;
#else
        PamSystemMfaTransactionOptions preview;
        preview.publishUnlockTransactions=true;
        preview.preflightOnly=true;
        return applySystemMfa(platform_,executables_,*journal,preview,detail);
#endif
    };
    const auto result = fic::identity::pam::applyMfa(platform_, executables_, *journal, admission);
    if (!result.ok) log(result.detail, logLevel::ERROR);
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
