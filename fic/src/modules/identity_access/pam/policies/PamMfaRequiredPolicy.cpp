#include "modules/identity_access/pam/policies/PamMfaRequiredPolicy.h"

#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "rollback/DaemonMutationJournal.h"

#include <fic/policy/PolicyTypeValue.h>

PamMfaRequiredPolicy::PamMfaRequiredPolicy(
    fic::platform::PlatformProfile platform,
    const fic::platform::PlatformExecutableResolver& executables)
    : platform_(std::move(platform)), executables_(executables) {
    policyName = fic::identity::pam::systemMfaPolicy;
    policyTypeValue = std::make_unique<FixedPolicyTypeValue>("ENABLE");
}

bool PamMfaRequiredPolicy::applyPam(const std::string& expectedValue) {
    std::string error;
    if (expectedValue != "ENABLE") {
        log("mfa_required policy requires ENABLE", logLevel::ERROR);
        return false;
    }
    auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(error);
    if (!journal ||
        !fic::identity::pam::applySystemMfa(platform_, executables_, *journal, {}, error)) {
        log(error, logLevel::ERROR);
        return false;
    }
    return true;
}
