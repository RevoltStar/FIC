#include "modules/identity_access/pam/policies/PamMfaRequiredPolicy.h"

#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "rollback/DaemonMutationJournal.h"

#include <fic/policy/PolicyTypeValue.h>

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
    const auto result = fic::identity::pam::applyMfa(platform_, executables_, *journal);
    if (!result.ok) log(result.detail, logLevel::ERROR);
    return result.ok;
}
