#include "modules/identity_access/pam/PamPolicy.h"
#ifdef FIC_MFA_V2_BACKEND
#include "daemon/MfaV2Backend.h"
#include "rollback/DaemonMutationJournal.h"
#include "SystemLogin.h"
#endif

#include <mutex>

PamPolicy::PamPolicy()
    : IdentityAccessPolicy("PAM") {
}

bool PamPolicy::apply() {
    const auto value = this->getValue();
    if (!value.has_value()) {
        return false;
    }

    const std::lock_guard<std::mutex> lock(this->configurationMutex());
#ifdef FIC_MFA_V2_BACKEND
    using namespace fic::identity::pam::mfa_v2::admin;
    std::optional<SystemPamPolicyChange> operation;
    std::optional<fic::platform::PamFaillockStrategy> strategy;
    if (policyName == "enable_authentication_lockout") {
        operation = SystemPamPolicyChange::Lockout;
        strategy = fic::platform::parsePamFaillockStrategy(*value);
        if (!strategy) return false;
    } else if (policyName == "failed_authentication_attempts") {
        operation = SystemPamPolicyChange::Deny;
    } else if (policyName == "failed_authentication_counting_period") {
        operation = SystemPamPolicyChange::FailInterval;
    } else if (policyName == "failed_authentication_unlock_time") {
        operation = SystemPamPolicyChange::UnlockTime;
    } else if (policyName == "enable_password_history" || policyName == "enable_password_quality" ||
               policyName.rfind("password_quality_",0) == 0 || policyName.rfind("password_history_",0) == 0 ||
               policyName == "failed_authentication_enforce_for_root") {
        operation = SystemPamPolicyChange::Password;
    }
    if (operation) {
        std::string detail;
        auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
        if (!journal) { log(detail,logLevel::ERROR); return false; }
        if (!journal->activeRecords(SystemLogin::policy).empty()) {
            try {
                return fic::daemon::mfaV2Authority().applyPamPolicyChange(
                    *operation,strategy,[&] { return applyPam(*value); },journal);
            } catch (const Failure& error) {
                log(error.reason,logLevel::ERROR);
                return false;
            }
        }
    }
#endif
    return this->applyPam(*value);
}
