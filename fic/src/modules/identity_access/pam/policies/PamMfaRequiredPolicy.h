#ifndef FIC_PAM_MFA_REQUIRED_POLICY_H
#define FIC_PAM_MFA_REQUIRED_POLICY_H

#include "modules/identity_access/pam/PamPolicy.h"
#include "platform/PlatformExecutableResolver.h"
#include "platform/PlatformProfile.h"

class PamMfaRequiredPolicy final : public PamPolicy {
public:
    PamMfaRequiredPolicy(fic::platform::PlatformProfile platform,
                         const fic::platform::PlatformExecutableResolver& executables);

private:
    bool applyPam(const std::string& expectedValue) override;

    fic::platform::PlatformProfile platform_;
    const fic::platform::PlatformExecutableResolver& executables_;
};

#endif // FIC_PAM_MFA_REQUIRED_POLICY_H
