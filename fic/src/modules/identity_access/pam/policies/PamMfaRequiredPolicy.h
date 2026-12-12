#ifndef FIC_PAM_MFA_REQUIRED_POLICY_H
#define FIC_PAM_MFA_REQUIRED_POLICY_H

#include "modules/identity_access/IdentityAccessPolicy.h"
#include "platform/PlatformExecutableResolver.h"
#include "platform/PlatformProfile.h"

class PamMfaRequiredPolicy final : public IdentityAccessPolicy {
public:
    PamMfaRequiredPolicy(fic::platform::PlatformProfile platform,
                         const fic::platform::PlatformExecutableResolver& executables);

    bool apply() override;

private:

    fic::platform::PlatformProfile platform_;
    const fic::platform::PlatformExecutableResolver& executables_;
};

class PamMfaGracePolicy final : public IdentityAccessPolicy {
public:
    explicit PamMfaGracePolicy(fic::platform::PlatformProfile platform);
    bool apply() override;
private:
    fic::platform::PlatformProfile platform_;
};
#endif // FIC_PAM_MFA_REQUIRED_POLICY_H
