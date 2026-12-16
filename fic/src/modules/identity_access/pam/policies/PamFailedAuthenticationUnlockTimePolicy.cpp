#include "modules/identity_access/pam/policies/PamFailedAuthenticationUnlockTimePolicy.h"
#include <utility>

PamFailedAuthenticationUnlockTimePolicy::PamFailedAuthenticationUnlockTimePolicy(
    const fic::platform::PamPlatformConfig& platformConfig,
        fic::identity::pam::PamCapabilityVerifier::StructuralProof composite)
    : PamOptionPolicy(
          platformConfig,
          fic::platform::PamPolicyFeature::
              FailedAuthenticationUnlockTime,std::move(composite)) {
    this->policyName = "failed_authentication_unlock_time";
    this->policyTypeValue =
        std::make_unique<IntPolicyTypeValue>(0, 86400, 600);
}
