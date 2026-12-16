#include "modules/identity_access/pam/policies/PamFailedAuthenticationAttemptsPolicy.h"
#include <utility>

PamFailedAuthenticationAttemptsPolicy::PamFailedAuthenticationAttemptsPolicy(
    const fic::platform::PamPlatformConfig& platformConfig,
    fic::identity::pam::PamCapabilityVerifier::StructuralProof composite)
    : PamOptionPolicy(
          platformConfig,
          fic::platform::PamPolicyFeature::FailedAuthenticationAttempts,
          std::move(composite)) {
    this->policyName = "failed_authentication_attempts";
    this->policyTypeValue =
        std::make_unique<IntPolicyTypeValue>(1, 20, 5);
}
