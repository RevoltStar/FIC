#include "modules/identity_access/pam/policies/PamFailedAuthenticationCountingPeriodPolicy.h"
#include <utility>

PamFailedAuthenticationCountingPeriodPolicy::
    PamFailedAuthenticationCountingPeriodPolicy(
        const fic::platform::PamPlatformConfig& platformConfig,
        fic::identity::pam::PamCapabilityVerifier::StructuralProof composite)
    : PamOptionPolicy(
          platformConfig,
          fic::platform::PamPolicyFeature::
              FailedAuthenticationCountingPeriod,std::move(composite)) {
    this->policyName = "failed_authentication_counting_period";
    this->policyTypeValue =
        std::make_unique<IntPolicyTypeValue>(1, 86400, 900);
}
