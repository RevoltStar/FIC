#ifndef FIC_IDENTITY_ACCESS_PAM_CAPABILITY_VERIFIER_H
#define FIC_IDENTITY_ACCESS_PAM_CAPABILITY_VERIFIER_H

#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"

#include <functional>
#include <string>
#include <vector>

namespace fic::identity::pam {

enum class PamEnforcementState {
    Missing,
    Inactive,
    Ineffective,
    Broken,
    Conflicting,
    Effective
};

enum class PamCapabilityVerificationMode {
    Structural,
    SecurityEffective
};

struct PamCapabilityVerification {
    PamEnforcementState state = PamEnforcementState::Broken;
    PamProviderInspection inspection;
    std::vector<PamFlowViolation> violations;
    std::string detail;
};

class PamCapabilityVerifier {
public:
    static bool inspectDomainAuthentication(
        PamConfiguration& configuration,
        const fic::platform::PamPlatformConfig& platform,
        bool& present, std::string& error);

    static bool verifyPasswordQualityScope(
        PamConfiguration& configuration,
        const fic::platform::PamPlatformConfig& platform,
        const fic::platform::PamCapabilityConfig& capability,
        const PamProviderInspection& inspection, std::string& error);
    static bool verifyForeignHistoryScope(
        PamConfiguration& configuration,
        const fic::platform::PamPlatformConfig& platform,
        const fic::platform::PamCapabilityConfig& capability,
        const PamProviderInspection& inspection, std::string& error,
        bool requireManagedArguments = false);

    using StructuralProof = std::function<bool(
        const fic::platform::PamCapabilityConfig&, const std::vector<std::string>&,
        PamCapabilityVerification&)>;
    // Shared C2 policy gate. Ownership/recovery remain with its coordinator;
    // this proves provider trust and full-scope control flow for BOTH members.
    static bool verifyPasswordDomain(
        const fic::platform::PamPlatformConfig& platformConfig,
        PamCapability requiredCapability, bool qualityRequested,
        bool historyRequested, bool after, std::string& error,
        const StructuralProof& proof = {}, bool requireManagedHistoryArguments = false);

    static bool verify(
        PamConfiguration& configuration,
        const fic::platform::PamPlatformConfig& platformConfig,
        const std::vector<std::string>& services,
        PamCapability capability,
        PamProviderKind provider,
        PamCapabilityVerification& verification,
        PamCapabilityVerificationMode mode =
            PamCapabilityVerificationMode::SecurityEffective,
        const StructuralProof& fullScopeProof = {});
};

std::string pamEnforcementStateName(PamEnforcementState state);
std::string formatPamCapabilityVerification(
    const PamCapabilityVerification& verification);

} // namespace fic::identity::pam

#endif // FIC_IDENTITY_ACCESS_PAM_CAPABILITY_VERIFIER_H
