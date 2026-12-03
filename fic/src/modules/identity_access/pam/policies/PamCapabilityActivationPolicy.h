#ifndef FIC_PAM_CAPABILITY_ACTIVATION_POLICY_H
#define FIC_PAM_CAPABILITY_ACTIVATION_POLICY_H

#include "modules/identity_access/pam/PamCapabilityVerifier.h"
#include "modules/identity_access/pam/PamMfaCompatibility.h"
#include "modules/identity_access/pam/PamPasswordTopologyCoordinator.h"
#include "modules/identity_access/pam/PamPolicy.h"
#include "modules/identity_access/pam/PamTopologyManager.h"

#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>

inline const char* pamCapabilityActivationPolicyName(
    fic::platform::PamCapability capability) {
    switch (capability) {
    case fic::platform::PamCapability::AuthenticationLockout:
        return "enable_authentication_lockout";
    case fic::platform::PamCapability::PasswordHistory:
        return "enable_password_history";
    case fic::platform::PamCapability::PasswordQuality:
        return "enable_password_quality";
    case fic::platform::PamCapability::IncidentAccessGate:
        break;
    }
    throw std::logic_error("unsupported PAM capability activation policy");
}

// Proofs that let the generic activation policy cooperate with a private
// System MFA owner without knowing which platform that owner belongs to.
// Supplied by the platform composition that declares
// PamPlatformConfig::systemMfaFaillockCompatibilityGuard; a composition
// without a System MFA owner leaves them empty and performs no gating.
struct PamSystemMfaCompatibilityProofs {
    using Scope = std::function<bool(
        const std::vector<std::string>&, std::string&)>;

    // Journal-owned faillock presence/strategy proof for the requested value.
    fic::identity::pam::SystemMfaFaillockProof faillock;
    // Post-apply proof of the requested lockout scope while MFA is owned.
    Scope scope;
};

struct PamCapabilityActivationPolicyOptions {
    using ManagerFactory = std::function<std::unique_ptr<
        fic::identity::pam::PamTopologyManager>(
            const fic::platform::PamCapabilityConfig&,
            const std::vector<std::string>&,
            std::string&)>;
    using Verifier = std::function<bool(
        const fic::platform::PamCapabilityConfig&,
        const std::vector<std::string>&,
        fic::identity::pam::PamCapabilityVerification&)>;

    ManagerFactory managerFactory;
    Verifier verifier;

    // Joint C2 password topology coordinator factory. Used ONLY for the
    // PasswordQuality/PasswordHistory activation policies on platforms
    // where the joint C2 path is validated (evidence-based support lift).
    // When set for those capabilities, applyPam delegates to ONE joint
    // topology transition (configuration intent of the pair) and never
    // uses the legacy single-capability manager path below — the physical
    // state is a joint (Q, H) topology, not two independent mutations.
    std::function<std::unique_ptr<
        fic::identity::pam::PamPasswordTopologyCoordinator>()>
        passwordCoordinatorFactory;

    // Platform-composition-supplied System MFA interaction. Present only when
    // the composition declares a private System MFA owner; the generic policy
    // never inspects the platform identity to decide whether to use it.
    std::optional<PamSystemMfaCompatibilityProofs> systemMfaProofs;
};

class PamCapabilityActivationPolicy final : public PamPolicy {
public:
    PamCapabilityActivationPolicy(
        fic::platform::PamPlatformConfig platformConfig,
        fic::platform::PamCapability capability,
        PamCapabilityActivationPolicyOptions options = {});

    fic::platform::PamCapability capability() const { return capability_; }

    // pam_faillock strategy encoded by a policy value. Only meaningful for
    // the AuthenticationLockout capability.
    std::optional<fic::platform::PamFaillockStrategy> strategyForValue(
        const std::string& value) const;

protected:
    bool applyPam(const std::string& expectedValue) override;

private:
    fic::platform::PamPlatformConfig platformConfig_;
    fic::platform::PamCapability capability_;
    PamCapabilityActivationPolicyOptions options_;

    bool strategyAware() const;

    bool verifyFresh(
        const fic::platform::PamCapabilityConfig& capability,
        const std::vector<std::string>& services,
        fic::identity::pam::PamCapabilityVerification& verification,
        const fic::identity::pam::PamCapabilityVerifier::StructuralProof& composite = {}) const;
};

#endif
