#ifndef FIC_IDENTITY_ACCESS_PAM_OPTION_POLICY_H
#define FIC_IDENTITY_ACCESS_PAM_OPTION_POLICY_H

#include "modules/identity_access/pam/PamPolicy.h"
#include "modules/identity_access/pam/PamCapabilityVerifier.h"
#include "modules/identity_access/pam/PamProviderCatalog.h"
#include "platform/PlatformProfile.h"

#include <cstddef>
#include <string>
#include <vector>

class PamOptionPolicy : public PamPolicy {
public:
    ~PamOptionPolicy() override = default;

protected:
    PamOptionPolicy(
        fic::platform::PamPlatformConfig platformConfig,
        fic::platform::PamPolicyFeature feature,
        fic::identity::pam::PamCapabilityVerifier::StructuralProof composite = {});

    bool applyPam(const std::string& expectedValue) override;

    // Step 7B/7C/7D: journal-backed managed provider block path for the
    // whitelisted provider scalar assignment contracts (faillock +
    // pwquality + pwhistory scalars — see usesPamProviderManagedEntry).
    // Runs the full crash-safe lifecycle (PamProviderManagedEntryExecutor)
    // instead of the legacy setExpectedState/PamConfigFileTransaction
    // writer.
    bool applyManagedProviderEntry(
        const fic::platform::PamCapabilityConfig& capability,
        const std::vector<std::string>& services,
        const fic::identity::pam::PamProviderPolicyBinding& binding,
        const std::string& nativeExpectedValue);

    // Step 7E: journal-backed managed provider block path for the
    // whitelisted set-only Flag bindings (faillock even_deny_root,
    // pwquality/pwhistory enforce_for_root — see
    // usesPamProviderManagedEntry). Runs the full crash-safe lifecycle of
    // PamProviderManagedFlagExecutor: desired=true → FIC-owned bare flag;
    // desired=false → FIC-owned disabled sentinel + suppression wrappers
    // around every suppressible foreign active occurrence (the foreign
    // bytes stay in the file; the journal stores only provenance ids).
    bool applyManagedProviderFlag(
        const fic::platform::PamCapabilityConfig& capability,
        const std::vector<std::string>& services,
        const fic::identity::pam::PamProviderPolicyBinding& binding,
        bool expectedFlagEnabled);

    bool verifyCapability(
        fic::identity::pam::PamConfiguration&, const std::vector<std::string>&,
        fic::platform::PamCapability, fic::platform::PamProviderKind,
        fic::identity::pam::PamCapabilityVerification&,
        fic::identity::pam::PamCapabilityVerificationMode =
            fic::identity::pam::PamCapabilityVerificationMode::SecurityEffective) const;

    virtual bool verifyPostMutationPamState(
        const fic::platform::PamCapabilityConfig& capability,
        const std::vector<std::string>& services,
        const fic::identity::pam::PamProviderPolicyBinding& binding,
        const std::string& nativeExpectedValue,
        bool expectedFlagEnabled,
        std::size_t& verifiedServiceCount,
        std::string& error) const;

    // Platform composition and feature of this option policy; visible to
    // the derived policy strategy layers (Step 6 history option policies
    // re-derive the C2 capability decision from it).
    fic::platform::PamPlatformConfig platformConfig_;
    fic::platform::PamPolicyFeature feature_;
    fic::identity::pam::PamCapabilityVerifier::StructuralProof composite_;
};

#endif // FIC_IDENTITY_ACCESS_PAM_OPTION_POLICY_H
