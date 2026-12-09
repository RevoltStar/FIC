#include "modules/identity_access/pam/PamCapabilityVerifier.h"

#include "modules/identity_access/pam/PamPlatformComposition.h"
#include "modules/identity_access/pam/PamManagedPasswordSlots.h"
#include "modules/identity_access/pam/PamProviderSemanticVerifier.h"

#include <algorithm>

namespace fic::identity::pam {
namespace {

bool hasDomainAuthenticationProvider(const std::vector<PamStackEntry>& entries) {
    return std::any_of(entries.begin(), entries.end(), [](const auto& entry) {
        const auto module = std::filesystem::path(entry.rule.module).filename();
        return module == "pam_sss.so" || module == "pam_winbind.so" ||
            module == "pam_ldap.so" || module == "pam_krb5.so" ||
            hasDomainAuthenticationProvider(entry.substack);
    });
}

bool provePasswordFlow(
    PamConfiguration& configuration,
    const fic::platform::PamPlatformConfig& platform,
    const PamProviderInspection& inspection,
    const PamPasswordFlowRequirements& requirements, std::string& error) {
    error.clear();
    for (const auto& service : inspection.services) {
        PamEffectiveStack stack;
        PamPasswordFlowAnalysis analysis;
        if (!configuration.buildEffectiveStack(service, PamManagementGroup::Password, stack, error) ||
            !analyzePasswordFlow(stack, platform, requirements, analysis, error))
            return false;
        if (!analysis.violations.empty()) {
            error = formatPamFlowViolation(analysis.violations.front());
            return false;
        }
    }
    return true;
}

} // namespace

bool PamCapabilityVerifier::inspectDomainAuthentication(
    PamConfiguration& configuration,
    const fic::platform::PamPlatformConfig& platform,
    bool& present, std::string& error) {
    present = false;
    const auto* scope = scopeConfig(
        platform, fic::platform::PamScope::EffectiveAuthenticationStack);
    std::vector<std::string> services;
    if (!scope || !configuration.existingServices(scope->services, services, error) ||
        services.empty()) {
        if (error.empty()) error = "no PAM authentication services for subject-scope proof";
        return false;
    }
    for (const auto& service : services) {
        PamEffectiveStack stack;
        if (!configuration.buildEffectiveStack(service, PamManagementGroup::Auth, stack, error))
            return false;
        present |= hasDomainAuthenticationProvider(stack.entries);
    }
    return true;
}

bool PamCapabilityVerifier::verifyPasswordQualityScope(
    PamConfiguration& configuration,
    const fic::platform::PamPlatformConfig& platform,
    const fic::platform::PamCapabilityConfig& capability,
    const PamProviderInspection& inspection, std::string& error) {
    if (capability.capability != PamCapability::PasswordQuality ||
        capability.topology != fic::platform::PamTopologyStrategyKind::PamAuthUpdate ||
        capability.subjectScope != fic::platform::PamIdentitySubjectScope::LocalUsersOnly ||
        std::all_of(inspection.providerRules.begin(), inspection.providerRules.end(),
            [](const auto& rule) {
                return rule.source.filename() == PamManagedPasswordSlots::qualitySlot().fileName;
            })) return true;
    if (capability.provider != PamProviderKind::PamPwquality) {
        error = "unsupported foreign local-only Quality provider";
        return false;
    }
    PamProviderSemanticFailure failure;
    if (!PamProviderSemanticVerifier::verifyCapability(
            inspection, capability, true, failure, error)) return false;
    bool domain = false;
    if (!inspectDomainAuthentication(configuration, platform, domain, error)) return false;
    if (!domain) return true;
    if (PamProviderSemanticVerifier::verifyLocalPwquality(inspection, capability, error))
        return true;
    return provePasswordFlow(configuration, platform, inspection,
        {.requireQuality = true, .requireLocalQualityReach = true}, error);
}

bool PamCapabilityVerifier::verifyForeignHistoryScope(
    PamConfiguration& configuration,
    const fic::platform::PamPlatformConfig& platform,
    const fic::platform::PamCapabilityConfig& capability,
    const PamProviderInspection& inspection, std::string& error,
    bool requireManagedArguments) {
    if (capability.capability != PamCapability::PasswordHistory ||
        capability.topology != fic::platform::PamTopologyStrategyKind::PamAuthUpdate)
        return true;
    if (std::all_of(inspection.providerRules.begin(), inspection.providerRules.end(),
            [](const auto& rule) {
                const auto name = rule.source.filename();
                return name == PamManagedPasswordSlots::historyNormalSlot().fileName ||
                       name == PamManagedPasswordSlots::historyInitialSlot().fileName;
            })) return true;
    if (requireManagedArguments) {
        error = "cannot manage module arguments of an external History provider";
        return false;
    }
    if (capability.provider != PamProviderKind::PamPwhistory ||
        platform.configDirectories.empty() ||
        !std::all_of(inspection.providerRules.begin(), inspection.providerRules.end(),
            [&](const auto& rule) {
                return rule.source == platform.configDirectories.front() / "common-password" &&
                    rule.control == "requisite" &&
                    PamProviderInspector::hasArgument(rule, "use_authtok");
            })) {
        error = "external History requires a direct requisite pam_pwhistory use_authtok rule in common-password";
        return false;
    }
    PamProviderSemanticFailure failure;
    if (!PamProviderSemanticVerifier::verifyCapability(
            inspection, capability, true, failure, error)) return false;
    bool domain = false;
    if (!inspectDomainAuthentication(configuration, platform, domain, error)) return false;
    return provePasswordFlow(configuration, platform, inspection,
        {.requireHistory = true, .localHistory = domain, .requireLocalHistoryReach = domain}, error);
}

bool PamCapabilityVerifier::verifyPasswordDomain(
    const fic::platform::PamPlatformConfig& platformConfig,
    PamCapability requiredCapability, bool qualityRequested,
    bool historyRequested, bool after, std::string& proofError,
    const StructuralProof& customProof, bool requireManagedHistoryArguments) {
    const auto verifyFresh = [&](const fic::platform::PamCapabilityConfig& config,
                                 const std::vector<std::string>& services,
                                 PamCapabilityVerification& proof) {
        if (customProof) return customProof(config, services, proof);
        PamConfiguration configuration(platformConfig);
        return verify(configuration, platformConfig, services, config.capability,
            config.provider, proof, PamCapabilityVerificationMode::Structural);
    };
    for (const auto member : {fic::platform::PamCapability::PasswordQuality,
                              fic::platform::PamCapability::PasswordHistory}) {
        const fic::platform::PamCapabilityConfig* config = nullptr;
        const std::vector<std::string>* memberServices = nullptr;
        if (!fic::identity::pam::resolveCapability(platformConfig, member,
                config, memberServices, proofError)) return false;
        if (config->topology != fic::platform::PamTopologyStrategyKind::PamAuthUpdate)
            continue;
        const bool required = member == requiredCapability ||
            (member == fic::platform::PamCapability::PasswordQuality
                ? qualityRequested : historyRequested);
        fic::identity::pam::PamCapabilityVerification proof;
        if (!verifyFresh(*config, *memberServices, proof)) {
            // An Inactive result can describe only the FIRST missing
            // service. Prove absence across the whole existing scope;
            // a partially connected mechanism is not absent.
            const auto isAbsent = [&](const auto& value) {
                return value.state == fic::identity::pam::PamEnforcementState::Inactive ||
                    (!required && value.state ==
                        fic::identity::pam::PamEnforcementState::Missing);
            };
            bool absent = (!after || !required) && isAbsent(proof);
            fic::identity::pam::PamConfiguration configuration(platformConfig);
            std::vector<std::string> existing;
            if (absent && !configuration.existingServices(*memberServices, existing, proofError))
                absent = false;
            for (const auto& service : existing) {
                fic::identity::pam::PamCapabilityVerification perService;
                if (verifyFresh(*config, {service}, perService) || !isAbsent(perService)) {
                    absent = false;
                    break;
                }
            }
            if (!absent) {
                proofError = (member == PamCapability::PasswordQuality ? "enable_password_quality" : "enable_password_history") + std::string(": ") +
                    fic::identity::pam::formatPamCapabilityVerification(proof);
                return false;
            }
        } else if (member == PamCapability::PasswordQuality && required) {
            PamConfiguration configuration(platformConfig);
            if (!verifyPasswordQualityScope(configuration, platformConfig, *config,
                                            proof.inspection, proofError)) return false;
        } else if (member == PamCapability::PasswordHistory && (required || qualityRequested)) {
            PamConfiguration configuration(platformConfig);
            if (!verifyForeignHistoryScope(configuration, platformConfig, *config,
                                           proof.inspection, proofError,
                                           requireManagedHistoryArguments)) return false;
        }
    }
    return true;
}

bool PamCapabilityVerifier::verify(
    PamConfiguration& configuration,
    const fic::platform::PamPlatformConfig& platformConfig,
    const std::vector<std::string>& services,
    PamCapability capability,
    PamProviderKind provider,
    PamCapabilityVerification& verification,
    PamCapabilityVerificationMode mode, const StructuralProof& fullScopeProof) {
    verification = PamCapabilityVerification{};
    PamProviderInspectionFailure inspectionFailure =
        PamProviderInspectionFailure::None;
    std::string error;
    if (!PamProviderInspector::inspect(
            configuration,
            services,
            capability,
            provider,
            verification.inspection,
            error,
            &inspectionFailure)) {
        if (inspectionFailure == PamProviderInspectionFailure::Inactive) {
            std::string fileError;
            const auto fileState =
                PamProviderInspector::inspectExpectedProviderFile(
                    provider, platformConfig.moduleDirectories, fileError);
            if (fileState == PamProviderFileState::Missing) {
                verification.state = PamEnforcementState::Missing;
                verification.detail = fileError + "; " + error;
            } else if (fileState == PamProviderFileState::Untrusted) {
                verification.state = PamEnforcementState::Broken;
                verification.detail = fileError;
            } else {
                verification.state = PamEnforcementState::Inactive;
                verification.detail = error;
            }
        } else if (inspectionFailure ==
                   PamProviderInspectionFailure::Conflicting) {
            verification.state = PamEnforcementState::Conflicting;
            verification.detail = error;
        } else {
            verification.state = PamEnforcementState::Broken;
            verification.detail = error;
        }
        return false;
    }

    if (!PamProviderInspector::verifyProviderFiles(
            verification.inspection,
            platformConfig.moduleDirectories,
            error) ||
        !PamProviderInspector::verifyConfigurationFiles(
            verification.inspection,
            error)) {
        verification.state = PamEnforcementState::Broken;
        verification.detail = error;
        return false;
    }

    const auto* configuredCapability = capabilityConfig(
        platformConfig, capability);
    if (configuredCapability == nullptr ||
        configuredCapability->provider != provider ||
        (configuredCapability->configurationMode ==
             fic::platform::PamCapabilityConfigurationMode::ProviderConfigFile &&
         !PamProviderInspector::verifyExternalConfigContract(
             verification.inspection,
             *configuredCapability, error))) {
        verification.state = PamEnforcementState::Broken;
        verification.detail = configuredCapability == nullptr
            ? "PAM capability is absent from platform composition"
            : error;
        return false;
    }

    PamProviderSemanticFailure semanticFailure =
        PamProviderSemanticFailure::None;
    if (!PamProviderSemanticVerifier::verifyCapability(
            verification.inspection,
            *configuredCapability,
            mode == PamCapabilityVerificationMode::SecurityEffective,
            semanticFailure,
            error)) {
        verification.state = semanticFailure ==
                PamProviderSemanticFailure::Ineffective
            ? PamEnforcementState::Ineffective
            : PamEnforcementState::Broken;
        verification.detail = error;
        return false;
    }

    bool scopedFaillock = false;
    if (capability == PamCapability::AuthenticationLockout &&
        configuredCapability->topology == fic::platform::PamTopologyStrategyKind::PamAuthUpdate &&
        configuredCapability->subjectScope ==
            fic::platform::PamIdentitySubjectScope::LocalUsersOnly) {
        bool allManaged = !verification.inspection.providerRules.empty();
        for (const auto& rule : verification.inspection.providerRules) {
            const auto name = rule.source.filename();
            const bool managed =
                name == "fic-faillock-preauth" || name == "fic-faillock-authfail" ||
                name == "fic-faillock-authsucc" || name == "fic-faillock-account";
            allManaged &= managed;
            if (managed && !PamProviderInspector::hasArgument(rule, "local_users_only")) {
                verification.state = PamEnforcementState::Broken;
                verification.detail = "managed faillock invocation requires local_users_only: " +
                    rule.source.string();
                return false;
            }
        }
        if (!allManaged) {
            bool domain = false;
            if (!inspectDomainAuthentication(configuration, platformConfig, domain, error) ||
                (domain && !PamProviderSemanticVerifier::verifyLocalFaillock(
                    verification.inspection, *configuredCapability, error))) {
                verification.state = PamEnforcementState::Ineffective;
                verification.detail = error;
                return false;
            }
            scopedFaillock = domain;
        } else {
            scopedFaillock = true;
        }
    }

    // Provider trust/configuration/semantic checks above are never bypassed.
    // A caller owning a composite topology may supply its existing full-scope
    // graph proof instead of the standalone capability control-flow model.
    if (fullScopeProof && !fullScopeProof(*configuredCapability,verification.inspection.services,verification))
        return false;
    if (!fullScopeProof) for (const auto& service : verification.inspection.services) {
        PamControlFlowAnalysis analysis;
        if (!PamControlFlowAnalyzer::analyze(
                configuration,
                platformConfig,
                service,
                capability,
                provider,
                analysis,
                error,
                scopedFaillock)) {
            verification.state = PamEnforcementState::Broken;
            verification.detail = error;
            return false;
        }
        if (!analysis.effective) {
            verification.violations.insert(
                verification.violations.end(),
                analysis.violations.begin(),
                analysis.violations.end());
        }
    }

    if (!verification.violations.empty()) {
        verification.state = PamEnforcementState::Ineffective;
        verification.detail = formatPamFlowViolation(
            verification.violations.front());
        return false;
    }

    verification.state = PamEnforcementState::Effective;
    verification.detail = pamProviderName(provider) +
        " is effective for all configured PAM services";
    return true;
}

std::string pamEnforcementStateName(PamEnforcementState state) {
    switch (state) {
    case PamEnforcementState::Missing:
        return "missing";
    case PamEnforcementState::Inactive:
        return "inactive";
    case PamEnforcementState::Ineffective:
        return "ineffective";
    case PamEnforcementState::Broken:
        return "broken";
    case PamEnforcementState::Conflicting:
        return "conflicting";
    case PamEnforcementState::Effective:
        return "effective";
    }
    return "unknown";
}

std::string formatPamCapabilityVerification(
    const PamCapabilityVerification& verification) {
    return "state=" + pamEnforcementStateName(verification.state) +
        ": " + verification.detail;
}

} // namespace fic::identity::pam
