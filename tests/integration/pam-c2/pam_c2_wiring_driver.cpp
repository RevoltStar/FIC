// C2 production wiring gate driver: exercises the PRODUCTION wiring path —
//   IDENTITY_ACCESS configuration intent (ModuleConfigFileHandler)
//   -> PamPasswordTopologyCoordinator (production desired-state reader)
//   -> PamPasswordTopologyTransitionExecutor (real pam-auth-update)
//   -> MutationJournal
// and the production PAM rollback backend (undoPamCapability with the joint
// C2 transition, exactly what RollbackExecutor dispatches to).
//
// Built and run ONLY inside a disposable container as root by
// tests/integration/pam-c2/pam_c2_wiring_gate.sh. Never run against a real
// host policy state outside the gate harness.
#include "modules/identity_access/IdentityAccessPolicy.h"
#include "modules/identity_access/pam/PamAuthUpdateTopologyManager.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "modules/identity_access/pam/PamManagedPasswordSlotBootstrap.h"
#include "modules/identity_access/pam/PamPasswordTopologyCoordinator.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "modules/identity_access/pam/policies/PamPasswordHistoryOptionPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordHistoryDepthPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordHistoryEnforceForRootPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordMinLengthPolicy.h"
#include "modules/identity_access/pam/policies/PamCapabilityActivationPolicy.h"
#include "modules/identity_access/pam/policies/PamFailedAuthenticationAttemptsPolicy.h"
#include "modules/identity_access/pam/policies/PamFailedAuthenticationCountingPeriodPolicy.h"
#include "modules/identity_access/pam/policies/PamFailedAuthenticationUnlockTimePolicy.h"
#include "modules/identity_access/pam/PamPasswordTopologyState.h"
#include "platform/PlatformExecutableResolver.h"
#include "platform/PlatformProfile.h"
#include "rollback/DaemonMutationJournal.h"
#include "rollback/PamRollback.h"
#ifdef FIC_MFA_SYSTEM_TESTS
#include "Authority.h"
#include "SystemLogin.h"
#endif
#ifdef FIC_MFA_SSH_TESTS
#include "service/sssd/SssdTransactionCoordinator.h"
#endif

#include <fic/core/config/ModuleConfigFileHandler.h>
#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/integrity/CommandHashStore.h>
#include <fic/core/runtime/FicRuntimePaths.h>

#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <optional>
#include <string>
#include <variant>
#include <vector>

using fic::identity::pam::ManagedPwhistorySlotOptions;
using fic::identity::pam::PamPasswordRequestedState;
using fic::identity::pam::PamPasswordTopologyCoordinator;
using fic::rollback::PamRollbackOptions;
using fic::rollback::PamRollbackResult;
using fic::rollback::PamRollbackState;

namespace {

fic::identity::pam::PamCapabilityVerifier::StructuralProof
systemLockoutProof(const fic::platform::PamPlatformConfig& platform) {
#ifdef FIC_MFA_SYSTEM_TESTS
    using namespace fic::identity::pam;
    using namespace mfa_v2::admin;
    using mfa_v2::Lifecycle;
    if (std::getenv("FIC_MFA_SYSTEM_POLICY_GUARD") &&
        Authority().read().facts.lifecycle == Lifecycle::Applied) {
        return [platform](const auto& capability,const auto& services,auto& result) {
            Authority authority;
            // The experimental writer already holds the exclusive lease.
            // After a provider write, the old digest is intentionally stale.
            // This callback proves structure; the caller verifies and
            // publishes the exact authorized file delta separately.
            const auto state = authority.read();
            if (!state.generation || SystemLogin::graph(authority.root,state.generation).empty()) {
                result.detail = "experimental System graph cannot be proven";
                return false;
            }
            PamConfiguration configuration(platform);
            for (const auto& service : services) {
                if (SystemLogin::covers(authority.root,state.generation,service)) continue;
                PamCapabilityVerification verification;
                if (!PamCapabilityVerifier::verify(configuration,platform,{service},capability.capability,
                        capability.provider,verification,PamCapabilityVerificationMode::Structural)) {
                    result.detail = formatPamCapabilityVerification(verification);
                    return false;
                }
            }
            return true;
        };
    }
#else
    (void)platform;
#endif
    return {};
}

bool guardedPolicy(const std::string& command, const std::string& value,
                   const std::function<bool()>& writer) {
#ifdef FIC_MFA_SYSTEM_TESTS
    if (std::getenv("FIC_MFA_SYSTEM_POLICY_GUARD")) {
        using namespace fic::identity::pam::mfa_v2::admin;
        auto operation = SystemPamPolicyChange::Password;
        std::optional<fic::platform::PamFaillockStrategy> strategy;
        if (command == "lockout-activate" ||
            (command == "rollback" && value == "enable_authentication_lockout")) {
            operation = SystemPamPolicyChange::Lockout;
            if (command == "lockout-activate") {
                strategy = fic::platform::parsePamFaillockStrategy(value);
                if (!strategy) return false;
            }
        } else if (command == "lockout-deny") {
            operation = SystemPamPolicyChange::Deny;
        } else if (command == "lockout-fail-interval") {
            operation = SystemPamPolicyChange::FailInterval;
        } else if (command == "lockout-unlock-time") {
            operation = SystemPamPolicyChange::UnlockTime;
        }
        try {
            return Authority().applyPamPolicyChange(operation,strategy,writer);
        } catch (const Failure& error) {
            std::cerr << "System PAM policy writer: " << error.reason << '\n';
            return false;
        }
    }
#else
    (void)command;
    (void)value;
#endif
    return writer();
}

const fic::platform::PlatformExecutableResolver& gateExecutables() {
    fic::platform::PlatformExecutables executables;
    fic::platform::PlatformExecutableSpec spec;
    spec.id = fic::platform::ExecutableId::PamAuthUpdate;
    spec.required = true;
    spec.candidates = {
        std::filesystem::path("/usr/sbin/pam-auth-update"),
        std::filesystem::path("/sbin/pam-auth-update")};
    executables.entries.push_back(spec);
    static fic::platform::PlatformExecutableResolver resolver(executables);
    return resolver;
}

std::unique_ptr<PamPasswordTopologyCoordinator> makeGateCoordinator(
    std::string& error) {
    return PamPasswordTopologyCoordinator::makeProduction(
        gateExecutables(), fic::platform::makeBuildPlatformProfile(), error);
}

std::unique_ptr<fic::identity::pam::PamTopologyManager> makeGateLockoutManager(
    const fic::platform::PamCapabilityConfig& capability,
    const std::vector<std::string>& services, std::string&) {
    return std::make_unique<fic::identity::pam::PamAuthUpdateTopologyManager>(
        fic::platform::makeBuildPlatformProfile().pam, capability, services,
        gateExecutables());
}

PamRollbackOptions::JointTransitionOutcome runTransition(
    bool qualityRequested, bool historyRequested, std::string& error) {
    PamRollbackOptions::JointTransitionOutcome outcome;
    auto coordinator = makeGateCoordinator(error);
    if (!coordinator) {
        outcome.error = error;
        return outcome;
    }
    const PamPasswordRequestedState requested{
        qualityRequested, historyRequested};
    outcome.success = coordinator->transition(requested, error);
    outcome.changedSystemState =
        coordinator->lastResult().changedSystemState;
    outcome.error = error;
    return outcome;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: " << argv[0]
                  << " intent <quality> <history>|apply|rollback <policy>\n";
        return 2;
    }
    const std::string command = argv[1];

    // Production runtime paths: the daemon layout in the disposable gate
    // container (the desired-state reader reads the production config dir).
    if (!fic::core::FicRuntimePaths::isInitialized()) {
        std::string pathsError;
        if (!fic::core::FicRuntimePaths::initializeProduction(pathsError)) {
            std::cerr << "runtime paths initialization failed: "
                      << pathsError << "\n";
            return 2;
        }
    }
    const auto& paths = fic::core::FicRuntimePaths::get();
    for (const auto& directory : {paths.configDir, paths.dataDir,
                                 paths.logDir, paths.runtimeDir})
        std::filesystem::create_directories(directory);
    std::string hashError;
    if (!CommandHashStore::saveHash("/usr/sbin/pam-auth-update", hashError)) {
        std::cerr << "command hash registration failed: " << hashError
                  << "\n";
        return 2;
    }
    // The daemon journal with the gate path: the SAME journal the C2
    // slot writers and the rollback backend use. FIC_PAM_C2_JOURNAL_PATH
    // (prerm release gate) overrides even the gate path: the installed
    // `fic --maintenance pam-password-prerm-prepare` binary reads the
    // PRODUCTION journal path, so the topology provenance for a real
    // package removal must live exactly there.
    {
        const char* journalOverride = std::getenv("FIC_PAM_C2_JOURNAL_PATH");
        std::filesystem::path journalPath =
            journalOverride != nullptr && *journalOverride != '\0'
                ? std::filesystem::path(journalOverride)
                : std::filesystem::path("/var/lib/fic/pam-c2-gate") /
                      "mutation-journal.json";
        fic::rollback::DaemonMutationJournal::instance().setOverridePath(
            journalPath);
    }

#ifdef FIC_MFA_SSH_TESTS
    if (command == "sssd-expiration") {
        using namespace fic::service::sssd;
        if (argc != 5) return 2;
        const std::string kind = argv[2], action = argv[3];
        if (kind != "offline" && kind != "account" && kind != "cache") return 2;
        const auto parameter = kind == "offline" ? SssdManagedParameter::OfflineCredentialsExpiration :
            kind == "account" ? SssdManagedParameter::AccountCacheExpiration : SssdManagedParameter::CacheCredentials;
        auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(hashError);
        if (!journal) return 2;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(70);
        const auto policy = detail_i4::policyIdentity(parameter);
        SssdTransactionCoordinator coordinator(*journal);
        if (action == "release") {
            const auto result = coordinator.release({policy, parameter,
                fic::rollback::SssdReleaseIntent::ReleaseOnly, deadline});
            std::cout << "prepared=" << result.prepared << " released=" << result.physicalReleased
                      << " finalized=" << result.finalized << ' ' << result.diagnostic << '\n';
            return result.success() ? 0 : 1;
        }
        if (action != "apply" && action != "refresh") return 2;
        const SemanticValue value = kind == "cache" ? SemanticValue(true) :
            SemanticValue(Days{static_cast<std::uint32_t>(std::stoul(argv[4]))});
        const auto operation = action == "apply" ? SssdTransactionOperation::Apply : SssdTransactionOperation::Refresh;
        const auto result = coordinator.execute({operation, policy, parameter, value, deadline});
        std::cout << "prepared=" << result.prepared << " installed=" << result.installed
                  << " finalized=" << result.finalized << ' ' << result.diagnostic << '\n';
        return result.success() ? 0 : 1;
    }

    if (command == "sssd-cache-guard") {
        using namespace fic::service::sssd;
        auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(hashError);
        if (!journal) return 2;
        const auto parameter = SssdManagedParameter::CacheCredentials;
        const auto result = SssdTransactionCoordinator(*journal).execute({SssdTransactionOperation::Apply,
            detail_i4::policyIdentity(parameter),parameter,true,
            std::chrono::steady_clock::now()+std::chrono::seconds(30)});
        std::cout << result.diagnostic << '\n';
        return result.status == SssdTransactionStatus::Refused && !result.prepared &&
            result.diagnostic == "SSSD transaction: release experimental mixed SSH MFA before enabling SSSD password caching"
            ? 0 : 1;
    }
#endif

    if (command == "bootstrap") {
        // Package bootstrap of the canonical neutral managed slots (same
        // production component the daemon bootstrap uses).
        fic::identity::pam::PamManagedPasswordSlotBootstrap bootstrap(
            std::filesystem::path("/etc/pam.d"));
        fic::identity::pam::PamManagedPasswordSlotBootstrapResult result;
        if (!bootstrap.run(result, hashError)) {
            std::cerr << "bootstrap failed: " << hashError << "\n";
            return 1;
        }
        for (const auto& outcome : result.slots) {
            std::cout << "bootstrap " << outcome.path << " "
                      << (outcome.status ==
                                  fic::identity::pam::
                                      PamManagedPasswordSlotBootstrapStatus::
                                          Created
                              ? "Created"
                              : "AlreadyPresent")
                      << "\n";
        }
        std::cout << "bootstrap complete="
                  << (result.complete() ? "true" : "false")
                  << " changedSystemState="
                  << (result.changedSystemState ? "true" : "false")
                  << "\n";
        return result.complete() ? 0 : 1;
    }

    if (command == "platform-mode") {
        // Compile-time platform evidence report used by the gates to pick
        // the production-appropriate option strategy assertions.
        const fic::platform::PlatformProfile profile =
            fic::platform::makeBuildPlatformProfile();
        const fic::platform::PamCapabilityConfig* history = nullptr;
        for (const auto& capability : profile.pam.capabilities) {
            if (capability.capability ==
                fic::platform::PamCapability::PasswordHistory) {
                history = &capability;
                break;
            }
        }
        if (history == nullptr) {
            std::cerr << "platform has no history capability\n";
            return 2;
        }
        std::cout << "profileId=" << profile.id << "\n";
        std::cout << "historyMode="
                  << (history->configurationMode ==
                              fic::platform::PamCapabilityConfigurationMode::
                                  ModuleArguments
                          ? "ModuleArguments"
                          : "ProviderConfigFile")
                  << "\n";
        std::cout << "rememberEvidence="
                  << (history->moduleArgumentSupport.pwhistoryRemember ? 1
                                                                       : 0)
                  << "\n";
        std::cout << "enforceEvidence="
                  << (history->moduleArgumentSupport.pwhistoryEnforceForRoot
                          ? 1
                          : 0)
                  << "\n";
        std::cout << "topologyMutable="
                  << (profile.pam.passwordTopologyRuntimeMutable ? 1 : 0)
                  << "\n";
        return 0;
    }

    if (command == "empty-password") {
        auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(hashError);
        const auto profile = fic::platform::makeBuildPlatformProfile();
        const bool ok = journal && guardedPolicy(command,{},[&] {
            return fic::identity::pam::applyEmptyPasswordLogin(profile.pam,*journal,hashError);
        });
        if (!ok) std::cerr << hashError << '\n';
        return ok ? 0 : 1;
    }

    if (command == "lockout-activate" || command == "lockout-deny" ||
        command == "lockout-fail-interval" || command == "lockout-unlock-time") {
        if (argc != 3) return 2;
        const bool activate = command == "lockout-activate";
        const std::string name = activate ? "enable_authentication_lockout" :
            command == "lockout-fail-interval" ? "failed_authentication_counting_period" :
            command == "lockout-unlock-time" ? "failed_authentication_unlock_time" :
            "failed_authentication_attempts";
        ModuleConfigFileHandler config("IDENTITY_ACCESS");
        if (!config.loadConfig() ||
            !config.setPolicyStatus(name, "ENABLE") ||
            !config.setPolicyValue(name, argv[2]) ||
            !config.saveConfig()) return 2;
        const auto profile = fic::platform::makeBuildPlatformProfile();
        if (!activate) {
            return guardedPolicy(command,argv[2],[&] {
                const auto proof = systemLockoutProof(profile.pam);
                if (command == "lockout-fail-interval")
                    return PamFailedAuthenticationCountingPeriodPolicy(profile.pam,proof).apply();
                if (command == "lockout-unlock-time")
                    return PamFailedAuthenticationUnlockTimePolicy(profile.pam,proof).apply();
                return PamFailedAuthenticationAttemptsPolicy(profile.pam,proof).apply();
            }) ? 0 : 1;
        }
        PamCapabilityActivationPolicyOptions options;
        options.managerFactory = makeGateLockoutManager;
        if (profile.pam.systemMfaFaillockCompatibilityGuard) {
            options.systemMfaProofs = PamSystemMfaCompatibilityProofs{
                [&profile](const auto& record, auto strategy, auto& error) {
                    return fic::identity::pam::proveSystemMfaFaillockCompatibility(
                        profile, record, strategy, error);
                },
                [&profile](const auto& services, auto& error) {
                    return fic::identity::pam::verifySystemMfaLockoutScope(
                        profile, services, error);
                }};
        }
        return guardedPolicy(command,argv[2],[&] {
            if (const auto proof = systemLockoutProof(profile.pam)) {
                options.verifier = [&profile,proof](const auto& capability,const auto& services,auto& result) {
                    fic::identity::pam::PamConfiguration config(profile.pam);
                    using namespace fic::identity::pam;
                    return PamCapabilityVerifier::verify(config,profile.pam,services,capability.capability,
                        capability.provider,result,PamCapabilityVerificationMode::Structural,proof);
                };
            }
            PamCapabilityActivationPolicy policy(profile.pam,
                fic::platform::PamCapability::AuthenticationLockout,std::move(options));
            return policy.apply();
        }) ? 0 : 1;
    }

    if (command == "quality-min-length") {
        if (argc != 3) return 2;
        ModuleConfigFileHandler config("IDENTITY_ACCESS");
        if (!config.loadConfig() ||
            !config.setPolicyStatus("password_min_length", "ENABLE") ||
            !config.setPolicyValue("password_min_length", argv[2]) ||
            !config.saveConfig()) return 2;
        const auto profile = fic::platform::makeBuildPlatformProfile();
        PamPasswordMinLengthPolicy policy(profile.pam);
        const bool ok = guardedPolicy(command,{},[&] { return policy.apply(); });
        std::cout << "success=" << (ok ? 1 : 0) << '\n';
        return ok ? 0 : 1;
    }

    if (command == "provider-option") {
        // PRODUCTION classic option-policy path (PamOptionPolicy::applyPam
        // through PamPasswordHistoryOptionPolicy): on a ProviderConfigFile
        // platform this writes the real provider config (e.g.
        // /etc/security/pwhistory.conf) exactly like the daemon policy
        // would, including the full post-mutation semantic verification.
        if (argc < 4) {
            std::cerr << "provider-option requires <depth|enforce> <value>\n";
            return 2;
        }
        // The bare topology executor above uses the same journal as this
        // command. Supply its test configuration intent, then exercise the
        // concrete policy's public apply() instead of an unnamed protected
        // applyPam() call that bypasses type/configuration validation.
        const bool isDepth = std::string(argv[2]) == "depth";
        if (!isDepth && std::string(argv[2]) != "enforce") return 2;
        const std::string name = isDepth ? "password_history_depth"
                                         : "password_history_enforce_for_root";
        ModuleConfigFileHandler config("IDENTITY_ACCESS");
        if (!std::filesystem::exists(config.path())) {
            AtomicWriteOptions create;
            create.createIfMissing = true;
            create.exclusiveCreate = true;
            create.rejectSymlink = true;
            create.fileMode = 0644;
            if (!AtomicFileWriter::write(config.path(), "_schema_version=1\n",
                                         create, &hashError))
                return 2;
        }
        if (!config.loadConfig()) return 2;
        if (!config.hasPolicyStatus("enable_password_quality"))
            config.setPolicyStatus("enable_password_quality", "DISABLE");
        if (!config.setPolicyStatus("enable_password_history", "ENABLE") ||
            !config.setPolicyStatus(name, "ENABLE") ||
            !config.setPolicyValue(name, argv[3]) || !config.saveConfig())
            return 2;
        const auto profile = fic::platform::makeBuildPlatformProfile();
        const auto coordinatorFactory = [] {
            std::string error;
            return makeGateCoordinator(error);
        };
        std::unique_ptr<Policy> policy;
        if (isDepth)
            policy = std::make_unique<PamPasswordHistoryDepthPolicy>(
                profile.pam, coordinatorFactory);
        else
            policy = std::make_unique<PamPasswordHistoryEnforceForRootPolicy>(
                profile.pam, coordinatorFactory);
        const bool ok = guardedPolicy(command,{},[&] { return policy->apply(); });
        std::cout << "success=" << (ok ? 1 : 0) << "\n";
        return ok ? 0 : 1;
    }

    if (command == "intent") {
        if (argc < 4) {
            std::cerr << "intent requires <quality> <history>\n";
            return 2;
        }
        // The configuration intent is written through the production
        // ModuleConfigFileHandler exactly like `fic policy enable/disable`.
        ModuleConfigFileHandler config("IDENTITY_ACCESS");
        if (!config.loadConfig()) {
            std::cerr << "could not load IDENTITY_ACCESS.conf\n";
            return 2;
        }
        if (!config.setPolicyStatus("enable_password_quality",
                std::string(argv[2]) == "1" ? "ENABLE" : "DISABLE") ||
            !config.setPolicyStatus("enable_password_history",
                std::string(argv[3]) == "1" ? "ENABLE" : "DISABLE") ||
            !config.saveConfig()) {
            std::cerr << "could not persist the IDENTITY_ACCESS intent\n";
            return 1;
        }
        std::cout << "intent ok quality=" << argv[2]
                  << " history=" << argv[3] << "\n";
        return 0;
    }

    if (command == "inspect") {
        // Read-only production inspection of the physical topology (the
        // same component and defaults the executor uses: /etc/pam.d +
        // /var/lib/pam + journal ownership).
        fic::identity::pam::PamPasswordStateInspectionOptions options;
        fic::identity::pam::PamPasswordTopologySnapshot snapshot;
        auto& daemonJournal = fic::rollback::DaemonMutationJournal::instance();
        fic::rollback::MutationJournal* journal =
            daemonJournal.tryGet(hashError);
        if (journal == nullptr ||
            !fic::identity::pam::inspectPamPasswordTopology(
                options, *journal, snapshot, hashError)) {
            std::cerr << "inspect failed: " << hashError << "\n";
            return 1;
        }
        std::cout << "ficQualitySelected="
                  << (snapshot.selections.ficQualitySelected ? 1 : 0)
                  << "\n";
        std::cout << "ficHistorySelected="
                  << (snapshot.selections.ficHistorySelected ? 1 : 0)
                  << "\n";
        std::cout << "ficHistoryInitialSelected="
                  << (snapshot.selections.ficHistoryInitialSelected ? 1 : 0)
                  << "\n";
        std::cout << "qualitySlotState="
                  << (snapshot.qualitySlotState ==
                              fic::identity::pam::ManagedPasswordSlotState::
                                  Active
                          ? "Active"
                          : snapshot.qualitySlotState ==
                                  fic::identity::pam::
                                      ManagedPasswordSlotState::Neutral
                              ? "Neutral"
                              : "Broken")
                  << "\n";
        std::cout << "historySlotState="
                  << (snapshot.historySlotState ==
                              fic::identity::pam::ManagedPasswordSlotState::
                                  Active
                          ? "Active"
                          : snapshot.historySlotState ==
                                  fic::identity::pam::
                                      ManagedPasswordSlotState::Neutral
                              ? "Neutral"
                              : "Broken")
                  << "\n";
        std::cout << "historyInitialSlotState="
                  << (snapshot.historyInitialSlotState ==
                              fic::identity::pam::ManagedPasswordSlotState::
                                  Active
                          ? "Active"
                          : snapshot.historyInitialSlotState ==
                                  fic::identity::pam::
                                      ManagedPasswordSlotState::Neutral
                              ? "Neutral"
                              : "Broken")
                  << "\n";
        std::cout << "historyInitialDomainProducer="
                  << (snapshot.generated.historyInitialDomainProducer ? 1 : 0) << "\n";
        std::cout << "localHistoryConsumerHook="
                  << (snapshot.generated.localHistoryConsumerHook ? 1 : 0) << "\n";
        std::cout << "foreignQualityProducer="
                  << (snapshot.foreignQualityProducer ? 1 : 0) << "\n";
        std::cout << "ficQualityOwned="
                  << (snapshot.ownership.ficQualityOwned ? 1 : 0) << "\n";
        std::cout << "ficHistoryOwned="
                  << (snapshot.ownership.ficHistoryOwned ? 1 : 0) << "\n";
        std::cout << "ficHistoryInitialOwned="
                  << (snapshot.ownership.ficHistoryInitialOwned ? 1 : 0)
                  << "\n";
        std::cout << "topologyClass="
                  << (snapshot.classification.topologyClass ==
                              fic::identity::pam::PamPasswordTopologyClass::
                                  FicQuality
                          ? "FicQuality"
                          : snapshot.classification.topologyClass ==
                                  fic::identity::pam::
                                      PamPasswordTopologyClass::
                                          FicHistoryInitial
                              ? "FicHistoryInitial"
                              : snapshot.classification.topologyClass ==
                                      fic::identity::pam::
                                          PamPasswordTopologyClass::
                                              FicQualityPlusFicHistory
                                  ? "FicQualityPlusFicHistory"
                                  : snapshot.classification.topologyClass ==
                                          fic::identity::pam::
                                              PamPasswordTopologyClass::
                                                  ForeignQuality
                                      ? "ForeignQuality"
                                      : snapshot.classification.topologyClass ==
                                              fic::identity::pam::
                                                  PamPasswordTopologyClass::
                                                      ForeignQualityPlusFicHistory
                                          ? "ForeignQualityPlusFicHistory"
                                          : snapshot.classification.topologyClass ==
                                                  fic::identity::pam::
                                                      PamPasswordTopologyClass::
                                                          ForeignQualityPlusFicQuality
                                              ? "ForeignQualityPlusFicQuality"
                                              : snapshot.classification.topologyClass ==
                                              fic::identity::pam::
                                                  PamPasswordTopologyClass::None
                                          ? "None"
                                          : "Other")
                  << "\n";
        return 0;
    }

    if (command == "activate-quality" || command == "activate-history") {
        const auto profile = fic::platform::makeBuildPlatformProfile();
        using fic::platform::PamCapability;
        PamCapabilityActivationPolicyOptions options;
        options.passwordCoordinatorFactory = [] {
            std::string error;
            return makeGateCoordinator(error);
        };
        PamCapabilityActivationPolicy policy(profile.pam,
            command == "activate-quality" ? PamCapability::PasswordQuality
                                           : PamCapability::PasswordHistory,
            std::move(options));
        const bool ok = guardedPolicy(command,{},[&] { return policy.apply(); });
        std::cout << "success=" << (ok ? 1 : 0) << '\n';
        return ok ? 0 : 1;
    }

    if (command == "apply") {
        // The FULL production wiring: the coordinator reads the joint
        // requested state from the configuration intent and performs ONE
        // semantic C2 transition.
        auto coordinator = makeGateCoordinator(hashError);
        if (!coordinator) {
            std::cerr << "coordinator unavailable: " << hashError << "\n";
            return 2;
        }
        std::string error;
        const bool ok = guardedPolicy(command,{},[&] { return coordinator->applyJointRequestedState(error); });
        const auto& result = coordinator->lastResult();
        std::cout << "success=" << (ok ? 1 : 0) << "\n";
        std::cout << "changedSystemState="
                  << (result.changedSystemState ? 1 : 0) << "\n";
        std::cout << "executedActions=";
        for (const std::string& action : result.executedActions) {
            std::cout << action << ",";
        }
        std::cout << "\n";
        std::cout << "error=" << error << "\n";
        return ok ? 0 : 1;
    }

    if (command == "rollback") {
        if (argc < 3) {
            std::cerr << "rollback requires <policy>\n";
            return 2;
        }
        const std::string policyName = argv[2];
        std::string error;
        auto* journal =
            fic::rollback::DaemonMutationJournal::instance().tryGet(error);
        if (journal == nullptr) {
            std::cerr << "journal unavailable: " << error << "\n";
            return 2;
        }
        const std::vector<fic::rollback::MutationRecord> active =
            journal->activeRecords({"IDENTITY_ACCESS", "PAM", policyName});
        if (active.empty()) {
            std::cout << "rollback NothingToDo no active records\n";
            return 0;
        }
        const bool released = guardedPolicy(command,policyName,[&] {
            bool allReleased = true;
            for (const fic::rollback::MutationRecord& record : active) {
                const auto* payload =
                    std::get_if<fic::rollback::UndoDisablePamCapability>(
                        &record.undo.payload);
                if (payload == nullptr) {
                    std::cerr << "record " << record.id
                              << " has a foreign undo payload\n";
                    allReleased = false;
                    continue;
                }
                // Production PAM rollback backend (the exact function
                // RollbackExecutor dispatches to for PAM records).
                PamRollbackOptions options;
                if (policyName == "enable_authentication_lockout") {
                    options.platform = fic::platform::makeBuildPlatformProfile().pam;
                    options.managerFactory = makeGateLockoutManager;
                }
                options.jointTransition =
                    [](bool qualityRequested, bool historyRequested,
                        std::string& transitionError) {
                        return runTransition(qualityRequested, historyRequested,
                            transitionError);
                    };
                options.jointRequestedState =
                    [](bool& qualityRequested, bool& historyRequested,
                        std::string& intentError) {
                        PamPasswordRequestedState requested;
                        if (!fic::identity::pam::readJointPasswordConfigIntent(
                                requested, intentError)) {
                            return false;
                        }
                        qualityRequested = requested.qualityRequested;
                        historyRequested = requested.historyRequested;
                        return true;
                    };
                const PamRollbackResult result = fic::rollback::undoPamCapability(
                    options, record.id, *payload);
                if (policyName == "enable_authentication_lockout" &&
                    (result.state == PamRollbackState::Released ||
                     result.state == PamRollbackState::AlreadyReleased) &&
                    !journal->setStatus(record.id, fic::rollback::MutationStatus::RolledBack, error)) {
                    std::cerr << "rollback journal update failed: " << error << '\n';
                    return false;
                }
                const char* stateName = "Failed";
                if (result.state == PamRollbackState::Released) {
                    stateName = "Released";
                } else if (result.state == PamRollbackState::AlreadyReleased) {
                    stateName = "AlreadyReleased";
                } else if (result.state == PamRollbackState::Conflict) {
                    stateName = "Conflict";
                }
                std::cout << "rollback record=" << record.id << " state="
                          << stateName << " message=" << result.message << "\n";
                if (result.state != PamRollbackState::Released &&
                    result.state != PamRollbackState::AlreadyReleased) {
                    allReleased = false;
                }
            }
            return allReleased;
        });
        return released ? 0 : 1;
    }

    std::cerr << "unknown command: " << command << "\n";
    return 2;
}

