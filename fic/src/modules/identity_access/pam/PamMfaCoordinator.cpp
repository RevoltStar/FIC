#include "modules/identity_access/pam/PamMfaCoordinator.h"
#ifdef FIC_MFA_V2_BACKEND
#include "daemon/MfaV2Backend.h"
#include "SystemLogin.h"
#endif
#include "modules/identity_access/pam/PamMfaSshDiscovery.h"
#include "modules/identity_access/IdentityAccessPolicy.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamProviderManagedLock.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "modules/net/ssh/SshMfaPolicy.h"
#include "modules/net/ssh/SshResourceLock.h"
#include "rollback/RollbackExecutor.h"
#include <fic/core/config/ModuleConfigFileHandler.h>
#include <stdexcept>
#include <fic/core/process/ProcessExecutor.h>
#include <sys/stat.h>

namespace fic::identity::pam {
#ifdef FIC_ACTIVATOR_TESTING
static std::function<bool(const char*,std::string&)> testStepHook;
void setMfaCoordinatorStepHookForTests(std::function<bool(const char*,std::string&)> hook) { testStepHook=std::move(hook); }
#endif
namespace {
MfaLifecycleOperations::Step nativeStep(const char* name, MfaLifecycleOperations::Step step) {
    return [name,step=std::move(step)](std::string& error) {
#ifdef FIC_ACTIVATOR_TESTING
        if (testStepHook && !testStepHook(name,error)) return false;
#else
        (void)name;
#endif
        return step(error);
    };
}
} // namespace
namespace {
using namespace fic::rollback;
using Result = MfaLifecycleResult;
const PolicyRef pamOwner{"IDENTITY_ACCESS", "PAM", systemMfaPolicy};
const PolicyRef sshOwner{"NET", "SshEdit", sshMfaPolicy};


struct Locks {
    std::unique_lock<std::mutex> identity{IdentityAccessPolicy::configurationMutex()};
    std::unique_lock<std::mutex> ssh{sshResourceMutex()};
    PamProviderManagedLock::Handle pam;
    explicit Locks(std::string& error) {
        if (!PamProviderManagedLock::acquire(pam, error)) throw std::runtime_error(error);
    }
};

bool provePamOwnership(const fic::platform::PlatformProfile& platform, MutationJournal& journal,
                       std::string& error) {
    if (!journal.proveCurrentSshMfaAuthority(error)) return false;
    const auto records = journal.activeRecords(pamOwner);
    const auto state = inspectSystemMfa(platform, "/usr/share/pam-configs", "/var/lib/pam");
    if (state.state == PamSystemMfaState::Unprovable) { error = state.detail; return false; }
    if (records.empty()) {
        if (state.state == PamSystemMfaState::Absent) return true;
        error = "System MFA has no journal ownership"; return false;
    }
    if (records.size() != 1) { error = "System MFA ownership is ambiguous"; return false; }
    return preflightSystemMfaRelease(platform, records.front(), error);
}
fic::ssh::SshMfaReleaseIntent releaseIntent(const fic::ssh::MfaConfiguration& configuration) {
    fic::ssh::SshMfaReleaseIntent intent;
    intent.path = configuration.netPath; intent.generation = configuration.net;
    intent.survivingPolicies = configuration.ordinary;
    return intent;
}
Result failure(const std::exception& exception) {
    Result result; result.detail = exception.what(); result.applied = false; return result;
}
}

Result applyMfa(const fic::platform::PlatformProfile& platform,
                const fic::platform::PlatformExecutableResolver& executables, MutationJournal& journal,
                MfaLifecycleOperations::Step admission) {
    try {
        if (platform.id != "debian-13" && !platform.pam.experimentalSystemMfaTtyOnly)
            throw std::runtime_error("System MFA is unsupported on this platform");
#ifdef FIC_MFA_V2_BACKEND
        (void)executables;
        std::string error;
        const auto configuration = fic::ssh::captureMfaConfiguration();
        if (!configuration.enabled)
            throw std::runtime_error("MFA v2 requires authoritative ENABLE");
        if (admission && !admission(error)) throw std::runtime_error(error);
        auto& authority = fic::daemon::mfaV2Authority();
        authority.transition(true,&journal);
        if (!fic::ssh::mfaConfigurationMatches(configuration,error))
            throw std::runtime_error("MFA desired configuration changed during activation");
        Result result;
        result.ok = result.applied = true;
        result.detail = !platform.pam.experimentalSystemMfaTtyOnly &&
            (!configuration.unlockGraceConfigured || !configuration.unlockGraceMinutes)
            ? "[mfa2:GraceFallback]" : "Applied: MFA v2";
        return result;
#else
        std::string error; Locks locks(error);
        const auto configuration = fic::ssh::captureMfaConfiguration();
        if (!configuration.unlockGraceMinutes)
            throw std::runtime_error("invalid internal mfa_unlock_grace_period: expected canonical -1..60");
        if (!configuration.enabled) throw std::runtime_error("MFA requires authoritative ENABLE");
        MfaLifecycleOperations operations;
        operations.checkAuthority = [&](auto& detail) { return fic::ssh::mfaConfigurationMatches(configuration, detail); };
        if (admission && !admission(error)) throw std::runtime_error(error);
        const bool ssh = proveSshPresence(platform, journal);
        operations.sshPresent = ssh;
        operations.existingSystemOwner = !journal.activeRecords(pamOwner).empty();
        operations.ensureSsh = [&](auto& detail) {
            return !ssh || fic::ssh::applySshMfa(journal, configuration, detail);
        };
        operations.ensurePam = [&](auto& detail) {
            PamSystemMfaTransactionOptions options;
            options.activationStateFile = MfaActivationPaths::production().file;
            options.publishUnlockTransactions = true;
            options.unlockGraceMinutes = *configuration.unlockGraceMinutes;
            return applySystemMfa(platform, executables, journal, options, detail);
        };
        operations.verifyPam = [&](auto& detail) { return verifyDebian13SystemMfa(platform, "/usr/share/pam-configs", "/var/lib/pam", detail); };
        operations.verifySsh = operations.ensureSsh; // existing-owned path: fresh proof, no configuration publication
        operations.ensureSsh=nativeStep("ssh",operations.ensureSsh);
        operations.ensurePam=nativeStep("pam",operations.ensurePam);
        operations.verifySsh=nativeStep("final-ssh",operations.verifySsh);
        auto result = runMfaEnable(operations);
        if (result.ok && proveSshPresence(platform, journal) != ssh)
            throw std::runtime_error("SSH installation changed during MFA apply; reapply required");
        if (result.ok) result.detail = ssh ? "Applied: System PAM and SSH" : "Applied: System PAM (SSH absent)";
        return result;
#endif
#ifdef FIC_MFA_V2_BACKEND
    } catch (const mfa_v2::admin::Failure& error) {
        return failure(std::runtime_error(error.reason));
#endif
    } catch (const std::exception& exception) { return failure(exception); }
}

Result applyMfaUnlockGracePeriod(const fic::platform::PlatformProfile& platform,
                                 MutationJournal& journal) {
#ifndef FIC_MFA_V2_BACKEND
    bool published = false;
#else
    (void)journal;
#endif
    try {
        if (platform.id != "debian-13") throw std::runtime_error("MFA coordinator is Debian 13 only");
#ifdef FIC_MFA_V2_BACKEND
#ifdef FIC_MFA_V2_UNLOCK
        const auto configuration = fic::ssh::captureMfaConfiguration();
        if (!configuration.unlockGraceMinutes)
            throw std::runtime_error("invalid internal mfa_unlock_grace_period");
        if (configuration.enabled)
            fic::daemon::mfaV2Authority().setUnlockGrace(*configuration.unlockGraceMinutes);
        Result result;
        result.ok = result.applied = true;
        return result;
#else
        throw std::runtime_error("Unlock Grace is unavailable");
#endif
#else
        std::string error; Locks locks(error);
        const auto configuration = fic::ssh::captureMfaConfiguration();
        if (!configuration.unlockGraceMinutes)
            throw std::runtime_error("invalid internal mfa_unlock_grace_period: expected canonical -1..60");
        if (!configuration.enabled) {
            Result result; result.ok = true;
            result.detail = "Grace desired value validated; MFA disabled, no effects requested";
            return result;
        }
        // Existing physical SSH ownership/input proof, never runtime activation.
        // A companion value does not claim that a new SSH listener was verified.
        if (!fic::ssh::proveSshMfaPrepareUninstall(journal, error))
            throw std::runtime_error(error);
        std::optional<AtomicTargetState> identity = configuration.identity;
        if (proveSshPresence(platform, journal) && !fic::ssh::requiredMfaForOperation(journal, configuration.netPath,
                                              configuration.net, &identity))
            throw std::runtime_error("Grace apply requires existing SSH MFA ownership");
        if (!fic::ssh::mfaConfigurationMatches(configuration, error) ||
            !reviseSystemMfaUnlockGrace(platform, journal, *configuration.unlockGraceMinutes, error))
            throw std::runtime_error(error);
        published = true;
        if (!fic::ssh::mfaConfigurationMatches(configuration, error))
            throw std::runtime_error(error);
        Result result; result.ok = result.applied = true;
        result.detail = "Grace value applied to existing MFA activation; SSH reconciliation not requested";
        return result;
#endif
#ifdef FIC_MFA_V2_BACKEND
    } catch (const mfa_v2::admin::Failure& error) {
        return failure(std::runtime_error(error.reason));
#endif
    } catch (const std::exception& exception) {
#ifdef FIC_MFA_V2_BACKEND
        return failure(exception);
#else
        auto result = failure(exception);
        if (published) result.detail = "Grace was published, but final desired authority proof failed: " + result.detail;
        return result;
#endif
    }
}

Result disableMfa(const fic::platform::PlatformProfile& platform,
                  const fic::platform::PlatformExecutableResolver& executables, MutationJournal& journal) {
    bool disableInstalled = false;
    try {
        if (platform.id != "debian-13" && !platform.pam.experimentalSystemMfaTtyOnly)
            throw std::runtime_error("System MFA is unsupported on this platform");
#ifdef FIC_MFA_V2_BACKEND
        if (!journal.activeRecords(mfa_v2::admin::SystemLogin::policy).empty() ||
            (journal.activeRecords(pamOwner).empty() && journal.activeRecords(sshOwner).empty())) {
            auto configuration = fic::ssh::captureMfaConfiguration();
            const auto saveDisable = [&] {
                std::string detail;
                if (!fic::ssh::mfaConfigurationMatches(configuration,detail)) return false;
                if (!configuration.enabled) return true;
                FileHandlerOptions options;
                options.writeOptions.createIfMissing = false;
                options.writeOptions.rejectSymlink = true;
                options.writeOptions.expectedTargetState = configuration.identity;
                ModuleConfigFileHandler config("IDENTITY_ACCESS",options);
                if (!config.loadConfig() || !config.hasPolicyStatus(systemMfaPolicy) ||
                    config.getPolicyStatus(systemMfaPolicy) != "ENABLE" ||
                    !config.disablePolicy(systemMfaPolicy)) return false;
                AtomicWriteResult written;
                const bool ok = AtomicFileWriter::writeWithResult(configuration.identityPath,
                    config.pendingContent(),options.writeOptions,&detail,&written);
                disableInstalled = written.installed;
                return ok && written.installed && written.durabilityConfirmed;
            };
            fic::daemon::mfaV2Authority().transition(false,&journal,saveDisable);
            Result result;
            result.ok = result.saved = result.applied = true;
            result.detail = "Released: MFA v2";
            return result;
        }
#endif
        std::string error; Locks locks(error);
        auto configuration = fic::ssh::captureMfaConfiguration();
        MfaLifecycleOperations operations;
        operations.checkAuthority = [&](auto& detail) { return fic::ssh::mfaConfigurationMatches(configuration, detail); };
        // An existing owner always follows the normal release contract.
        const bool skip = journal.activeRecords(sshOwner).empty() && !proveSshPresence(platform, journal);
        operations.prepareRelease = [&](auto& detail) {
            if (!provePamOwnership(platform, journal, detail)) return false;
            if (skip) return !proveSshPresence(platform, journal);
            auto intent = releaseIntent(configuration); intent.previewOnly = true;
            const auto result = fic::ssh::releaseSshMfa(journal, intent);
            detail = result.message; return result.ok || result.nothingToDo;
        };
        operations.saveDisable = [&](auto& detail) {
            if (configuration.enabled) {
                FileHandlerOptions options;
                options.writeOptions.createIfMissing = false;
                options.writeOptions.rejectSymlink = true;
                options.writeOptions.expectedTargetState = configuration.identity;
                ModuleConfigFileHandler config("IDENTITY_ACCESS", options);
                if (!config.loadConfig() || !config.hasPolicyStatus(systemMfaPolicy) ||
                    config.getPolicyStatus(systemMfaPolicy) != "ENABLE" ||
                    !fic::ssh::mfaConfigurationMatches(configuration, detail) ||
                    !config.disablePolicy(systemMfaPolicy)) {
                    detail = "authoritative MFA configuration load/plan failed"; return false;
                }
                AtomicWriteResult written;
                const bool published = AtomicFileWriter::writeWithResult(
                    configuration.identityPath, config.pendingContent(), options.writeOptions, &detail, &written);
                disableInstalled = written.installed;
                if (!published || !written.installed || !written.durabilityConfirmed || !written.installedTargetState) return false;
                // Pin the writer-issued identity, never adopt a fresh capture of
                // a possibly substituted file after the save.
                configuration.identity = *written.installedTargetState;
                configuration.enabled = false;
                if (!fic::ssh::mfaConfigurationMatches(configuration, detail)) return false;
            }
            return !configuration.enabled && AtomicFileWriter::ensureTargetDurableIfCurrentState(
                configuration.identityPath, configuration.identity, &detail);
        };
        operations.releaseSsh = [&](auto& detail) {
            if (skip) return !proveSshPresence(platform, journal);
            const auto result = fic::ssh::releaseSshMfa(journal, releaseIntent(configuration));
            detail = result.message;
            return (result.ok || result.nothingToDo) && fic::ssh::proveSshMfaReleased(journal, detail);
        };
        operations.acknowledgeSsh = [&](auto& detail) {
            if (skip) return !proveSshPresence(platform, journal);
            const auto records = journal.activeRecords(sshOwner);
            if (records.empty()) return fic::ssh::proveSshMfaReleased(journal, detail);
            return records.size() == 1 && fic::ssh::acknowledgeSshMfaDisable(journal, records.front(), detail);
        };
        operations.releasePam = [&](auto& detail) {
            const auto deps = productionRollbackDeps(platform, executables);
            const auto report = rollbackPolicyBeforeDisable(pamOwner, {}, deps);
            detail = report.message;
            return report.rollbackCompleted() && verifyDebian13SystemMfaAbsent(
                platform, "/usr/share/pam-configs", "/var/lib/pam", detail);
        };
        operations.saveDisable=nativeStep("save",operations.saveDisable);
        operations.releaseSsh=nativeStep("release-ssh",operations.releaseSsh);
        operations.acknowledgeSsh=nativeStep("ack",operations.acknowledgeSsh);
        operations.releasePam=nativeStep("release-pam",operations.releasePam);
        auto result = runMfaDisable(operations);
        result.saved = result.saved || disableInstalled;
        return result;
#ifdef FIC_MFA_V2_BACKEND
    } catch (const mfa_v2::admin::Failure& error) {
        auto result = failure(std::runtime_error(error.reason));
        result.saved = disableInstalled;
        return result;
#endif
    } catch (const std::exception& exception) {
        auto result = failure(exception); result.saved = disableInstalled; return result;
    }
}

bool preflightMfaUninstall(const fic::platform::PlatformProfile& platform, MutationJournal& journal, std::string& error) {
#ifdef FIC_MFA_V2_BACKEND
    if (!journal.activeRecords(mfa_v2::admin::SystemLogin::policy).empty()) {
        error = "Release MFA v2 through its policy before package removal";
        return false;
    }
#endif
    try {
        Locks locks(error);
        if (!journal.proveCurrentSshMfaAuthority(error) || !provePamOwnership(platform, journal, error)) return false;
        if (journal.activeRecords(sshOwner).empty()) return true; // final no-owner artifact inspection is mandatory in RollbackExecutor
        const auto configuration = fic::ssh::captureMfaConfiguration();
        auto intent = releaseIntent(configuration);
        intent.previewOnly = true; intent.context = SshReleaseContext::Uninstall;
        // Preflight only: outer daemon proves the real uninstall fence before mutation.
        intent.uninstallFence = [](auto&) { return true; };
        const auto result = fic::ssh::releaseSshMfa(journal, intent);
        error = result.message; return result.ok || result.nothingToDo;
    } catch (const std::exception& exception) { error = exception.what(); return false; }
}
}
