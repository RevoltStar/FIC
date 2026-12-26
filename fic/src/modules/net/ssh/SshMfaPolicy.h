#pragma once

#include <fic/core/fs/AtomicFileWriter.h>
#include <optional>
#include "modules/net/ssh/SshRollback.h"
#include "service/ssh/SshVerifiedActivationAdapter.h"
#include "rollback/MutationJournal.h"

namespace fic::ssh {

// Internal backend identity remains in MutationJournal; there is no NET MFA policy.
struct MfaConfiguration {
    bool enabled = false;
    // Missing setting defaults to 0; nullopt is an invalid configured value.
    // Only operations applying Grace require it. mfa_required is the sole enable gate.
    std::optional<std::int64_t> unlockGraceMinutes = 0;
    bool unlockGraceConfigured = false;
    std::string identityPath, netPath;
    AtomicTargetState identity, net;
    std::map<std::string, std::string> ordinary;
};
MfaConfiguration captureMfaConfiguration();
bool mfaConfigurationMatches(const MfaConfiguration&, std::string&);
// Caller holds sshResourceMutex, and for composite operations the identity/PAM locks.
bool applySshMfa(fic::rollback::MutationJournal&, const MfaConfiguration&, std::string&);
bool proveSshMfaReleased(fic::rollback::MutationJournal&, std::string&);

// Call while holding sshResourceMutex. The generation belongs to the current
// PolicyRegistry in apply and to the current trusted release intent in rollback.
std::optional<fic::service::ssh::SshMfaReference> requiredMfaForOperation(
    const fic::rollback::MutationJournal&, const std::string& configPath,
    const AtomicTargetState& generation,
    std::optional<AtomicTargetState>* identityGeneration = nullptr);
bool proveSshMfaPrepareUninstall(const fic::rollback::MutationJournal&, std::string& error);
// Called only by the authorized rollback-all path, with sshResourceMutex held.
void proveSshMfaUninstallReleased(const fic::rollback::MutationJournal&,
                                 std::optional<AtomicTargetState>& configGeneration);
struct SshMfaReleaseIntent {
    bool previewOnly = false;
    SshReleaseContext context = SshReleaseContext::PolicyDisable;
    std::function<bool(std::string&)> uninstallFence;
    std::string path;
    AtomicTargetState generation;
    std::map<std::string, std::string> survivingPolicies;
};
// The release executor holds sshResourceMutex across the transaction.
SshRollbackResult releaseSshMfa(fic::rollback::MutationJournal&, const SshMfaReleaseIntent&);
bool acknowledgeSshMfaDisable(
    fic::rollback::MutationJournal&, const fic::rollback::MutationRecord&, std::string&);

// Experimental callers hold the joint authority lease across the transaction.
// The callback proves the same durable desired-state bytes/generation at every fence.
struct ExperimentalSshMfaIntent {
    std::uint64_t systemGeneration = 0;
    std::function<bool(std::string&)> proveDesired;
    bool previewOnly = false;
    std::function<std::string()> admitMixedIdentity;
};
struct ExperimentalSshMfaProof {
    fic::service::ssh::SshMfaReference reference;
    fic::rollback::UndoReleaseSshMfa owner;
};
bool applyExperimentalSshMfa(fic::rollback::MutationJournal&, const ExperimentalSshMfaIntent&, std::string&,
                             const char** preflightStage = nullptr);
std::optional<ExperimentalSshMfaProof> experimentalSshMfaReference(
    fic::rollback::MutationJournal&, std::uint64_t, std::string&);
SshRollbackResult releaseExperimentalSshMfa(fic::rollback::MutationJournal&, const ExperimentalSshMfaIntent&);
bool acknowledgeExperimentalSshMfaDisable(fic::rollback::MutationJournal&, const ExperimentalSshMfaIntent&, std::string&);

} // namespace fic::ssh
