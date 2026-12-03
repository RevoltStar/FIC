#ifndef FIC_ROLLBACK_ROLLBACK_EXECUTOR_H
#define FIC_ROLLBACK_ROLLBACK_EXECUTOR_H

#include "modules/dac/sudo/SudoersConfiguration.h"
#include "modules/identity_access/kerberos/KerberosRollback.h"
#include "modules/identity_access/pam/PamTopologyManager.h"
#include "modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.h"
#include "rollback/PamRollback.h"
#include "modules/identity_access/sssd/SssdRollback.h"
#include "modules/net/ssh/SshRollback.h"
#include "modules/oss/grub/GrubRollback.h"
#include "modules/sysctl/SysctlConfiguration.h"
#include "platform/PlatformExecutableResolver.h"
#include "platform/PlatformProfile.h"
#include "rollback/MutationRecord.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>
class PolicyRegistry;

namespace fic::rollback {

enum class RollbackStatus {
    Success,
    NothingToDo,
    Conflict,
    Unsupported,
    Failed,
    Partial
};

std::string rollbackStatusToString(RollbackStatus status);

struct MutationRollbackOutcome {
    MutationId id = 0;
    std::string resource;
    RollbackStatus status = RollbackStatus::NothingToDo;
    std::string message;
    bool awaitingPolicyDisable=false;
};

struct RollbackReport {
    RollbackStatus status = RollbackStatus::NothingToDo;
    std::string message;
    std::vector<MutationRollbackOutcome> outcomes;

    bool rollbackCompleted() const {
        return status == RollbackStatus::Success ||
               status == RollbackStatus::NothingToDo;
    }
};

enum class RollbackEnrollment {
    Supported,   // journal-backed automatic rollback is implemented
    Unsupported, // enrolled module, but automatic rollback is not implemented
    NotEnrolled  // module is outside the rollback system; disable keeps legacy behavior
};

RollbackEnrollment rollbackEnrollment(const PolicyRef& policy);

struct RollbackExecutorDeps {
    std::function<bool(std::string&, bool& saved, bool& applied)> disableMfa;
    std::function<bool(std::string&)> releaseFaillockMfaGuard;
    fic::platform::UserCreationPlatformConfig userCreationPlatform;
    // Shared /etc/login.defs backend (PASSWORD_AGING scalars): the missing
    // PASS_* key semantics come from the current platform profile.
    fic::platform::PasswordAgingPlatformConfig passwordAgingPlatform;
    fic::platform::PamPlatformConfig pamPlatform;
    std::function<std::unique_ptr<fic::identity::pam::PamTopologyManager>(
        const fic::platform::PamCapabilityConfig&,
        const std::vector<std::string>&, std::string&)> pamManagerFactory;
    // C2 joint password topology rollback wiring (production: coordinator
    // over PamPasswordTopologyTransitionExecutor with the daemon mutation
    // journal). See PamRollbackOptions for the semantic contract: ONE
    // joint semantic transition, honest partial-mutation reporting.
    std::function<PamRollbackOptions::JointTransitionOutcome(
        bool qualityRequested, bool historyRequested, std::string& error)>
        pamPasswordTopologyTransition;
    // Joint password configuration intent (the surviving capability's
    // requested state) used to compute the C2 rollback target.
    std::function<bool(
        bool& qualityRequested, bool& historyRequested, std::string& error)>
        pamPasswordRequestedState;
    // Debian 13 mandatory system MFA: release/absence hooks for the
    // IDENTITY_ACCESS/PAM mfa_required capability. Wired from the platform
    // profile and executable resolver; unwired means fail closed.
    std::function<bool(std::uint64_t, const std::vector<std::string>&, bool&, std::string&)> systemMfaRelease;
    std::function<bool(bool&, std::string&)> systemMfaPresent;
    // SYSCTL backend configuration (managed file layout etc.).
    std::function<SysctlConfigurationOptions()> sysctlOptions;
    // Runtime /proc/sys root override for tests; production default is used when empty.
    std::filesystem::path sysctlRuntimeRoot; // compatibility test plumbing; release never reads runtime
    std::function<bool(const std::string&,std::string&)> reapplySysctl;
    // SUDO backend configuration (managed sudoers etc.).
    std::function<SudoersConfigurationOptions()> sudoersOptions;
    std::function<bool(bool& authentication, bool& scoped, std::string& error)> sudoRequestedState;
    // Test-only seam immediately BEFORE the final @includedir topology guard of a
    // SUDO rollback resolution, so a test can change directory membership in
    // the exact window the guard protects.
    std::function<void()> beforeSudoRollbackTopologyGuard;
    // SSH backend configuration: shared main sshd_config, service units and
    // the executable resolver used for sshd -T validation and service reload.
    std::function<SshRollbackOptions()> sshOptions;
    const PolicyRegistry* sshRegistry = nullptr;
    std::function<bool(const std::string& excluded,std::map<std::string,std::string>&,std::string&)> sshRequestedState;
    SshReleaseContext sshReleaseContext=SshReleaseContext::PolicyDisable;
    std::vector<std::filesystem::path> sshMfaPamDirectories;
    std::function<bool(std::string&)> sshUninstallFence;
    // GRUB backend configuration: the platform profile GRUB topology is the
    // single source of truth for the managed artifact location.
    std::function<GrubRollbackOptions()> grubOptions;
    // SSSD backend configuration: the FIC-owned drop-in location and the
    // snippet topology come from the current SssdConfigurationOptions.
    std::function<SssdRollbackOptions()> sssdOptions;
    PolicyRegistry* sssdRegistry=nullptr;
    bool sssdUninstall=false;
    // Kerberos backend configuration: the root krb5.conf location comes from
    // the current KerberosConfigurationOptions.
    std::function<KerberosRollbackOptions()> kerberosOptions;
    // FIREWALL undo: reconcile the nftables state without the given policy.
    std::function<bool(const std::string& policyName, std::string& error)> undoFirewallPolicy;
    // Joint owner release across ALL active DE records, not activeRecords(owner).
    std::function<bool(const PolicyRef&, MutationJournal&, std::string&, bool)> releaseDesktopOwner;
    std::function<bool(MutationJournal&, std::string&, bool)> releaseDisplayManagers;
};

// Step 7F: contextual (platform-aware) enrollment. Preserves the static
// enrollment of every existing backend and, for IDENTITY_ACCESS/PAM option
// policies, resolves the CURRENT platform binding through the SAME managed
// routing helper the apply path uses (pamProviderManagedEntryPlacement):
// only a really managed ProviderConfigFile policy on the current platform
// becomes Supported. A Debian 12 pwhistory ModuleArguments policy, an ALT
// AltTcbManaged pwhistory policy stays outside; an unknown
// future PAM policy never receives a default-positive enrollment. Caller
// and executor MUST use this one shared model (never two diverging
// enrollment decisions).
RollbackEnrollment effectiveRollbackEnrollment(const PolicyRef& policy,
                                               const RollbackExecutorDeps& deps);

// Production deps wiring for the daemon: uses the platform profile and the
// platform executable resolver.
RollbackExecutorDeps productionRollbackDeps(
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables,
    PolicyRegistry* registry=nullptr);

// Rolls back all active mutations of the given policy. Must be called while
// the policy is still ENABLE and before the policy status flips to DISABLE.
// resourceHint carries the policy's managed resource (sysctl key, sudoers
// Defaults key) when the caller can provide it; it is used only for the
// fail-safe provenance check when the journal holds no records.
RollbackReport rollbackPolicyBeforeDisable(
    const PolicyRef& policy,
    const std::string& resourceHint,
    const RollbackExecutorDeps& deps);

} // namespace fic::rollback

#endif // FIC_ROLLBACK_ROLLBACK_EXECUTOR_H
