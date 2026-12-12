#ifndef FIC_PAM_SYSTEM_MFA_TRANSACTION_H
#define FIC_PAM_SYSTEM_MFA_TRANSACTION_H

#include "platform/PlatformExecutableResolver.h"
#include "platform/PlatformProfile.h"

#include <fic/core/process/ProcessExecutor.h>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace fic::rollback {
class MutationJournal;
struct MutationRecord;
}

namespace fic::identity::pam {

struct PamSystemMfaTransactionOptions {
    std::function<ProcessResult(const std::string&, const std::vector<std::string>&,
                                const ProcessOptions&)> runner;
    // pam-auth-update selection database (/var/lib/pam).
    std::filesystem::path stateDirectory;
    // Generated common-* directory (/etc/pam.d).
    std::filesystem::path configDirectory;
    // Packaged pam-auth-update profiles (/usr/share/pam-configs).
    std::filesystem::path profileDirectory;
    // Target of the authoritative applied-MFA state (activation generation,
    // configuration revision and approved auth-graph digest). Production
    // callers pass MfaActivationPaths::production().file; an empty value means
    // "do not publish" (isolated transaction tests that use fixture
    // directories and must not touch host state).
    std::filesystem::path activationStateFile;
    // Internal topology selector, not a policy/user option. The production
    // coordinator enables it; legacy integration fixtures may keep OTP-only.
    bool publishUnlockTransactions = false;
    // Validated desired value captured by the unified configuration authority.
    // This does not enable MFA; only a verified System apply publishes it.
    std::int64_t unlockGraceMinutes = 0;
    bool preflightOnly = false;
};

// Both profiles are enabled (and disabled) by ONE pam-auth-update invocation,
// so common-auth is regenerated exactly once per generation. The FIC SSSD
// derivative replaces the stock `sss` selection in the same invocation.
std::vector<std::string> systemMfaEnableArguments(bool sssd);
std::vector<std::string> systemMfaDisableArguments(bool sssd);

// Read-only ownership/release admission, sharing the backend domain validator.
bool preflightSystemMfaRelease(const fic::platform::PlatformProfile&,
    const fic::rollback::MutationRecord&, std::string&);

// Read-only compatibility admission under the caller's identity -> SSH -> PAM locks.
// Proves ownership, the complete active System topology and its actual faillock strategy.
bool proveSystemMfaFaillockCompatibility(const fic::platform::PlatformProfile&,
    const fic::rollback::MutationRecord&, std::optional<fic::platform::PamFaillockStrategy>,
    std::string&);

// Publish the mandatory MFA topology. The journal record is the ownership
// proof; a failed publication restores the exact pre-mutation snapshot.
bool applySystemMfa(const fic::platform::PlatformProfile& platform,
                    const fic::platform::PlatformExecutableResolver& executables,
                    fic::rollback::MutationJournal& journal,
                    PamSystemMfaTransactionOptions options, std::string& error);

// Revise ONLY the companion value of a completely applied, unchanged approved
// System graph. No PAM writes/profile updater, new activation or SSH reconcile.
// Caller holds the unified configuration locks and proves current desired intent.
bool reviseSystemMfaUnlockGrace(const fic::platform::PlatformProfile&,
    fic::rollback::MutationJournal&, std::int64_t graceMinutes, std::string& error);

// Release the topology owned by `mutationId`, using the journal activation
// domain (not a dynamically re-detected one). `changed` is false when the
// host is already in the released state.
bool releaseSystemMfa(const fic::platform::PlatformProfile& platform,
                      const fic::platform::PlatformExecutableResolver& executables,
                      std::uint64_t mutationId,
                      const std::vector<std::string>& journalDomain,
                      PamSystemMfaTransactionOptions options,
                      bool& changed, std::string& error);

} // namespace fic::identity::pam

#endif // FIC_PAM_SYSTEM_MFA_TRANSACTION_H
