#pragma once

#include "platform/PlatformProfile.h"
#include "platform/PlatformExecutableResolver.h"
#include "rollback/MutationJournal.h"
#include <functional>

namespace fic::identity::pam {

// Narrow orchestration seams. Production callbacks invoke the existing backends;
// topology and ownership proofs never have a second implementation in this layer.
bool sshRequired(const std::string& inventory, bool artifacts, bool owner, bool configuration = false);
struct MfaLifecycleResult {
    bool ok = false, saved = false, applied = false;
    std::string detail;
};
struct MfaLifecycleOperations {
    using Step = std::function<bool(std::string&)>;
    Step checkAuthority, ensureSsh, ensurePam, verifySsh, verifyPam;
    bool sshPresent = true;
    bool existingSystemOwner = false;
    Step prepareRelease, saveDisable, releaseSsh, acknowledgeSsh, releasePam;
};
MfaLifecycleResult runMfaEnable(const MfaLifecycleOperations&);
MfaLifecycleResult runMfaDisable(const MfaLifecycleOperations&);

// Production entrypoints take identity -> SSH -> PAM provider lock, holding all
// three until final proof. Both public policies share the existing backend owners.
MfaLifecycleResult applyMfa(
    const fic::platform::PlatformProfile&, const fic::platform::PlatformExecutableResolver&,
    fic::rollback::MutationJournal&, MfaLifecycleOperations::Step admission = {});
// Internal companion-value apply. Success describes the Grace value only;
// it does not assert a new SSH runtime receipt or perform full MFA reconcile.
MfaLifecycleResult applyMfaUnlockGracePeriod(
    const fic::platform::PlatformProfile&, fic::rollback::MutationJournal&);
MfaLifecycleResult disableMfa(
    const fic::platform::PlatformProfile&, const fic::platform::PlatformExecutableResolver&,
    fic::rollback::MutationJournal&);
#ifdef FIC_ACTIVATOR_TESTING
// Guarded native driver only; never exposed by the product daemon.
void setMfaCoordinatorStepHookForTests(std::function<bool(const char*, std::string&)>);
#endif
bool preflightMfaUninstall(const fic::platform::PlatformProfile&,
    fic::rollback::MutationJournal&, std::string&);
}
