#include "modules/identity_access/pam/PamRootDmLifecycle.h"
#include <fcntl.h>
#include <fic/core/fs/RootControlledDirectory.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam {
bool trustedRootDmProcess(const RootDmRoute &route, std::string &error) {
    if (::getuid() != 0 || ::geteuid() != 0) {
        error = "not a root DM worker";
        return false;
    }
    const auto same = [](const char *a, const char *b) {
        struct stat x{}, y{};
        return ::stat(a, &x) == 0 && ::stat(b, &y) == 0 && x.st_dev == y.st_dev &&
               x.st_ino == y.st_ino;
    };
    if (!same("/proc/self/ns/user", "/proc/1/ns/user") ||
        !same("/proc/self/ns/mnt", "/proc/1/ns/mnt") ||
        !same("/proc/self/ns/pid", "/proc/1/ns/pid") || !same("/", "/proc/1/root")) {
        error = "root DM is outside the admitted host namespaces";
        return false;
    }
    const std::filesystem::path path(route.worker);
    const int directory = ::fic::core::openRootControlledDirectory(path.parent_path(), error);
    if (directory < 0)
        return false;
    struct stat installed{}, self{};
    const bool ok =
        ::fstatat(directory, path.filename().c_str(), &installed, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(installed.st_mode) && installed.st_uid == 0 && installed.st_gid == 0 &&
        installed.st_nlink == 1 && (installed.st_mode & 07777) == 0755 &&
        ::stat("/proc/self/exe", &self) == 0 && installed.st_dev == self.st_dev &&
        installed.st_ino == self.st_ino;
    ::close(directory);
    if (!ok) {
        error = "not the installed root DM executable";
        return false;
    }
    error.clear();
    return true;
}
void RootDmHandleState::clearAttempt() {
    admitted = false;
    service.clear();
    subject = 0;
    operation = RootDmOperation::FullWithoutTrust;
    phase = RootDmPhase::Empty;
    mode = {};
    otpStage = false;
    otpReceipt = false;
    domainAuthenticated = false;
    fullTimestamp = 0;
    // sessionHookSeen/ownedSession belong to the handle's session lifecycle.
}
bool RootDmHandleState::begin(const std::string &name, uid_t uid,
                              unlock::UnlockBridgeModeResult resolved, std::string &error) {
    clearAttempt();
    if (attempt == std::numeric_limits<std::uint64_t>::max()) {
        error = "root DM attempt counter exhausted";
        return false;
    }
    ++attempt;
    const auto &transaction = resolved.transaction;
    if (!rootDmRoute(name) || uid == 0 || transaction.callerUid != uid ||
        !transaction.authenticationGraphProven || !transaction.mfaApplied ||
        transaction.bindingScope != UnlockSessionBindingScope::DirectOnly) {
        error = "root DM authentication context is unproven";
        return false;
    }
    bool approved = false;
    for (const auto &route : transaction.transactionServices)
        approved |= route == name;
    if (!approved) {
        error = "root DM service projection is not approved";
        return false;
    }
    admitted = true;
    subject = uid;
    service = name;
    mode = std::move(resolved);
    phase = RootDmPhase::Begun;
    if (!ownedSession && !sessionHookSeen) {
        if (name == "gdm-password" && mode.transaction.sessionBound)
            operation = RootDmOperation::Reauthentication;
        else if (mode.transaction.bindingStatus == UnlockSessionBindingStatus::Unbound)
            operation = RootDmOperation::InitialLogin;
    }
    if (operation != RootDmOperation::Reauthentication) {
        mode.mode = UnlockAuthenticationMode::FullMfa;
        mode.transaction.decision.mode = UnlockAuthenticationMode::FullMfa;
    }
    error.clear();
    return true;
}
bool RootDmHandleState::markOtpStage() {
    if (!admitted || phase != RootDmPhase::Begun || otpStage || domainAuthenticated ||
        mode.mode != UnlockAuthenticationMode::FullMfa)
        return false;
    otpStage = true;
    return true;
}
bool RootDmHandleState::markDomainAuthentication() {
    if (!admitted || phase != RootDmPhase::Begun || otpStage || domainAuthenticated)
        return false;
    domainAuthenticated = true;
    return true;
}
bool RootDmHandleState::authTail(std::uint64_t stamp) {
    if (!admitted || phase != RootDmPhase::Begun)
        return false;
    if (domainAuthenticated || mode.mode == UnlockAuthenticationMode::PasswordOnly) {
        if (otpStage)
            return false;
        phase = RootDmPhase::PasswordCompleted;
        return true;
    }
    if (!otpStage)
        return false;
    otpReceipt = true;
    mode.transaction.otpReceipt = true;
    fullTimestamp = stamp;
    phase = RootDmPhase::FullCandidate;
    return true;
}
RootDmCredentialAction RootDmHandleState::credentials(RootDmCredentialStep step) {
    if (!admitted)
        return RootDmCredentialAction::None;
    if (operation == RootDmOperation::InitialLogin && step == RootDmCredentialStep::Establish &&
        phase == RootDmPhase::FullCandidate && otpReceipt) {
        phase = RootDmPhase::Eligible;
        return RootDmCredentialAction::InitialEligible;
    }
    if (operation == RootDmOperation::Reauthentication &&
        step == RootDmCredentialStep::Reinitialize) {
        const bool full = phase == RootDmPhase::FullCandidate && otpReceipt;
        if (phase == RootDmPhase::FullCandidate || phase == RootDmPhase::PasswordCompleted)
            phase = RootDmPhase::Consumed;
        return full ? RootDmCredentialAction::Refresh : RootDmCredentialAction::None;
    }
    return RootDmCredentialAction::None;
}
bool RootDmHandleState::consumeInitial() {
    if (operation == RootDmOperation::Reauthentication || sessionHookSeen)
        return false;
    sessionHookSeen = true;
    const bool eligible = admitted && operation == RootDmOperation::InitialLogin &&
                          phase == RootDmPhase::Eligible && otpReceipt;
    phase = RootDmPhase::Consumed;
    return eligible;
}
} // namespace fic::identity::pam
