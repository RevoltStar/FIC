#pragma once

#include "modules/identity_access/pam/PamRootDmCatalog.h"
#include "pam-modules/UnlockBridgeMode.h"
#include <optional>
#include <string>
#include <vector>

namespace fic::identity::pam {

// Actual root worker, installed executable, host namespaces and root
// filesystem. A name/TTY/environment alone is never admission. Effective GID
// may be the user.
bool trustedRootDmProcess(const RootDmRoute &, std::string &error);

enum class RootDmOperation { InitialLogin, Reauthentication, FullWithoutTrust };
enum class RootDmPhase { Empty, Begun, FullCandidate, PasswordCompleted, Eligible, Consumed };
enum class RootDmCredentialStep { Establish, Reinitialize, Other };
enum class RootDmCredentialAction { None, InitialEligible, Refresh };

// One same-handle object, owned by pam_set_data cleanup, never persistent or
// IPC. Dependency facts passed here are checked by the production module's
// worker, canonical-UID and applied-graph proofs. Candidate/receipt are not
// aggregate success.
struct RootDmHandleState {
    static constexpr std::uint64_t tag = 0x46494352444d0001ULL;
    std::uint64_t version = tag;
    std::uint64_t attempt = 0;
    bool admitted = false;
    std::string service;
    uid_t subject = 0;
    RootDmOperation operation = RootDmOperation::FullWithoutTrust;
    RootDmPhase phase = RootDmPhase::Empty;
    unlock::UnlockBridgeModeResult mode;
    bool otpStage = false;
    bool otpReceipt = false;
    bool domainAuthenticated = false;
    std::uint64_t fullTimestamp = 0;
    bool sessionHookSeen = false;
    // Initial handle owns this identity until close/end; reauth never owns it.
    std::optional<UnlockSessionIdentity> ownedSession;

    void clearAttempt();
    bool begin(const std::string &, uid_t, unlock::UnlockBridgeModeResult, std::string &error);
    bool markOtpStage();
    bool markDomainAuthentication();
    bool authTail(std::uint64_t conservativeTimestamp);
    RootDmCredentialAction credentials(RootDmCredentialStep);
    // Consumes BEFORE external binding/context/storage checks. A rejected
    // candidate cannot be resurrected by another callback on the same handle.
    bool consumeInitial();
};
} // namespace fic::identity::pam
