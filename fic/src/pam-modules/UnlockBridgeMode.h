#pragma once

// Mode selection, transaction-local context, completion and trust publication
// of ONE unlock attempt performed by the privileged bridge.
//
// Everything here runs inside the trusted side (the SUID helper process, one
// process per attempt). Nothing accepts a caller-reported fact: the mode, the
// session identity, the applied state, the activation generation, the
// configuration revision and the approved graph all come from the G1 components
// and from the resources themselves.
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamMfaAuthGraph.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/PamUnlockGraceState.h"
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"

#include <cstdint>
#include <string>
#include <sys/types.h>

namespace fic::identity::pam::unlock {

// Facts of ONE unlock attempt. Lives only inside the privileged process (or the
// PAM handle) that owns the attempt: never persisted, never a ticket.
// `otpReceipt` is set by the trusted side only when the OTP stage of THIS
// transaction left its receipt in the same PAM handle.
struct UnlockBridgeTransaction {
    UnlockAuthenticationDecision decision;
    UnlockGraceFacts facts;
    UnlockSessionIdentity identity;
    bool authenticationGraphProven = false;
    std::vector<std::string> transactionServices;
    uid_t callerUid = 0;
    pid_t callerPid = 0;
    bool fallbackBinding = false;
    UnlockSessionBindingScope bindingScope = UnlockSessionBindingScope::OwnUidUnlockFallback;
    UnlockSessionBindingStatus bindingStatus = UnlockSessionBindingStatus::Error;
    bool sessionBound = false;
    bool mfaApplied = false;
    std::uint64_t activationGeneration = 0;
    std::uint64_t configurationRevision = 0;
    std::string approvedGraphDigest;
    bool otpReceipt = false;
};

struct UnlockBridgeModeResult {
    // Fail closed: FullMfa unless grace is PROVEN applicable.
    UnlockAuthenticationMode mode = UnlockAuthenticationMode::FullMfa;
    UnlockAuthenticationReason reason =
        UnlockAuthenticationReason::AppliedStateUnproven;
    UnlockBridgeTransaction transaction;
    std::string detail;
};

// Resolves the mode BEFORE any credential is prompted, from the authoritative
// applied state, the proven session binding, the stored trust and the approved
// auth graph re-read from `graphPaths`.
UnlockBridgeModeResult resolveUnlockBridgeMode(
    uid_t callerUid, pid_t callerPid, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions = {},
    UnlockSessionBindingScope bindingScope = UnlockSessionBindingScope::OwnUidUnlockFallback);

struct UnlockBridgeRecheck {
    bool consistent = false;
    std::string detail;
};

// Re-proves, as late as possible, that the attempt still runs under the same
// context: the original session identity is still fresh, the applied MFA state
// is unchanged (generation, revision) and the auth resources still produce the
// published fingerprint. This is the obligation G1 leaves to the trusted caller.
UnlockBridgeRecheck recheckUnlockBridgeContext(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions = {});

// Completes a PASSWORD-only attempt that actually authenticated: the same
// decision must still hold, for the same session identity, the same activation
// and the same configuration revision, and the positive window must not have
// expired while the password was being entered. The already-entered credential
// is never re-interpreted: if grace is no longer applicable the attempt is
// rejected and the next attempt starts with full MFA.
UnlockBridgeRecheck completePasswordOnlyAttempt(
    const UnlockBridgeTransaction& transaction, uid_t callerUid, pid_t callerPid,
    UnlockSessionSource& sessions, const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions = {});

struct UnlockBridgeTrustResult {
    bool written = false;
    // True when the failure means the attempt itself must fail (the caller must
    // not treat it as a successful full MFA). A failed optional write is NOT
    // fatal: it only costs the grace period.
    bool fatal = false;
    std::string detail;
};

// Completes a successful FULL attempt that produced an actual OTP receipt:
// verifies the transaction facts, rechecks the context and, only then, stores
// the trust timestamp. Password-only attempts and attempts without a receipt
// never update the timestamp.
UnlockBridgeTrustResult publishUnlockBridgeTrust(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions = {});

} // namespace fic::identity::pam::unlock
