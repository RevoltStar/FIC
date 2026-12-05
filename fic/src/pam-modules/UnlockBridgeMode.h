#pragma once

// Mode selection, transaction-local context and trust completion of ONE unlock
// attempt performed by the privileged bridge.
//
// Everything here runs inside the trusted side (the SUID helper process, one
// process per attempt; later also the root PAM adapter). Nothing in this module
// accepts a caller-reported fact: the mode, the session identity, the applied
// state, the activation generation and the configuration revision all come from
// the G1 components and the authoritative applied-state record.
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamMfaAuthGraph.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/PamUnlockGraceState.h"
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"

#include <cstdint>
#include <string>
#include <sys/types.h>

namespace fic::identity::pam::unlock {

// Facts of ONE unlock attempt. Lives only for the lifetime of the privileged
// process (or the PAM handle) that owns the attempt: it is never persisted and
// it is never an authentication ticket. `otpReceipt` records that the OTP of
// THIS attempt was verified by the trusted side; a receipt of another attempt
// (or the mere presence of the module in a stack) is not evidence.
struct UnlockBridgeTransaction {
    UnlockAuthenticationDecision decision;
    UnlockSessionIdentity identity;
    bool sessionBound = false;
    bool mfaApplied = false;
    std::uint64_t activationGeneration = 0;
    std::uint64_t configurationRevision = 0;
    std::string approvedGraphDigest;
    // Set only by the trusted side after the OTP of this attempt verified.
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

// Resolves the mode for this attempt BEFORE any credential is prompted.
//
// `callerUid` is the real UID of the calling user and `callerPid` the pid of the
// process the session binding is resolved for (the helper is a descendant of
// the adapter, so the binding still resolves the session the unlock belongs to).
// The scope is OwnUidUnlockFallback: this is the own-UID graphical unlock path.
// `pamDirectory` is the directory of the auth resources the unlock will run
// through: the published approved-graph fingerprint is re-proven against those
// exact files, and a changed or unreadable graph means no grace.
UnlockBridgeModeResult resolveUnlockBridgeMode(
    uid_t callerUid, pid_t callerPid, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths,
    const std::filesystem::path& pamDirectory,
    const MfaAuthGraphOptions& graphOptions = {});

struct UnlockBridgeRecheck {
    bool consistent = false;
    std::string detail;
};

// Re-proves, as late as possible, that the attempt still runs under the same
// context it started with: the session identity is still fresh AND the applied
// MFA state (generation, revision, approved graph fingerprint) is unchanged.
// This is the obligation G1 explicitly leaves to the trusted caller.
UnlockBridgeRecheck recheckUnlockBridgeContext(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths);

struct UnlockBridgeTrustResult {
    // True only when a record for this attempt is now stored.
    bool written = false;
    // True when the failure means the attempt itself must fail (the caller must
    // not treat it as a successful full MFA). A failed optional write is NOT
    // fatal: it only costs the grace period.
    bool fatal = false;
    std::string detail;
};

// Completes a successful FULL attempt: verifies the transaction facts, rechecks
// the context and, only then, stores the trust timestamp.
//
// Password-only attempts and attempts without an actual OTP receipt never
// update the timestamp (they return `written=false, fatal=false`), and an
// unsuccessful authentication never reaches this function at all.
UnlockBridgeTrustResult publishUnlockBridgeTrust(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths);

} // namespace fic::identity::pam::unlock
