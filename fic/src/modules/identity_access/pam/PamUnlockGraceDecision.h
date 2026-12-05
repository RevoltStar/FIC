#ifndef FIC_PAM_UNLOCK_GRACE_DECISION_H
#define FIC_PAM_UNLOCK_GRACE_DECISION_H

#include "modules/identity_access/pam/PamUnlockGraceState.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace fic::identity::pam {

// Value range of IDENTITY_ACCESS/PAM/mfa_unlock_grace_period, in MINUTES:
//   -1     grace for a proven unlock of an existing session (no timestamp
//          required), 0 OTP on every unlock (default), 1..60 minutes counted
//          from the last successful full MFA of the same session.
inline constexpr std::int64_t unlockGraceMinMinutes = -1;
inline constexpr std::int64_t unlockGraceDisabledMinutes = 0;
inline constexpr std::int64_t unlockGraceMaxMinutes = 60;

// Parses a policy value. Returns std::nullopt for anything outside -1..60,
// for a malformed value and for padding/sign noise. An invalid value never
// grants grace.
std::optional<std::int64_t> parseUnlockGracePeriod(std::string_view value);

// CLOCK_BOOTTIME in nanoseconds. std::nullopt means the clock is unavailable:
// callers must fail closed instead of substituting zero (zero would place
// every stored timestamp in the future).
std::optional<std::uint64_t> boottimeNanoseconds(std::string& error);

enum class UnlockAuthenticationMode {
    // Ordinary password authentication: no OTP prompt for this attempt.
    PasswordOnly,
    // Full MFA: password AND the second factor.
    FullMfa
};

// Why the mode was chosen. Diagnostic/test detail; the mode is the contract.
enum class UnlockAuthenticationReason {
    MfaDisabled,
    InvalidGracePeriod,
    NotExistingSessionUnlock,
    SessionUnbound,
    GraceDisabled,
    TrustMissing,
    TrustUnusable,
    TrustIdentityMismatch,
    ClockUnavailable,
    TrustTimestampInvalid,
    TrustExpired,
    WithinGrace,
    AlwaysGrace
};

struct UnlockAuthenticationDecision {
    UnlockAuthenticationMode mode = UnlockAuthenticationMode::FullMfa;
    UnlockAuthenticationReason reason =
        UnlockAuthenticationReason::InvalidGracePeriod;
};

// Facts the mode decision needs. Every value must come from a trusted source:
// the APPLIED MFA state from the coordinator (G2 - never a desired/configured
// value read here), the policy value from trusted configuration, the binding
// from the session resolver and the trust record from the grace store. Nothing
// in this struct may be derived from client input.
struct UnlockGraceFacts {
    bool mfaEnabled = false;
    // std::nullopt means the configured value is missing/out of range.
    std::optional<std::int64_t> gracePeriodMinutes;
    // The operation is a supported unlock of an EXISTING session. Initial
    // login, root reauthentication and every non-graphical route are false.
    bool existingSessionUnlock = false;
    // A session binding was proven for this attempt.
    bool sessionBound = false;
    // The published authoritative activation generation this attempt runs
    // under.
    std::uint64_t activationGeneration = 0;
    // Trust observed for the bound identity/generation.
    UnlockGraceReadStatus trustStatus = UnlockGraceReadStatus::Absent;
    // Activation generation carried by the trust record (meaningful only when
    // trustStatus is Valid). A record of another generation never grants
    // grace, so a caller cannot widen the window by passing a stale read.
    std::uint64_t trustGeneration = 0;
    std::uint64_t lastFullMfaNanoseconds = 0;
    // CLOCK_BOOTTIME now; std::nullopt when the clock failed.
    std::optional<std::uint64_t> nowNanoseconds;
};

// Pure decision: no I/O, no clock reads, no side effects.
UnlockAuthenticationDecision decideUnlockAuthentication(
    const UnlockGraceFacts& facts);

// Outcome of re-checking an earlier PASSWORD decision (for example after the
// password was entered, or after a primary provider returned).
struct UnlockGraceRecheck {
    // True only while the earlier PASSWORD decision is still justified by the
    // CURRENT facts. False means the attempt no longer qualifies for grace;
    // the caller rejects it (or requires full MFA on the next attempt) — it
    // must never rewrite an already accepted password into an OTP result.
    bool applicable = false;
    UnlockAuthenticationReason reason =
        UnlockAuthenticationReason::TrustExpired;
};

// Re-evaluates an earlier decision with current facts. Never updates trust.
UnlockGraceRecheck recheckUnlockGrace(
    const UnlockAuthenticationDecision& initial,
    const UnlockGraceFacts& current);

// Width of a validated positive window; 0 for -1 and 0.
std::uint64_t unlockGraceWindowNanoseconds(std::int64_t minutes);

} // namespace fic::identity::pam

#endif // FIC_PAM_UNLOCK_GRACE_DECISION_H
