#include "modules/identity_access/pam/PamUnlockGraceDecision.h"

#include <cerrno>
#include <cstring>
#include <ctime>
#include <limits>

namespace fic::identity::pam {
namespace {

constexpr std::uint64_t nanosecondsPerSecond = 1000000000ULL;
constexpr std::uint64_t secondsPerMinute = 60ULL;

UnlockAuthenticationDecision decision(UnlockAuthenticationMode mode,
                                      UnlockAuthenticationReason reason) {
    UnlockAuthenticationDecision result;
    result.mode = mode;
    result.reason = reason;
    return result;
}

UnlockAuthenticationReason trustFailureReason(UnlockGraceReadStatus status) {
    switch (status) {
    case UnlockGraceReadStatus::Absent:
        return UnlockAuthenticationReason::TrustMissing;
    case UnlockGraceReadStatus::Mismatch:
        return UnlockAuthenticationReason::TrustIdentityMismatch;
    case UnlockGraceReadStatus::Corrupt:
    case UnlockGraceReadStatus::Unreadable:
        return UnlockAuthenticationReason::TrustUnusable;
    case UnlockGraceReadStatus::Valid:
        break;
    }
    return UnlockAuthenticationReason::TrustUnusable;
}

} // namespace

std::uint64_t unlockGraceWindowNanoseconds(std::int64_t minutes) {
    if (minutes <= 0) return 0;
    return static_cast<std::uint64_t>(minutes) * secondsPerMinute *
           nanosecondsPerSecond;
}

std::optional<std::int64_t> parseUnlockGracePeriod(std::string_view value) {
    if (value.empty() || value.size() > 3) return std::nullopt;
    bool negative = false;
    std::size_t offset = 0;
    if (value.front() == '-') {
        negative = true;
        offset = 1;
        if (value.size() == 1) return std::nullopt;
        // "-01" is not the canonical spelling of -1.
        if (value[1] == '0') return std::nullopt;
    } else if (value.size() > 1 && value.front() == '0') {
        // "00"/"01"/"007" are not canonical.
        return std::nullopt;
    }
    std::int64_t parsed = 0;
    for (; offset < value.size(); ++offset) {
        const char digit = value[offset];
        if (digit < '0' || digit > '9') return std::nullopt;
        parsed = parsed * 10 + (digit - '0');
    }
    if (negative) {
        // Only -1 is inside the range.
        return parsed == 1 ? std::optional<std::int64_t>{-1} : std::nullopt;
    }
    if (parsed < unlockGraceDisabledMinutes || parsed > unlockGraceMaxMinutes)
        return std::nullopt;
    return parsed;
}

std::optional<std::uint64_t> boottimeNanoseconds(std::string& error) {
    timespec now {};
    if (::clock_gettime(CLOCK_BOOTTIME, &now) != 0) {
        error = std::string("CLOCK_BOOTTIME is unavailable: ") +
                std::strerror(errno);
        return std::nullopt;
    }
    if (now.tv_sec < 0 || now.tv_nsec < 0) {
        error = "CLOCK_BOOTTIME returned a negative instant";
        return std::nullopt;
    }
    const auto seconds = static_cast<std::uint64_t>(now.tv_sec);
    const auto nanoseconds = static_cast<std::uint64_t>(now.tv_nsec);
    if (seconds > std::numeric_limits<std::uint64_t>::max() /
                      nanosecondsPerSecond) {
        error = "CLOCK_BOOTTIME instant does not fit into nanoseconds";
        return std::nullopt;
    }
    if (nanoseconds >= nanosecondsPerSecond) {
        error = "CLOCK_BOOTTIME returned an invalid nanosecond field";
        return std::nullopt;
    }
    const auto wholeSeconds = seconds * nanosecondsPerSecond;
    // The multiplication bound above leaves room for the sub-second part only
    // up to `max - product`; beyond that the sum would wrap. Unreachable for a
    // real uptime, but the arithmetic is closed instead of silently wrapping.
    if (wholeSeconds >
        std::numeric_limits<std::uint64_t>::max() - nanoseconds) {
        error = "CLOCK_BOOTTIME instant does not fit into nanoseconds";
        return std::nullopt;
    }
    error.clear();
    return wholeSeconds + nanoseconds;
}

UnlockAuthenticationDecision decideUnlockAuthentication(
    const UnlockGraceFacts& facts) {
    using Mode = UnlockAuthenticationMode;
    using Reason = UnlockAuthenticationReason;
    // Disabled MFA performs ordinary password authentication. Grace never
    // turns MFA on, and an unknown binding does not matter here.
    if (!facts.mfaEnabled)
        return decision(Mode::PasswordOnly, Reason::MfaDisabled);
    // An unusable policy value never grants grace.
    if (!facts.gracePeriodMinutes.has_value())
        return decision(Mode::FullMfa, Reason::InvalidGracePeriod);
    // Grace is about unlocking an already established session. A new login or
    // any other route always requires full MFA.
    if (!facts.existingSessionUnlock)
        return decision(Mode::FullMfa, Reason::NotExistingSessionUnlock);
    if (!facts.sessionBound)
        return decision(Mode::FullMfa, Reason::SessionUnbound);
    const std::int64_t minutes = *facts.gracePeriodMinutes;
    if (minutes == unlockGraceDisabledMinutes)
        return decision(Mode::FullMfa, Reason::GraceDisabled);
    // -1: a proven unlock of an existing session needs no OTP. No stored
    // timestamp is required, so a missing/foreign record cannot block it, and
    // the clock is not consulted.
    if (minutes == unlockGraceMinMinutes)
        return decision(Mode::PasswordOnly, Reason::AlwaysGrace);
    if (minutes < unlockGraceMinMinutes || minutes > unlockGraceMaxMinutes)
        return decision(Mode::FullMfa, Reason::InvalidGracePeriod);
    if (facts.trustStatus != UnlockGraceReadStatus::Valid)
        return decision(Mode::FullMfa, trustFailureReason(facts.trustStatus));
    // DISABLE -> ENABLE starts a new activation generation: a record written
    // under the previous generation must not return trust.
    if (facts.trustGeneration != facts.activationGeneration)
        return decision(Mode::FullMfa, Reason::TrustIdentityMismatch);
    if (!facts.nowNanoseconds.has_value())
        return decision(Mode::FullMfa, Reason::ClockUnavailable);
    const std::uint64_t now = *facts.nowNanoseconds;
    // A timestamp ahead of the boot clock is not a timestamp: the record was
    // not written from a trusted clock read.
    if (facts.lastFullMfaNanoseconds > now)
        return decision(Mode::FullMfa, Reason::TrustTimestampInvalid);
    // The boundary belongs to the expired side: elapsed == window is expired.
    if (now - facts.lastFullMfaNanoseconds <
        unlockGraceWindowNanoseconds(minutes))
        return decision(Mode::PasswordOnly, Reason::WithinGrace);
    return decision(Mode::FullMfa, Reason::TrustExpired);
}


UnlockGraceRecheck recheckUnlockGrace(
    const UnlockAuthenticationDecision& initial,
    const UnlockGraceFacts& current) {
    UnlockGraceRecheck recheck;
    // Only an already granted password-only decision can be re-checked. A
    // full-MFA decision is never weakened here.
    if (initial.mode != UnlockAuthenticationMode::PasswordOnly) {
        recheck.applicable = false;
        recheck.reason = initial.reason;
        return recheck;
    }
    const auto now = decideUnlockAuthentication(current);
    recheck.applicable = now.mode == UnlockAuthenticationMode::PasswordOnly;
    recheck.reason = now.reason;
    return recheck;
}

} // namespace fic::identity::pam
