// Authentication-mode decision: pure PASSWORD/FULL selection from trusted
// facts, plus re-validation of an earlier PASSWORD decision.
//
// The decision never touches the store, the session source or the clock: every
// input is explicit, so each rule is proven deterministically.
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"

#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace fic::identity::pam;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

constexpr std::uint64_t minute = 60ULL * 1000000000ULL;
constexpr std::uint64_t start = 1000ULL * minute;

UnlockGraceFacts graceFacts(bool mfaEnabled,
                            std::optional<std::int64_t> minutes, bool unlock,
                            bool bound, UnlockGraceReadStatus trust,
                            std::uint64_t lastFull,
                            std::optional<std::uint64_t> now) {
    UnlockGraceFacts facts;
    facts.mfaEnabled = mfaEnabled;
    facts.gracePeriodMinutes = minutes;
    facts.existingSessionUnlock = unlock;
    facts.sessionBound = bound;
    facts.activationGeneration = 7;
    facts.trustStatus = trust;
    facts.trustGeneration = 7;
    facts.lastFullMfaNanoseconds = lastFull;
    facts.nowNanoseconds = now;
    return facts;
}

std::string describe(const UnlockAuthenticationDecision& decision) {
    return "mode=" + std::to_string(static_cast<int>(decision.mode)) +
           " reason=" + std::to_string(static_cast<int>(decision.reason));
}

void expect(const UnlockGraceFacts& facts, UnlockAuthenticationMode mode,
            UnlockAuthenticationReason reason, const std::string& label) {
    const auto decision = decideUnlockAuthentication(facts);
    require(decision.mode == mode && decision.reason == reason,
            label + ": got " + describe(decision));
}

} // namespace

namespace {

void testPolicyValueParsing() {
    require(parseUnlockGracePeriod("-1") == std::optional<std::int64_t>{-1},
            "-1 must be accepted");
    require(parseUnlockGracePeriod("0") == std::optional<std::int64_t>{0},
            "0 must be accepted");
    require(parseUnlockGracePeriod("1") == std::optional<std::int64_t>{1},
            "1 must be accepted");
    require(parseUnlockGracePeriod("60") == std::optional<std::int64_t>{60},
            "60 must be accepted");
    for (const char* rejected :
         {"", "61", "100", "-2", "-0", "-01", "-00", "00", "01", "007", " 5",
          "5 ", "+5", "5.0", "abc", "1m"}) {
        require(!parseUnlockGracePeriod(rejected).has_value(),
                std::string("value must be rejected: ") + rejected);
    }
    // The canonical spelling of every accepted value.
    for (std::int64_t canonical : {-1, 0, 1, 9, 10, 59, 60}) {
        require(parseUnlockGracePeriod(std::to_string(canonical)) ==
                    std::optional<std::int64_t>{canonical},
                "canonical value was rejected: " + std::to_string(canonical));
    }
    require(unlockGraceWindowNanoseconds(1) == minute,
            "one minute window must be 60s");
    require(unlockGraceWindowNanoseconds(60) == 60 * minute,
            "sixty minute window must be 3600s");
    require(unlockGraceWindowNanoseconds(0) == 0 &&
                unlockGraceWindowNanoseconds(-1) == 0,
            "only positive values have a window");
}

void testDisabledMfaAndInvalidValues() {
    // Disabled MFA performs ordinary password authentication and never turns
    // MFA on, whatever the binding or the stored trust says.
    expect(graceFacts(false, std::int64_t{5}, true, true,
                      UnlockGraceReadStatus::Absent, 0, start),
           UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::MfaDisabled, "mfa disabled");
    expect(graceFacts(false, std::nullopt, false, false,
                      UnlockGraceReadStatus::Corrupt, 0, std::nullopt),
           UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::MfaDisabled,
           "mfa disabled with unusable inputs");
    // Enabled MFA with an unusable policy value always requires both factors.
    expect(graceFacts(true, std::nullopt, true, true,
                      UnlockGraceReadStatus::Valid, start, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::InvalidGracePeriod,
           "invalid grace value");
    expect(graceFacts(true, std::int64_t{61}, true, true,
                      UnlockGraceReadStatus::Valid, start, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::InvalidGracePeriod,
           "out of range grace value");
}

void testRouteAndBindingGates() {
    // A new login or any unsupported route always requires full MFA.
    expect(graceFacts(true, std::int64_t{-1}, false, true,
                      UnlockGraceReadStatus::Valid, start, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::NotExistingSessionUnlock, "new login");
    expect(graceFacts(true, std::int64_t{5}, true, false,
                      UnlockGraceReadStatus::Valid, start, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::SessionUnbound, "unbound unlock");
    // Zero disables grace even with a perfectly valid record.
    expect(graceFacts(true, std::int64_t{0}, true, true,
                      UnlockGraceReadStatus::Valid, start, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::GraceDisabled, "grace disabled");
    // -1 needs a proven unlock and nothing else: no timestamp, no clock.
    expect(graceFacts(true, std::int64_t{-1}, true, true,
                      UnlockGraceReadStatus::Absent, 0, std::nullopt),
           UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::AlwaysGrace, "always grace");
    expect(graceFacts(true, std::int64_t{-1}, true, true,
                      UnlockGraceReadStatus::Corrupt, 0, start),
           UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::AlwaysGrace,
           "always grace with corrupt state");
}

} // namespace


namespace {

void testTrustStates() {
    const auto trusted = [](UnlockGraceReadStatus status,
                            std::uint64_t lastFull) {
        return graceFacts(true, std::int64_t{5}, true, true, status, lastFull,
                          start);
    };
    expect(trusted(UnlockGraceReadStatus::Absent, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustMissing, "absent trust");
    expect(trusted(UnlockGraceReadStatus::Corrupt, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustUnusable, "corrupt trust");
    expect(trusted(UnlockGraceReadStatus::Unreadable, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustUnusable, "unreadable trust");
    expect(trusted(UnlockGraceReadStatus::Mismatch, start),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustIdentityMismatch, "foreign trust");
    // A clock failure never becomes a zero timestamp.
    auto noClock = trusted(UnlockGraceReadStatus::Valid, start);
    noClock.nowNanoseconds.reset();
    expect(noClock, UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::ClockUnavailable, "clock failure");
    // A timestamp ahead of the boot clock is not a timestamp.
    expect(trusted(UnlockGraceReadStatus::Valid, start + 1),
           UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustTimestampInvalid,
           "future timestamp");
    // A record of an older activation generation (DISABLE -> ENABLE) never
    // returns trust, even when the caller passes it as a valid read.
    auto stale = trusted(UnlockGraceReadStatus::Valid, start);
    stale.trustGeneration = stale.activationGeneration - 1;
    expect(stale, UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustIdentityMismatch,
           "stale activation generation");
}

void testWindowBoundaries() {
    const std::uint64_t window = unlockGraceWindowNanoseconds(5);
    const auto withElapsed = [&](std::uint64_t elapsed) {
        return graceFacts(true, std::int64_t{5}, true, true,
                          UnlockGraceReadStatus::Valid, start, start + elapsed);
    };
    expect(withElapsed(0), UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::WithinGrace, "fresh trust");
    expect(withElapsed(window - 1), UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::WithinGrace, "last nanosecond");
    // The boundary itself belongs to the expired side.
    expect(withElapsed(window), UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustExpired, "exact boundary");
    expect(withElapsed(window + 1), UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustExpired, "just past boundary");
    // Changing only the threshold (same timestamp) re-evaluates the SAME
    // record: a longer window admits, a shorter one rejects.
    const auto threshold = [&](std::int64_t minutes) {
        return graceFacts(true, minutes, true, true, UnlockGraceReadStatus::Valid,
                          start, start + 6 * minute);
    };
    expect(threshold(5), UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustExpired, "five minute threshold");
    expect(threshold(6), UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustExpired,
           "six minute threshold is exactly at the boundary");
    expect(threshold(7), UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::WithinGrace, "seven minute threshold");
    expect(threshold(60), UnlockAuthenticationMode::PasswordOnly,
           UnlockAuthenticationReason::WithinGrace, "sixty minute threshold");
    expect(threshold(1), UnlockAuthenticationMode::FullMfa,
           UnlockAuthenticationReason::TrustExpired, "one minute threshold");
}

} // namespace


namespace {

void testRecheck() {
    const auto passwordDecision = decideUnlockAuthentication(
        graceFacts(true, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Valid, start, start + minute));
    require(passwordDecision.mode == UnlockAuthenticationMode::PasswordOnly,
            "recheck fixture must start from a password-only decision");

    // Still inside the window: the earlier decision stands.
    auto recheck = recheckUnlockGrace(
        passwordDecision,
        graceFacts(true, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Valid, start, start + 2 * minute));
    require(recheck.applicable &&
                recheck.reason == UnlockAuthenticationReason::WithinGrace,
            "an open window was not preserved");

    // The window expired after the first decision.
    recheck = recheckUnlockGrace(
        passwordDecision,
        graceFacts(true, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Valid, start, start + 5 * minute));
    require(!recheck.applicable &&
                recheck.reason == UnlockAuthenticationReason::TrustExpired,
            "an expired window was still applicable");

    // The session ended.
    recheck = recheckUnlockGrace(
        passwordDecision,
        graceFacts(true, std::int64_t{5}, true, false,
                   UnlockGraceReadStatus::Absent, start, start + minute));
    require(!recheck.applicable &&
                recheck.reason == UnlockAuthenticationReason::SessionUnbound,
            "an unbound session stayed applicable");

    // The activation generation changed: the old record no longer matches.
    recheck = recheckUnlockGrace(
        passwordDecision,
        graceFacts(true, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Mismatch, start, start + minute));
    require(!recheck.applicable &&
                recheck.reason ==
                    UnlockAuthenticationReason::TrustIdentityMismatch,
            "a foreign activation generation stayed applicable");

    // The configuration changed.
    recheck = recheckUnlockGrace(
        passwordDecision,
        graceFacts(true, std::int64_t{0}, true, true,
                   UnlockGraceReadStatus::Valid, start, start + minute));
    require(!recheck.applicable &&
                recheck.reason == UnlockAuthenticationReason::GraceDisabled,
            "a disabled grace period stayed applicable");

    // Runtime state became unavailable.
    recheck = recheckUnlockGrace(
        passwordDecision,
        graceFacts(true, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Unreadable, start, start + minute));
    require(!recheck.applicable &&
                recheck.reason == UnlockAuthenticationReason::TrustUnusable,
            "an unreadable state stayed applicable");

    // MFA was disabled meanwhile: ordinary password authentication remains.
    recheck = recheckUnlockGrace(
        passwordDecision,
        graceFacts(false, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Absent, 0, start));
    require(recheck.applicable &&
                recheck.reason == UnlockAuthenticationReason::MfaDisabled,
            "a disabled MFA did not keep ordinary authentication");

    // A FULL decision is never weakened by a later check.
    const auto fullDecision = decideUnlockAuthentication(
        graceFacts(true, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Absent, start, start));
    recheck = recheckUnlockGrace(
        fullDecision,
        graceFacts(true, std::int64_t{5}, true, true,
                   UnlockGraceReadStatus::Valid, start, start));
    require(!recheck.applicable,
            "a full MFA decision was upgraded to grace");

    // A recheck never rewrites the trust timestamp: the facts it receives keep
    // the original value (the function is pure and has no store access).
    UnlockGraceFacts observed = graceFacts(true, std::int64_t{5}, true, true,
                                           UnlockGraceReadStatus::Valid, start,
                                           start + 2 * minute);
    const auto before = observed.lastFullMfaNanoseconds;
    (void)recheckUnlockGrace(passwordDecision, observed);
    require(observed.lastFullMfaNanoseconds == before,
            "recheck modified the trust timestamp");
}

void testBootClock() {
    std::string error;
    const auto first = boottimeNanoseconds(error);
    require(first.has_value() && error.empty(), "boot clock: " + error);
    require(*first > 0, "CLOCK_BOOTTIME returned zero");
    const auto second = boottimeNanoseconds(error);
    require(second.has_value() && *second >= *first,
            "CLOCK_BOOTTIME went backwards");
}

} // namespace

int main() {
    try {
        testPolicyValueParsing();
        testDisabledMfaAndInvalidValues();
        testRouteAndBindingGates();
        testTrustStates();
        testWindowBoundaries();
        testRecheck();
        testBootClock();
    } catch (const std::exception& failure) {
        std::cerr << "PamUnlockGraceDecisionTests failed: " << failure.what()
                  << '\n';
        return 1;
    }
    std::cout << "PamUnlockGraceDecisionTests passed\n";
    return 0;
}
