#pragma once

#include "MfaProfile.h"

#include <functional>
#include <memory>
#include <type_traits>

namespace fic::identity::pam::mfa_v2 {

struct Capabilities {
    bool numericOtp;
    bool combinedInput;
    bool qr;
    bool localDevice;
    bool userPresence;
    unsigned maxKeys;
};

constexpr Capabilities capabilities(const TotpProfile&) { return {true, true, true, false, false, 0}; }
constexpr Capabilities capabilities(const HotpProfile&) { return {true, true, true, false, false, 0}; }
constexpr Capabilities capabilities(const FidoProfile&) {
    return {false, false, false, true, FidoProfile::requirePresence, FidoProfile::maxKeys};
}

inline Capabilities capabilities(const MfaProfile& profile) {
    return std::visit([](const auto& p) { return capabilities(p); }, profile.parameters());
}

struct Denied {};
struct Unavailable {};
struct Pending {};
struct RegistrationCandidate {};
struct VerificationCandidate {};
struct Cancelled {};
struct Verified {};

// Candidates describe provider outcomes only. The provider cannot return
// Verified. Commit/recheck and the final PAM decision belong outside this API.
struct Begin { using Result = std::variant<Denied, Unavailable, Pending>; };
struct Confirm { using Result = std::variant<Denied, Unavailable, Pending, RegistrationCandidate>; };
struct Verify { using Result = std::variant<Denied, Unavailable, Pending, VerificationCandidate>; };
struct Cancel { using Result = std::variant<Unavailable, Cancelled>; };
using Completion = std::variant<Denied, Unavailable, Verified>;

// Runtime caller re-proves the captured authority and returns its shared
// lease. The provider invokes this after the conversation or transport,
// before StoreLock, and retains it until the verification result is final.
using PinVerification = std::function<std::shared_ptr<void>()>;

// The caller supplies a provider with its context bound. Dispatch once,
// exclusively on the global profile, with no per-subject selector or retry.
template<class Operation, class Provider>
[[nodiscard]] typename Operation::Result dispatch(const MfaProfile& profile,
                                                 Operation operation, Provider& provider) {
    static_assert(std::is_same_v<Operation, Begin> || std::is_same_v<Operation, Confirm> ||
                  std::is_same_v<Operation, Verify> || std::is_same_v<Operation, Cancel>);
    return std::visit([&](const auto& parameters) -> typename Operation::Result {
        return provider(operation, parameters);
    }, profile.parameters());
}

} // namespace fic::identity::pam::mfa_v2
