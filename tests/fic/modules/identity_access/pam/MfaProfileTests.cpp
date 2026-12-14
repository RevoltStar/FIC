#include "modules/identity_access/pam/MfaFactorContract.h"

#include <iostream>
#include <stdexcept>
#include <type_traits>

namespace {
using namespace fic::identity::pam::mfa_v2;

#define CHECK(expr) do { if (!(expr)) throw std::runtime_error(#expr); } while (false)

void profiles() {
    const MfaProfile defaults;
    const auto& t = std::get<TotpProfile>(defaults.parameters());
    CHECK(t.provisioning.digits == 6 && t.provisioning.periodSeconds == 30);
    CHECK(t.provisioning.algorithm == Digest::Sha1 && t.window == 1);
    CHECK(t.rate.limit == 3 && t.rate.intervalSeconds == 60);
    static_assert(TotpProfile::startTime == 0 && TotpProfile::rejectReplay);
    static_assert(HotpProvisioning::initialCounter == 0 && HotpProvisioning::algorithm == Digest::Sha1);
    const HotpProfile h;
    CHECK(h.provisioning.digits == 6 && h.lookahead == 3);
    CHECK(h.rate.limit == 3 && h.rate.intervalSeconds == 60);
    static_assert(FidoProfile::requirePresence && !FidoProfile::requirePin &&
                  !FidoProfile::requireVerification && !FidoProfile::requireBiometrics);
    static_assert(!FidoProfile::validKeyCount(0) && FidoProfile::validKeyCount(1) &&
                  FidoProfile::validKeyCount(2) && !FidoProfile::validKeyCount(3));
    static_assert(!std::is_constructible_v<MfaProfile, ProfileParameters>);

    for (int digits : {5, 6, 7, 8, 9}) {
        const bool width = digits == 6 || digits == 8;
        for (int ahead : {-1, 0, 3, 10, 11}) {
            const HotpProfile p{{digits}, ahead, {}};
            CHECK(MfaProfile::validate(Mechanism::Hotp, p).has_value() ==
                  (width && ahead >= 0 && ahead <= 10));
        }
        for (auto digest : {Digest::Sha1, Digest::Sha256, Digest::Sha512, static_cast<Digest>(99)})
            for (int period : {0, 29, 30, 31, 60, 61})
                for (int window : {-1, 0, 1, 2}) {
                    const TotpProfile p{{digits, digest, period}, window, {}};
                    const auto validated = MfaProfile::validate(Mechanism::Totp, p);
                    CHECK(validated.has_value() == (width && digest != static_cast<Digest>(99) &&
                          (period == 30 || period == 60) && (window == 0 || window == 1)));
                    if (validated) {
                        CHECK(validated->compatible(p.provisioning));
                        CHECK(std::get<TotpProfile>(validated->parameters()).window == window);
                    }
                }
    }
    for (int limit : {0, 1, 10, 11})
        for (int interval : {29, 30, 300, 301}) {
            const bool allowed = (limit == 1 || limit == 10) && (interval == 30 || interval == 300);
            const OtpRate rate{limit, interval};
            CHECK(MfaProfile::validate(Mechanism::Totp, TotpProfile{{}, 1, rate}).has_value() == allowed);
            CHECK(MfaProfile::validate(Mechanism::Hotp, HotpProfile{{}, 3, rate}).has_value() == allowed);
        }
    for (auto kind : {Mechanism::Totp, Mechanism::Hotp, Mechanism::Fido, static_cast<Mechanism>(99)}) {
        CHECK(MfaProfile::validate(kind, t).has_value() == (kind == Mechanism::Totp));
        CHECK(MfaProfile::validate(kind, h).has_value() == (kind == Mechanism::Hotp));
        CHECK(MfaProfile::validate(kind, FidoProfile{}).has_value() == (kind == Mechanism::Fido));
    }
}

void changes() {
    const MfaProfile totp;
    const auto hotp = MfaProfile::validate(Mechanism::Hotp, HotpProfile{}).value();
    const auto fido = MfaProfile::validate(Mechanism::Fido, FidoProfile{}).value();
    const auto check = [](const MfaProfile& a, const MfaProfile& b, ProfileChange expected) {
        CHECK(classifyChange(a, b) == expected);
        CHECK(classifyChange(b, a) == expected);
        const bool reusable = expected == ProfileChange::Unchanged || expected == ProfileChange::Runtime;
        CHECK(a.compatible(b.provisioning()) == reusable);
        CHECK(b.compatible(a.provisioning()) == reusable);
    };
    for (const auto& p : {totp, hotp, fido}) check(p, p, ProfileChange::Unchanged);
    check(totp, hotp, ProfileChange::Mechanism);
    check(hotp, fido, ProfileChange::Mechanism);
    check(fido, totp, ProfileChange::Mechanism);
    for (auto s : {TotpProvisioning{8}, TotpProvisioning{6, Digest::Sha256},
                   TotpProvisioning{6, Digest::Sha1, 60}})
        check(totp, MfaProfile::validate(Mechanism::Totp, TotpProfile{s, 1, {}}).value(),
              ProfileChange::Provisioning);
    check(totp, MfaProfile::validate(Mechanism::Totp, TotpProfile{{8, Digest::Sha512, 60}, 0, {10, 300}}).value(),
          ProfileChange::Provisioning);
    check(hotp, MfaProfile::validate(Mechanism::Hotp, HotpProfile{{8}, 3, {}}).value(),
          ProfileChange::Provisioning);
    check(totp, MfaProfile::validate(Mechanism::Totp, TotpProfile{{}, 0, {}}).value(), ProfileChange::Runtime);
    check(hotp, MfaProfile::validate(Mechanism::Hotp, HotpProfile{{}, 0, {}}).value(), ProfileChange::Runtime);
    for (auto rate : {OtpRate{4, 60}, OtpRate{3, 61}, OtpRate{1, 300}}) {
        check(totp, MfaProfile::validate(Mechanism::Totp, TotpProfile{{}, 1, rate}).value(), ProfileChange::Runtime);
        check(hotp, MfaProfile::validate(Mechanism::Hotp, HotpProfile{{}, 3, rate}).value(), ProfileChange::Runtime);
    }
}

void lifecycle() {
    CHECK(!mayChangeProfile({}));
    constexpr ProfileChangeFacts released{Desired::Disable, Lifecycle::Released, Journal::Usable,
                                          Owner::Absent, Owner::Absent};
    static_assert(mayChangeProfile(released));
    const auto owners = {Owner::Absent, Owner::Present, Owner::Unknown};
    unsigned allowed = 0;
    for (auto desired : {Desired::Disable, Desired::Enable, Desired::Unknown})
        for (auto state : {Lifecycle::Released, Lifecycle::Applied, Lifecycle::Partial,
                           Lifecycle::RecoveryRequired, Lifecycle::Releasing, Lifecycle::Unknown})
            for (auto journal : {Journal::Usable, Journal::Missing, Journal::Unusable, Journal::Unknown})
                for (auto system : owners)
                    for (auto ssh : owners)
                        if (mayChangeProfile({desired, state, journal, system, ssh})) ++allowed;
    CHECK(allowed == 1);
}

struct Fake {
    Verify::Result outcome;
    unsigned calls = 0;
    Mechanism last = Mechanism::Fido;

    template<class Parameters>
    Verify::Result operator()(Verify, const Parameters&) {
        ++calls;
        if constexpr (std::is_same_v<Parameters, TotpProfile>) last = Mechanism::Totp;
        else if constexpr (std::is_same_v<Parameters, HotpProfile>) last = Mechanism::Hotp;
        else last = Mechanism::Fido;
        return outcome;
    }
    template<class P> Begin::Result operator()(Begin, const P&) { return Pending{}; }
    template<class P> Confirm::Result operator()(Confirm, const P&) { return RegistrationCandidate{}; }
    template<class P> Cancel::Result operator()(Cancel, const P&) { return Cancelled{}; }
};

void contract() {
    static_assert(!std::is_constructible_v<Verify::Result, Verified>);
    static_assert(!std::is_constructible_v<Confirm::Result, Verified>);
    static_assert(!std::is_constructible_v<Completion, RegistrationCandidate>);
    static_assert(!std::is_constructible_v<Completion, VerificationCandidate>);
    static_assert(!std::is_constructible_v<Completion, Pending>);
    static_assert(!std::is_convertible_v<Verify::Result, bool>);
    CHECK(!std::holds_alternative<Verified>(Completion{Unavailable{}}));
    CHECK(!std::holds_alternative<Verified>(Completion{}));
    const auto exercise = [](const MfaProfile& profile, Mechanism expected) {
        const auto c = capabilities(profile);
        const bool otp = expected != Mechanism::Fido;
        CHECK(c.numericOtp == otp && c.combinedInput == otp && c.qr == otp);
        CHECK(c.localDevice == !otp && c.userPresence == !otp && c.maxKeys == (otp ? 0u : 2u));
        for (const auto& result : {Verify::Result{Denied{}}, Verify::Result{Unavailable{}},
                                   Verify::Result{Pending{}}, Verify::Result{VerificationCandidate{}}}) {
            Fake fake{result};
            CHECK(dispatch(profile, Verify{}, fake).index() == result.index());
            CHECK(fake.calls == 1 && fake.last == expected);
            CHECK(std::holds_alternative<Pending>(dispatch(profile, Begin{}, fake)));
            CHECK(std::holds_alternative<RegistrationCandidate>(dispatch(profile, Confirm{}, fake)));
            CHECK(std::holds_alternative<Cancelled>(dispatch(profile, Cancel{}, fake)));
        }
    };
    exercise(MfaProfile{}, Mechanism::Totp);
    exercise(MfaProfile::validate(Mechanism::Hotp, HotpProfile{}).value(), Mechanism::Hotp);
    exercise(MfaProfile::validate(Mechanism::Fido, FidoProfile{}).value(), Mechanism::Fido);
}
} // namespace

int main() {
    try {
        profiles();
        changes();
        lifecycle();
        contract();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
