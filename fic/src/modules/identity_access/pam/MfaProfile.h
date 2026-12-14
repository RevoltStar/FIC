#pragma once

#include <optional>
#include <variant>

namespace fic::identity::pam::mfa_v2 {

enum class Mechanism { Totp, Hotp, Fido };
enum class Digest { Sha1, Sha256, Sha512 };

struct OtpRate {
    int limit = 3;
    int intervalSeconds = 60;
};

struct TotpProvisioning {
    int digits = 6;
    Digest algorithm = Digest::Sha1;
    int periodSeconds = 30;
};

struct HotpProvisioning {
    int digits = 6;
    static constexpr Digest algorithm = Digest::Sha1;
    static constexpr int initialCounter = 0;
};

struct TotpProfile {
    TotpProvisioning provisioning;
    int window = 1;
    OtpRate rate;
    static constexpr int startTime = 0;
    static constexpr bool rejectReplay = true;
};

struct HotpProfile {
    HotpProvisioning provisioning;
    int lookahead = 3;
    OtpRate rate;
};

struct FidoProfile {
    static constexpr bool requirePresence = true;
    static constexpr bool requirePin = false;
    static constexpr bool requireVerification = false;
    static constexpr bool requireBiometrics = false;
    static constexpr unsigned requiredKeys = 1;
    static constexpr unsigned maxKeys = 2;

    static constexpr bool validKeyCount(unsigned count) {
        return count >= requiredKeys && count <= maxKeys;
    }
};

using ProfileParameters = std::variant<TotpProfile, HotpProfile, FidoProfile>;
// Registration metadata only. Never dispatch a provider from this value.
using Provisioning = std::variant<TotpProvisioning, HotpProvisioning, FidoProfile>;

inline bool operator==(TotpProvisioning a, TotpProvisioning b) {
    return a.digits == b.digits && a.algorithm == b.algorithm && a.periodSeconds == b.periodSeconds;
}
inline bool operator==(HotpProvisioning a, HotpProvisioning b) { return a.digits == b.digits; }
inline bool operator==(FidoProfile, FidoProfile) { return true; }

class MfaProfile {
public:
    MfaProfile() = default;

    // Check the declared mechanism against the supplied fields at the input
    // boundary. Only the validated variant survives, with no second selector.
    [[nodiscard]] static std::optional<MfaProfile> validate(
        Mechanism declared, const ProfileParameters& parameters) {
        switch (declared) {
        case Mechanism::Totp:
            if (const auto* p = std::get_if<TotpProfile>(&parameters)) {
                const auto& s = p->provisioning;
                if (validOtp(s.digits, p->rate) &&
                    (s.algorithm == Digest::Sha1 || s.algorithm == Digest::Sha256 ||
                     s.algorithm == Digest::Sha512) &&
                    (s.periodSeconds == 30 || s.periodSeconds == 60) &&
                    (p->window == 0 || p->window == 1))
                    return MfaProfile(parameters);
            }
            break;
        case Mechanism::Hotp:
            if (const auto* p = std::get_if<HotpProfile>(&parameters)) {
                if (validOtp(p->provisioning.digits, p->rate) &&
                    p->lookahead >= 0 && p->lookahead <= 10)
                    return MfaProfile(parameters);
            }
            break;
        case Mechanism::Fido:
            if (std::holds_alternative<FidoProfile>(parameters))
                return MfaProfile(parameters);
            break;
        }
        return std::nullopt;
    }

    const ProfileParameters& parameters() const { return parameters_; }

    Provisioning provisioning() const {
        if (const auto* p = std::get_if<TotpProfile>(&parameters_)) return p->provisioning;
        if (const auto* p = std::get_if<HotpProfile>(&parameters_)) return p->provisioning;
        return std::get<FidoProfile>(parameters_);
    }

    bool compatible(const Provisioning& registration) const {
        return provisioning() == registration;
    }

private:
    explicit MfaProfile(const ProfileParameters& parameters) : parameters_(parameters) {}

    static bool validOtp(int digits, OtpRate rate) {
        return (digits == 6 || digits == 8) && rate.limit >= 1 && rate.limit <= 10 &&
               rate.intervalSeconds >= 30 && rate.intervalSeconds <= 300;
    }

    ProfileParameters parameters_{TotpProfile{}};
};

enum class ProfileChange { Unchanged, Runtime, Provisioning, Mechanism };

inline ProfileChange classifyChange(const MfaProfile& from, const MfaProfile& to) {
    const auto& a = from.parameters();
    const auto& b = to.parameters();
    if (a.index() != b.index()) return ProfileChange::Mechanism;
    if (!to.compatible(from.provisioning())) return ProfileChange::Provisioning;
    const auto sameRate = [](OtpRate x, OtpRate y) {
        return x.limit == y.limit && x.intervalSeconds == y.intervalSeconds;
    };
    if (const auto* x = std::get_if<TotpProfile>(&a)) {
        const auto& y = std::get<TotpProfile>(b);
        if (x->window != y.window || !sameRate(x->rate, y.rate)) return ProfileChange::Runtime;
    }
    if (const auto* x = std::get_if<HotpProfile>(&a)) {
        const auto& y = std::get<HotpProfile>(b);
        if (x->lookahead != y.lookahead || !sameRate(x->rate, y.rate)) return ProfileChange::Runtime;
    }
    return ProfileChange::Unchanged;
}

// Evidence supplied together by a future trusted coordinator, not a second
// lifecycle engine. Neither saved DISABLE nor an empty owner list proves release.
enum class Desired { Unknown, Disable, Enable };
enum class Lifecycle { Unknown, Released, Applied, Partial, RecoveryRequired, Releasing };
enum class Journal { Unknown, Missing, Unusable, Usable };
enum class Owner { Unknown, Absent, Present };

struct ProfileChangeFacts {
    Desired desired = Desired::Unknown;
    Lifecycle lifecycle = Lifecycle::Unknown;
    Journal journal = Journal::Unknown;
    Owner system = Owner::Unknown;
    Owner ssh = Owner::Unknown;
};

[[nodiscard]] constexpr bool mayChangeProfile(ProfileChangeFacts facts) {
    return facts.desired == Desired::Disable && facts.lifecycle == Lifecycle::Released &&
           facts.journal == Journal::Usable && facts.system == Owner::Absent &&
           facts.ssh == Owner::Absent;
}

} // namespace fic::identity::pam::mfa_v2
