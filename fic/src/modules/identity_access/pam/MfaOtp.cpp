#include "MfaOtp.h"

#include <oath.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <ctime>
#include <limits>
#include <mutex>

namespace fic::identity::pam::mfa_v2 {
namespace {

int secretBytes(Digest digest) {
    switch (digest) {
    case Digest::Sha1: return 20;
    case Digest::Sha256: return 32;
    case Digest::Sha512: return 64;
    }
    return 0;
}

// Only subtract after excluding clock regression. The previous 300 seconds
// contain at most ten disjoint 30-second windows of ten submissions each.
OtpReason charge(std::vector<std::uint64_t>& times, OtpRate rate, std::uint64_t now) {
    if (!times.empty() && times.back() > now) return OtpReason::Clock;
    auto recent = [&](unsigned seconds) {
        return std::find_if(times.begin(), times.end(), [&](auto t) { return now - t < seconds; });
    };
    if (times.end() - recent(rate.intervalSeconds) >= rate.limit) return OtpReason::Limited;
    times.erase(times.begin(), recent(300));
    if (times.size() >= 100) return OtpReason::Overflow;
    times.push_back(now);
    return OtpReason::None;
}

struct Window {
    std::uint64_t first;
    std::uint64_t last;
    unsigned period; // zero for counter-based OTP
    int flags;
};

OtpReason match(Window range, std::string_view secret, unsigned digits,
                std::string_view answer, std::uint64_t& position) {
    if (answer.size() != digits || answer.find_first_not_of("0123456789") != std::string_view::npos)
        return OtpReason::Format;

    // Serialize the entire library lifetime, including callers on different
    // stores. No library state or initialized worker is carried across calls.
    static std::mutex oath;
    std::lock_guard<std::mutex> lock(oath);
    if (oath_init() != OATH_OK) return OtpReason::Backend;
    char code[9]{};
    unsigned matches = 0;
    int rc;
    for (auto step = range.first;; ++step) {
        if (range.period) {
            rc = oath_totp_generate2(secret.data(), secret.size(),
                                     static_cast<time_t>(step * range.period),
                                     range.period, 0, digits, range.flags, code);
        } else {
            rc = oath_hotp_generate(secret.data(), secret.size(), step, digits, false,
                                    OATH_HOTP_DYNAMIC_TRUNCATION, code);
        }
        if (rc != OATH_OK) break;
        if (CRYPTO_memcmp(code, answer.data(), digits) == 0) {
            position = step;
            ++matches;
        }
        if (step == range.last) break;
    }
    OPENSSL_cleanse(code, sizeof(code));
    if (oath_done() != OATH_OK || rc != OATH_OK) return OtpReason::Backend;
    if (!matches) return OtpReason::Mismatch;
    return matches == 1 ? OtpReason::None : OtpReason::Ambiguous;
}

struct Evaluation {
    SubjectData& data;
    std::int64_t seconds;
    std::string_view answer;
    OtpReason& reason;
    const std::string* pending = nullptr;
    std::uint64_t generation = 0;

    OtpReason check(const TotpProfile& profile, Confirmed* current) {
        const auto p = profile.provisioning;
        auto* registration = current ? std::get_if<TotpRegistration>(&current->factor) : nullptr;
        if (!pending && !registration) return OtpReason::NoRegistration;
        const auto& secret = pending ? *pending : registration->secret;
        if (secret.size() != static_cast<size_t>(secretBytes(p.algorithm))) return OtpReason::Incompatible;
        const unsigned period = p.periodSeconds;
        const auto now = static_cast<std::uint64_t>(seconds);
        const auto maxTime = static_cast<std::uint64_t>(std::numeric_limits<time_t>::max());
        if (now > maxTime) return OtpReason::Clock;
        const auto step = now / period;
        const bool adjacent = !pending && profile.window;
        const int flags = p.algorithm == Digest::Sha256 ? OATH_TOTP_HMAC_SHA256 :
                          p.algorithm == Digest::Sha512 ? OATH_TOTP_HMAC_SHA512 : 0;
        Window range{step - (adjacent && step > 0), step + (adjacent && step < maxTime / period),
                     period, flags};
        auto result = charge(data.otpAttempts, profile.rate, now);
        if (result != OtpReason::None) return result;
        std::uint64_t matched{};
        result = match(range, secret, p.digits, answer, matched);
        if (result != OtpReason::None) return result;
        if (pending) data.state = Confirmed{generation, TotpRegistration{p, secret, matched}};
        else if (matched <= registration->lastAccepted) return OtpReason::Replay;
        else registration->lastAccepted = matched;
        return OtpReason::None;
    }

    OtpReason check(const HotpProfile& profile, Confirmed* current) {
        auto* registration = current ? std::get_if<HotpRegistration>(&current->factor) : nullptr;
        if (!pending && !registration) return OtpReason::NoRegistration;
        const auto& secret = pending ? *pending : registration->secret;
        if (secret.size() != 20) return OtpReason::Incompatible;
        const auto start = pending ? 0 : registration->nextCounter;
        const unsigned lookahead = profile.lookahead;
        if (start >= UINT64_MAX - lookahead) return OtpReason::Overflow;
        auto result = charge(data.otpAttempts, profile.rate, seconds);
        if (result != OtpReason::None) return result;
        std::uint64_t matched{};
        result = match({start, start + lookahead, 0, 0}, secret,
                       profile.provisioning.digits, answer, matched);
        if (result != OtpReason::None) return result;
        if (pending) data.state = Confirmed{generation, HotpRegistration{profile.provisioning, secret, matched + 1}};
        else registration->nextCounter = matched + 1;
        return OtpReason::None;
    }

    OtpReason check(const FidoProfile&, Confirmed*) { return OtpReason::Incompatible; }

    template<class Operation, class Profile>
    typename Operation::Result operator()(Operation, const Profile& profile) {
        const auto prior = data.otpAttempts;
        reason = seconds < 0 ? OtpReason::Clock : check(profile, std::get_if<Confirmed>(&data.state));
        switch (reason) {
        case OtpReason::None:
            if constexpr (std::is_same_v<Operation, Confirm>) return RegistrationCandidate{};
            else return VerificationCandidate{};
        case OtpReason::Format:
        case OtpReason::Mismatch:
        case OtpReason::Replay:
        case OtpReason::Ambiguous:
        case OtpReason::Limited:
        case OtpReason::NoRegistration:
            return Denied{};
        default:
            data.otpAttempts = prior;
            return Unavailable{};
        }
    }
};

} // namespace

Verify::Result verifyCandidate(const MfaProfile& profile, SubjectData& candidate,
                               std::int64_t now, std::string_view answer, OtpReason& reason) {
    if (!compatible(profile, candidate)) {
        reason = OtpReason::Incompatible;
        return Unavailable{};
    }
    Evaluation evaluation{candidate, now, answer, reason};
    return dispatch(profile, Verify{}, evaluation);
}

OtpEnrollment::~OtpEnrollment() { clear(); }

void OtpEnrollment::clear() {
    OPENSSL_cleanse(secret_.data(), secret_.size());
    secret_.clear();
    expected_.reset();
}

std::int64_t MfaOtp::systemSeconds() {
    timespec ts{};
    return clock_gettime(CLOCK_REALTIME, &ts) == 0 ? ts.tv_sec : -1;
}

MfaOtp::MfaOtp(MfaSubjectStore store, Clock clock) : store_(std::move(store)), clock_(clock) {}

Begin::Result MfaOtp::begin(const Snapshot& snapshot, OtpEnrollment& context) const {
    context.clear();
    const auto& profile = store_.profile_;
    if (std::holds_alternative<Grant>(snapshot.record.data.state) && !store_.enrollmentGate_)
        return Denied{};
    if (!capabilities(profile).numericOtp || !compatible(profile, snapshot.record.data))
        return Unavailable{};
    const auto* t = std::get_if<TotpProfile>(&profile.parameters());
    const int length = secretBytes(t ? t->provisioning.algorithm : Digest::Sha1);
    context.secret_.resize(length);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(context.secret_.data()), length) != 1) {
        context.clear();
        return Unavailable{};
    }
    context.expected_ = snapshot;
    context.profile_ = profile;
    return Pending{};
}

Cancel::Result MfaOtp::cancel(OtpEnrollment& context) const {
    context.clear();
    return Cancelled{};
}

OtpResult MfaOtp::confirm(OtpEnrollment& context, std::string_view answer) const {
    if (!context.expected_ || classifyChange(context.profile_, store_.profile_) != ProfileChange::Unchanged) {
        context.clear();
        return {Unavailable{}, OtpReason::Incompatible, StoreStatus::Invalid};
    }
    const auto result = submit(context.expected_->record.subject, answer, &context, &*context.expected_);
    context.clear();
    return result;
}

OtpResult MfaOtp::verify(const Subject& subject, std::string_view answer) const {
    return submit(subject, answer, nullptr, nullptr);
}

OtpResult MfaOtp::verify(const Snapshot& expected, std::string_view answer,
                         const PinVerification& pin) const {
    if (!std::holds_alternative<Confirmed>(expected.record.data.state))
        return {Denied{}, OtpReason::NoRegistration, StoreStatus::Invalid};
    auto lease = pin ? pin() : nullptr;
    if (!lease) return {Unavailable{}, OtpReason::Storage, StoreStatus::Conflict};
    return submit(expected.record.subject, answer, nullptr, &expected);
}

OtpResult MfaOtp::submit(const Subject& subject, std::string_view answer,
                         const OtpEnrollment* context, const Snapshot* expected) const {
    OtpReason reason = OtpReason::Storage;
    bool candidate = false;
    const auto status = store_.applyOtp(subject, expected,
        [&](SubjectRecord& record) {
            const auto now = clock_ ? clock_() : -1;
            if (context) {
                auto generation = record.revision;
                if (auto* old = std::get_if<Confirmed>(&record.data.state))
                    generation = std::max(generation, old->generation);
                if (generation == UINT64_MAX) {
                    reason = OtpReason::Overflow;
                    return false;
                }
                Evaluation evaluation{record.data, now, answer, reason, &context->secret_, generation + 1};
                candidate = std::holds_alternative<RegistrationCandidate>(
                    dispatch(store_.profile_, Confirm{}, evaluation));
            } else {
                candidate = std::holds_alternative<VerificationCandidate>(
                    verifyCandidate(store_.profile_, record.data, now, answer, reason));
            }
            return candidate || reason == OtpReason::Format || reason == OtpReason::Mismatch ||
                   reason == OtpReason::Replay || reason == OtpReason::Ambiguous;
        });

    if (status == StoreStatus::Updated) {
        if (candidate) return {Verified{}, OtpReason::None, status};
        return {Denied{}, reason, status};
    }
    if (status == StoreStatus::Ready) {
        if (reason == OtpReason::Limited || reason == OtpReason::NoRegistration)
            return {Denied{}, reason, status};
        return {Unavailable{}, reason, status};
    }
    return {Unavailable{}, status == StoreStatus::Incompatible ? OtpReason::Incompatible : OtpReason::Storage, status};
}

} // namespace fic::identity::pam::mfa_v2
