#include "MfaEnrollmentGrant.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <algorithm>

namespace fic::identity::pam::mfa_v2 {
using R = EnrollmentResult;
using S = StoreStatus;
namespace enrollment {
constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

bool generate(std::string& token, std::uint64_t& id) {
    token.clear();
    unsigned char bytes[20]{};
    const bool ok = RAND_bytes(bytes, sizeof bytes) == 1 &&
                    RAND_bytes(reinterpret_cast<unsigned char*>(&id), sizeof id) == 1 && id;
    if (ok) {
        token.reserve(32);
        unsigned buffer = 0, bits = 0;
        for (auto byte : bytes) {
            buffer = (buffer << 8) | byte;
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                token.push_back(alphabet[(buffer >> bits) & 31]);
            }
        }
    }
    OPENSSL_cleanse(bytes, sizeof bytes);
    return ok;
}

// Use FIC2 framing with mutable fields normalized. Bind even the original
// absolute time interval. The fixed suffix is exactly 32 ASCII bytes.
std::string verifier(const Subject& subject, Grant grant, std::string_view token) {
    if (token.size() != 32 || token.find_first_not_of(alphabet) != token.npos) return {};
    grant.remaining = 0;
    grant.attempts.clear();
    grant.verifier.assign(32, 0);
    auto encoded = encodeRecord({subject, std::string(16, 0), 1, {grant, {}}});
    if (!encoded) return {};
    std::string input = "FIC/MFA2/EnrollmentToken/v1" + *encoded;
    input.append(token);
    std::string digest(SHA256_DIGEST_LENGTH, 0);
    const auto ok = SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(),
                           reinterpret_cast<unsigned char*>(digest.data()));
    OPENSSL_cleanse(input.data(), input.size());
    return ok ? digest : std::string{};
}

R charge(Grant& grant, std::uint64_t now) {
    auto& history = grant.attempts;
    if (!history.empty() && now < history.back()) return R::Clock;
    history.erase(history.begin(), std::find_if(history.begin(), history.end(),
        [now](auto t) { return now - t < 60; }));
    if (history.size() >= 5) return R::Limited;
    history.push_back(now);
    return R::Ok;
}

} // namespace enrollment

void EnrollmentToken::clear() {
    OPENSSL_cleanse(value_.data(), value_.size());
    value_.clear();
}
EnrollmentToken::~EnrollmentToken() { clear(); }

EnrollmentResult MfaEnrollmentFlow::issue(EnrollmentToken& out, unsigned ttl, unsigned uses, GrantInfo* issued) {
    if (issued) *issued = {};
    out.clear();
    if (ttl < 300 || ttl > 86400 || uses < 1 || uses > 5) return R::Invalid;
    GrantInfo info;
    auto result = manage(&info, &out, ttl, uses, 0);
    if (issued && result == R::Ok) *issued = info;
    return result;
}

EnrollmentResult MfaEnrollmentFlow::status(GrantInfo& out) {
    out = {};
    return manage(&out, nullptr, 0, 0, 0);
}

EnrollmentResult MfaEnrollmentFlow::revoke(std::uint64_t id) {
    if (!id) return R::Invalid;
    return manage(nullptr, nullptr, 0, 0, id);
}

EnrollmentResult MfaEnrollmentFlow::manage(GrantInfo* info, EnrollmentToken* out, unsigned ttl,
                                            unsigned uses, std::uint64_t id) {
    if (!authorized(true) || (out && initial_.lifecycle != Lifecycle::Applied)) return R::Unauthorized;
    EnrollmentToken candidate;
    R result = R::Unauthorized;
    storage_ = store_.grantOperation(initial_.subject, !out,
        [&](const Snapshot*, SubjectData& data) {
            if (!authorized(true)) return false;
            if (std::holds_alternative<Confirmed>(data.state)) {
                result = R::Registered;
                return false;
            }
            auto* g = std::get_if<Grant>(&data.state);
            if (id) {
                result = !g ? R::Missing : g->id != id ? R::Stale : R::Ok;
                if (result != R::Ok) return false;
                data.state = Empty{};
                return true;
            }
            const auto time = clock_();
            if (time < 0) { result = R::Clock; return false; }
            const auto now = static_cast<std::uint64_t>(time);
            if (g) {
                const bool current = initial_.lifecycle == Lifecycle::Applied &&
                    initial_.activation == g->activation && compatible(store_.profile_, data);
                if (info) *info = {g->id, g->issued, g->expires, g->remaining, current};
                if (now >= g->expires) {
                    result = R::Expired;
                    data.state = Empty{};
                    return true;
                }
                result = !current ? R::Stale : now < g->issued ? R::Clock :
                         !g->remaining ? R::Exhausted : out ? R::Existing : R::Ok;
                return false;
            }
            if (!out) { result = R::Missing; return false; }
            if (now > INT64_MAX - ttl) { result = R::Clock; return false; }
            Grant fresh{0, store_.profile_, initial_.activation, now, now + ttl, uses, {}, {}};
            result = R::Random;
            if (!enrollment::generate(candidate.value_, fresh.id)) return false;
            fresh.verifier = enrollment::verifier(initial_.subject, fresh, candidate.value_);
            if (fresh.verifier.empty()) return false;
            if (info) *info = {fresh.id, fresh.issued, fresh.expires, fresh.remaining, true};
            data.state = std::move(fresh);
            result = R::Ok;
            return true;
        }, [&] { return pin() && authorized(true); }, nullptr);
    lease_.reset();
    publication_ = {};
    if (storage_ != S::Created && storage_ != S::Updated && storage_ != S::Ready)
        return failure(storage_);
    if (out && result == R::Ok && (storage_ == S::Created || storage_ == S::Updated))
        out->value_.swap(candidate.value_);
    return result;
}

} // namespace fic::identity::pam::mfa_v2
