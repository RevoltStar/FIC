#include "MfaSubjectStore.h"

#include <algorithm>
#include <limits>
#include <string_view>

namespace fic::identity::pam::mfa_v2 {
namespace {

// Fixed field order. Each integer (including lengths) is unsigned big-endian.
// The decoder checks lengths before allocation and never accepts a suffix.
struct Invalid {};
void require(bool condition) {
    if (!condition) throw Invalid{};
}

enum Tag : std::uint64_t { empty = 0, grant = 1, totp = 2, hotp = 3, fido = 4 };

struct Encoder {
    std::string bytes = "FIC2";
    void number(std::uint64_t n) {
        for (int shift = 56; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<char>((n >> shift) & 255));
    }
    void blob(const std::string& value) {
        require(value.size() <= maxRecordBytes);
        number(value.size());
        bytes += value;
    }
    void history(const std::vector<std::uint64_t>& values) {
        require(values.size() <= 100);
        number(values.size());
        for (auto v : values) number(v);
    }
    void parameters(TotpProvisioning p) {
        number(totp);
        number(p.digits);
        switch (p.algorithm) {
        case Digest::Sha1: number(1); break;
        case Digest::Sha256: number(256); break;
        case Digest::Sha512: number(512); break;
        default: throw Invalid{};
        }
        number(p.periodSeconds);
    }
    void parameters(HotpProvisioning p) {
        number(hotp);
        number(p.digits);
    }
    void profile(const MfaProfile& p) {
        if (const auto* t = std::get_if<TotpProfile>(&p.parameters())) {
            parameters(t->provisioning);
            number(t->window);
            number(t->rate.limit);
            number(t->rate.intervalSeconds);
        } else if (const auto* h = std::get_if<HotpProfile>(&p.parameters())) {
            parameters(h->provisioning);
            number(h->lookahead);
            number(h->rate.limit);
            number(h->rate.intervalSeconds);
        } else {
            number(fido);
        }
    }
    void state(const Empty&) { number(empty); }
    void state(const Grant& g) {
        number(grant);
        number(g.id);
        profile(g.profile);
        number(g.activation);
        number(g.issued);
        number(g.expires);
        number(g.remaining);
        blob(g.verifier);
        history(g.attempts);
    }
    void state(const Confirmed& c) {
        if (const auto* t = std::get_if<TotpRegistration>(&c.factor)) {
            parameters(t->provisioning);
            blob(t->secret);
            number(t->lastAccepted);
        } else if (const auto* h = std::get_if<HotpRegistration>(&c.factor)) {
            parameters(h->provisioning);
            blob(h->secret);
            number(h->nextCounter);
        } else {
            const auto& f = std::get<FidoRegistration>(c.factor);
            number(fido);
            blob(f.relyingParty);
            require(f.keys.size() <= FidoProfile::maxKeys);
            number(f.keys.size());
            for (const auto& key : f.keys) {
                require(key.protocol == KeyProtocol::U2f || key.protocol == KeyProtocol::Fido2);
                number(key.protocol == KeyProtocol::U2f ? 1 : 2);
                blob(key.id);
                blob(key.publicKey);
            }
        }
        number(c.generation);
    }
};

struct Decoder {
    std::string_view bytes;
    std::uint64_t number(std::uint64_t max = UINT64_MAX) {
        require(bytes.size() >= 8);
        std::uint64_t n = 0;
        for (unsigned char c : bytes.substr(0, 8)) n = (n << 8) | c;
        bytes.remove_prefix(8);
        require(n <= max);
        return n;
    }
    int integer() { return static_cast<int>(number(std::numeric_limits<int>::max())); }
    std::string blob(std::size_t max) {
        const auto size = number(max);
        require(size > 0 && size <= bytes.size());
        std::string result(bytes.substr(0, size));
        bytes.remove_prefix(size);
        return result;
    }
    std::vector<std::uint64_t> history(unsigned limit) {
        std::vector<std::uint64_t> result;
        for (auto left = number(limit); left; --left) {
            const auto time = number(INT64_MAX);
            require(result.empty() || result.back() <= time);
            result.push_back(time);
        }
        return result;
    }
    MfaProfile profile(std::uint64_t tag, bool runtime) {
        std::optional<MfaProfile> result;
        if (tag == totp) {
            TotpProfile p;
            p.provisioning.digits = integer();
            switch (number()) {
            case 1: p.provisioning.algorithm = Digest::Sha1; break;
            case 256: p.provisioning.algorithm = Digest::Sha256; break;
            case 512: p.provisioning.algorithm = Digest::Sha512; break;
            default: throw Invalid{};
            }
            p.provisioning.periodSeconds = integer();
            if (runtime) {
                p.window = integer();
                p.rate = {integer(), integer()};
            }
            result = MfaProfile::validate(Mechanism::Totp, p);
        } else if (tag == hotp) {
            HotpProfile p;
            p.provisioning.digits = integer();
            if (runtime) {
                p.lookahead = integer();
                p.rate = {integer(), integer()};
            }
            result = MfaProfile::validate(Mechanism::Hotp, p);
        } else if (tag == fido) {
            result = MfaProfile::validate(Mechanism::Fido, FidoProfile{});
        }
        require(result.has_value());
        return *result;
    }
    Grant permission() {
        Grant g{};
        g.id = number();
        g.profile = profile(number(), true);
        g.activation = number();
        g.issued = number(INT64_MAX);
        g.expires = number(INT64_MAX);
        require(g.id && g.activation && g.expires >= g.issued &&
                g.expires - g.issued >= 300 && g.expires - g.issued <= 86400);
        // Zero is legitimate while the final admitted attempt is in flight.
        g.remaining = static_cast<unsigned>(number(5));
        g.verifier = blob(32);
        require(g.verifier.size() == 32);
        g.attempts = history(5);
        return g;
    }
    Confirmed registration(std::uint64_t tag) {
        const auto p = profile(tag, false).provisioning();
        Confirmed result{};
        if (tag == totp) {
            const auto t = std::get<TotpProvisioning>(p);
            auto secret = blob(64);
            const unsigned length = t.algorithm == Digest::Sha1 ? 20 : t.algorithm == Digest::Sha256 ? 32 : 64;
            require(secret.size() == length);
            result.factor = TotpRegistration{t, secret, number()};
        } else if (tag == hotp) {
            auto secret = blob(20);
            require(secret.size() == 20);
            result.factor = HotpRegistration{std::get<HotpProvisioning>(p), secret, number()};
        } else {
            FidoRegistration f;
            f.relyingParty = blob(253);
            require(std::all_of(f.relyingParty.begin(), f.relyingParty.end(),
                                [](unsigned char c) { return c >= 33 && c <= 126; }));
            const auto count = number(FidoProfile::maxKeys);
            require(FidoProfile::validKeyCount(static_cast<unsigned>(count)));
            for (unsigned i = 0; i < count; ++i) {
                const auto protocol = number(2);
                require(protocol != 0);
                Credential key{protocol == 1 ? KeyProtocol::U2f : KeyProtocol::Fido2, blob(1023), blob(64)};
                require(key.publicKey.size() == 64 && (i == 0 || f.keys.front().id != key.id));
                f.keys.push_back(std::move(key));
            }
            result.factor = std::move(f);
        }
        result.generation = number();
        require(result.generation != 0);
        return result;
    }
};

} // namespace

std::optional<SubjectRecord> decodeRecord(const std::string& bytes) {
    try {
        require(bytes.size() <= maxRecordBytes && bytes.compare(0, 4, "FIC2") == 0);
        Decoder d{std::string_view(bytes).substr(4)};
        require(d.number() == 1);
        SubjectRecord r{};
        r.subject.uid = static_cast<std::uint32_t>(d.number(UINT32_MAX - 1));
        r.subject.name = d.blob(128);
        const auto& name = r.subject.name;
        require(name != "." && name != ".." &&
                name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-$") ==
                    std::string::npos);
        r.incarnation = d.blob(16);
        require(r.incarnation.size() == 16);
        r.revision = d.number();
        require(r.revision != 0);
        r.data.otpAttempts = d.history(100);
        const auto tag = d.number();
        if (tag == grant) r.data.state = d.permission();
        else if (tag != empty) r.data.state = d.registration(tag);
        require(d.bytes.empty());
        return r;
    } catch (const Invalid&) {
        return std::nullopt;
    }
}

std::optional<std::string> encodeRecord(const SubjectRecord& r) {
    try {
        Encoder e;
        e.number(1);
        e.number(r.subject.uid);
        e.blob(r.subject.name);
        e.blob(r.incarnation);
        e.number(r.revision);
        e.history(r.data.otpAttempts);
        std::visit([&](const auto& value) { e.state(value); }, r.data.state);
        // Use the same semantic validation for untrusted bytes and new records.
        if (!decodeRecord(e.bytes)) return std::nullopt;
        return std::move(e.bytes);
    } catch (const Invalid&) {
        return std::nullopt;
    }
}

bool compatible(const MfaProfile& profile, const SubjectData& data) {
    if (const auto* g = std::get_if<Grant>(&data.state))
        return classifyChange(profile, g->profile) == ProfileChange::Unchanged;
    const auto* c = std::get_if<Confirmed>(&data.state);
    if (!c) return true;
    if (const auto* t = std::get_if<TotpRegistration>(&c->factor)) return profile.compatible(t->provisioning);
    if (const auto* h = std::get_if<HotpRegistration>(&c->factor)) return profile.compatible(h->provisioning);
    return profile.compatible(FidoProfile{});
}

} // namespace fic::identity::pam::mfa_v2
