#include "MfaFido.h"

#include <fido.h>
#include <fido/es256.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <memory>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
using R = FidoReason;
using S = StoreStatus;
using Clock = MfaFido::Clock;
using namespace std::chrono_literals;

template<auto Free>
struct Release {
    template<class T> void operator()(T* p) const { Free(&p); }
};
using Key = std::unique_ptr<es256_pk_t, Release<es256_pk_free>>;
using Attestation = std::unique_ptr<fido_cred_t, Release<fido_cred_free>>;
using Assertion = std::unique_ptr<fido_assert_t, Release<fido_assert_free>>;

R error(int rc) {
    switch (rc) {
    case FIDO_ERR_NO_CREDENTIALS:
    case FIDO_ERR_INVALID_CREDENTIAL:
    case FIDO_ERR_NOTFOUND: return R::UnknownKey;
    case FIDO_ERR_CREDENTIAL_EXCLUDED: return R::InvalidKey;
    case FIDO_ERR_PIN_REQUIRED:
    case FIDO_ERR_PIN_NOT_SET:
    case FIDO_ERR_PIN_INVALID:
    case FIDO_ERR_PIN_AUTH_INVALID:
    case FIDO_ERR_PIN_BLOCKED:
    case FIDO_ERR_PIN_AUTH_BLOCKED:
    case FIDO_ERR_UV_BLOCKED:
    case FIDO_ERR_UV_INVALID: return R::PinOrUv;
    case FIDO_ERR_UNSUPPORTED_ALGORITHM:
    case FIDO_ERR_UNSUPPORTED_OPTION:
    case FIDO_ERR_INVALID_COMMAND: return R::Unsupported;
    case FIDO_ERR_OPERATION_DENIED:
    case FIDO_ERR_NOT_ALLOWED: return R::Refused;
    case FIDO_ERR_USER_PRESENCE_REQUIRED:
    case FIDO_ERR_UP_REQUIRED: return R::MissingPresence;
    case FIDO_ERR_TIMEOUT:
    case FIDO_ERR_USER_ACTION_TIMEOUT:
    case FIDO_ERR_ACTION_TIMEOUT: return R::Timeout;
    case FIDO_ERR_KEEPALIVE_CANCEL: return R::Cancelled;
    case FIDO_ERR_RX:
    case FIDO_ERR_TX:
    case FIDO_ERR_CHANNEL_BUSY: return R::Transport;
    case FIDO_ERR_INVALID_SIG: return R::Signature;
    default: return R::Protocol;
    }
}

bool denied(R r) {
    return r == R::WrongRp || r == R::UnknownKey || r == R::Refused ||
           r == R::Signature || r == R::MissingPresence || r == R::InvalidKey;
}

struct Devices {
    static constexpr std::size_t capacity = 32;
    fido_dev_info_t* list = nullptr;
    std::size_t count = 0;

    Devices() {
        // The fallback policy in libfido2 1.15 is thread local.
        fido_init(FIDO_DISABLE_U2F_FALLBACK);
        list = fido_dev_info_new(capacity);
    }
    ~Devices() { if (list) fido_dev_info_free(&list, capacity); }
    Devices(const Devices&) = delete;
    R discover() {
        if (!list || fido_dev_info_manifest(list, capacity, &count) != FIDO_OK)
            return R::Transport;
        return count ? R::None : R::NoDevice;
    }
};

struct Device {
    fido_dev_t* dev = nullptr;
    const char* path = nullptr;
    bool opened = false;
    Device() = default;
    Device(const Device&) = delete;
    ~Device() {
        if (opened) fido_dev_close(dev);
        fido_dev_free(&dev);
    }

    R budget(Clock::time_point until) const {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - Clock::now());
        if (left <= 0ms) return R::Timeout;
        return dev && fido_dev_set_timeout(dev, static_cast<int>(left.count())) == FIDO_OK
            ? R::None : R::Transport;
    }

    R failure(int rc, Clock::time_point until) const {
        if (Clock::now() + 1ms >= until) return R::Timeout;
        if ((error(rc) == R::Transport || rc == FIDO_ERR_INTERNAL) && path && std::strncmp(path, "/dev/", 5) == 0 &&
            ::access(path, F_OK) != 0 && errno == ENOENT) return R::Disconnected;
        return rc == FIDO_ERR_INTERNAL ? R::Transport : error(rc);
    }

    R open(const Devices& devices, std::size_t i, Clock::time_point until,
           std::optional<KeyProtocol> protocol = {}) {
        if (i >= devices.count) return R::NoDevice;
        const auto* info = fido_dev_info_ptr(devices.list, i);
        path = fido_dev_info_path(info);
        if (!path || !(dev = fido_dev_new_with_info(info))) return R::Transport;
        if (auto r = budget(until); r != R::None) return r;
        int rc = fido_dev_open_with_info(dev);
        if (rc != FIDO_OK) return failure(rc, until);
        opened = true;
        if (protocol == KeyProtocol::Fido2 && !fido_dev_is_fido2(dev)) return R::Unsupported;
        if (protocol == KeyProtocol::U2f || !fido_dev_is_fido2(dev)) {
            if (fido_dev_flags(dev) & FIDO_CAP_NMSG) return R::Unsupported;
            fido_dev_force_u2f(dev);
        }
        return R::None;
    }
};

Key importKey(const Credential& c) {
    // Import can precede discovery, including in a newly started worker.
    fido_init(FIDO_DISABLE_U2F_FALLBACK);
    Key key(es256_pk_new());
    if (!key || (c.protocol != KeyProtocol::Fido2 && c.protocol != KeyProtocol::U2f) ||
        c.publicKey.size() != 64 || c.id.empty() || c.id.size() > 1023 ||
        (c.protocol == KeyProtocol::U2f && c.id.size() > 255) ||
        es256_pk_from_ptr(key.get(), c.publicKey.data(), c.publicKey.size()) != FIDO_OK)
        return {};
    return key;
}

R create(const Device& device, const std::string& rp, Clock::time_point until, Credential& out) {
    Attestation owner(fido_cred_new());
    auto* c = owner.get();
    unsigned char challenge[32], handle[32];
    if (RAND_bytes(challenge, sizeof challenge) != 1 || RAND_bytes(handle, sizeof handle) != 1)
        return R::Random;
    if (!c || fido_cred_set_type(c, COSE_ES256) ||
        fido_cred_set_clientdata_hash(c, challenge, sizeof challenge) ||
        fido_cred_set_rp(c, rp.c_str(), "FIC") ||
        fido_cred_set_user(c, handle, sizeof handle, "FIC", nullptr, nullptr) ||
        fido_cred_set_rk(c, FIDO_OPT_FALSE)) return R::Protocol;
    if (auto r = device.budget(until); r != R::None) return r;
    const int rc = fido_dev_make_cred(device.dev, c, nullptr);
    if (rc) return device.failure(rc, until);
    if (!(fido_cred_flags(c) & CTAP_AUTHDATA_USER_PRESENT)) return R::MissingPresence;
    const bool modern = fido_dev_is_fido2(device.dev);
    const auto* fmt = fido_cred_fmt(c);
    if (!fmt || std::strcmp(fmt, modern ? "packed" : "fido-u2f") ||
        fido_cred_type(c) != COSE_ES256) return R::Unsupported;
    const auto len = fido_cred_id_len(c);
    if (!len || len > (modern ? 1023u : 255u) || !fido_cred_id_ptr(c) ||
        fido_cred_pubkey_len(c) != 64 || !fido_cred_pubkey_ptr(c)) return R::InvalidKey;
    if ((modern && !fido_cred_x5c_len(c) ? fido_cred_verify_self(c) : fido_cred_verify(c)))
        return R::Signature;
    out = {modern ? KeyProtocol::Fido2 : KeyProtocol::U2f,
           {reinterpret_cast<const char*>(fido_cred_id_ptr(c)), len},
           {reinterpret_cast<const char*>(fido_cred_pubkey_ptr(c)), 64}};
    return importKey(out) ? R::None : R::InvalidKey;
}

// Only CTAP 2.0 permits omission for our singleton allow-list. libfido2
// discards the versions from open, so query them only on the exceptional path.
R omittedCredential(const Device& device, Clock::time_point until) {
    std::unique_ptr<fido_cbor_info_t, Release<fido_cbor_info_free>> info(fido_cbor_info_new());
    if (!info) return R::Transport;
    if (auto r = device.budget(until); r != R::None) return r;
    const int rc = fido_dev_get_cbor_info(device.dev, info.get());
    if (rc) return device.failure(rc, until);
    const auto versions = fido_cbor_info_versions_ptr(info.get());
    bool ctap20 = false;
    for (size_t i = 0; i < fido_cbor_info_versions_len(info.get()); ++i) {
        if (!std::strcmp(versions[i], "FIDO_2_0")) ctap20 = true;
        else if (std::strcmp(versions[i], "U2F_V2")) return R::Protocol;
    }
    return ctap20 ? R::None : R::Protocol;
}

// Exactly one id per request, including U2F (which otherwise iterates the
// entire allow-list). The device cannot select the verification key.
R assertion(const Device& device, const std::string& rp, const Credential& key,
            Clock::time_point until) {
    auto pk = importKey(key);
    if (!pk) return R::InvalidKey;
    Assertion owner(fido_assert_new());
    auto* a = owner.get();
    unsigned char challenge[32];
    if (RAND_bytes(challenge, sizeof challenge) != 1) return R::Random;
    if (!a || fido_assert_set_rp(a, rp.c_str()) ||
        fido_assert_set_clientdata_hash(a, challenge, sizeof challenge) ||
        fido_assert_set_up(a, FIDO_OPT_TRUE) ||
        fido_assert_allow_cred(a, reinterpret_cast<const unsigned char*>(key.id.data()), key.id.size()))
        return R::Protocol;
    if (auto r = device.budget(until); r != R::None) return r;
    int rc = fido_dev_get_assert(device.dev, a, nullptr);
    if (rc) return device.failure(rc, until);
    if (fido_assert_count(a) != 1) return R::Protocol;
    const auto* id = fido_assert_id_ptr(a, 0);
    const auto len = fido_assert_id_len(a, 0);
    if (!id && !len && key.protocol == KeyProtocol::Fido2) {
        if (auto r = omittedCredential(device, until); r != R::None) return r;
    } else if (!id || len != key.id.size() || std::memcmp(id, key.id.data(), len)) {
        return R::UnknownKey;
    }
    if (!(fido_assert_flags(a, 0) & CTAP_AUTHDATA_USER_PRESENT)) return R::MissingPresence;
    rc = fido_assert_verify(a, 0, COSE_ES256, pk.get());
    if (rc == FIDO_ERR_INVALID_PARAM) {
        // INVALID_PARAM also covers unexpected extensions.
        const auto* raw = fido_assert_authdata_raw_ptr(a, 0);
        unsigned char hash[SHA256_DIGEST_LENGTH];
        if (raw && fido_assert_authdata_raw_len(a, 0) >= sizeof hash &&
            SHA256(reinterpret_cast<const unsigned char*>(rp.data()), rp.size(), hash) &&
            std::memcmp(raw, hash, sizeof hash)) return R::WrongRp;
        return R::Protocol;
    }
    return rc == FIDO_OK ? R::None : R::Signature;
}

} // namespace

MfaFido::MfaFido(MfaSubjectStore store, Subject subject, std::string rp,
                 const std::atomic_uint64_t& epoch, std::chrono::milliseconds budget)
    : store_(std::move(store)), subject_(std::move(subject)), rp_(std::move(rp)),
      epoch_(epoch), initial_(epoch.load()),
      deadline_(Clock::now() + std::clamp(budget, 0ms, 30000ms)) {}

FidoReason MfaFido::check() const {
    const auto phase = phase_.load();
    if (phase == Phase::Cancelled) return R::Cancelled;
    if (phase != Phase::Active || epoch_.load() != initial_) return R::Conflict;
    if (Clock::now() >= deadline_) return R::Timeout;
    if (!store_.profile_.compatible(FidoProfile{})) return R::Incompatible;
    if (rp_.empty() || rp_.size() > 253 ||
        !std::all_of(rp_.begin(), rp_.end(), [](unsigned char c) { return c >= 33 && c <= 126; }))
        return R::WrongRp;
    return R::None;
}

Cancel::Result MfaFido::cancel() {
    auto expected = Phase::Active;
    if (phase_.compare_exchange_strong(expected, Phase::Cancelled)) return Cancelled{};
    return Unavailable{};
}

FidoReason MfaFido::preflight(std::size_t index) const {
    if (auto r = check(); r != R::None) return r;
    Devices devices;
    if (auto r = devices.discover(); r != R::None) return r;
    if (index == onlyDevice) return devices.count == 1 ? R::None : R::NoDevice;
    return index < devices.count ? R::None : R::NoDevice;
}

FidoReason MfaFido::load() {
    if (auto r = check(); r != R::None) return r;
    if (snapshot_) return R::Conflict;
    auto result = store_.readUntil(subject_, deadline_);
    status_ = result.status;
    if (auto r = check(); r != R::None) return r;
    if (status_ != S::Ready) return status_ == S::Incompatible ? R::Incompatible : R::Storage;
    if (bound_ && (bound_->objectWitness != result.snapshot->objectWitness ||
                   bound_->receiptWitness != result.snapshot->receiptWitness)) return R::Conflict;
    snapshot_ = std::move(result.snapshot);
    registration_.relyingParty = rp_;
    if (auto* confirmed = std::get_if<Confirmed>(&snapshot_->record.data.state)) {
        generation_ = confirmed->generation;
        registration_ = std::get<FidoRegistration>(confirmed->factor);
        if (registration_.relyingParty != rp_) return R::WrongRp;
    }
    return check();
}

Begin::Result MfaFido::begin(std::size_t index, std::string replaceId) {
    auto fail = [&](R r) -> Begin::Result {
        reason_ = r;
        pending_.reset();
        if (denied(r)) return Denied{};
        return Unavailable{};
    };
    if (auto r = load(); r != R::None) return fail(r);
    if (std::holds_alternative<Grant>(snapshot_->record.data.state) && !bound_)
        return fail(R::Conflict);
    for (const auto& key : registration_.keys)
        if (!importKey(key)) return fail(R::InvalidKey);
    auto& keys = registration_.keys;
    const auto slot = std::find_if(keys.begin(), keys.end(),
                                   [&](const auto& c) { return c.id == replaceId; });
    if ((!replaceId.empty() && slot == keys.end()) ||
        (replaceId.empty() && keys.size() >= FidoProfile::maxKeys) || generation_ == UINT64_MAX)
        return fail(R::InvalidKey);

    Devices devices;
    if (auto r = devices.discover(); r != R::None) return fail(r);
    Device device;
    if (index == onlyDevice) {
        if (devices.count != 1) return fail(R::NoDevice);
        index = 0;
    }
    if (auto r = device.open(devices, index, deadline_); r != R::None) return fail(r);
    if (auto r = check(); r != R::None) return fail(r);
    Credential candidate;
    const auto result = create(device, rp_, deadline_, candidate);
    if (auto r = check(); r != R::None) return fail(r);
    if (result != R::None) return fail(result);
    for (const auto& key : keys)
        if (key.id == candidate.id) return fail(R::InvalidKey);
    if (slot != keys.end()) *slot = candidate;
    else keys.push_back(candidate);
    pending_ = std::move(candidate);
    return Pending{};
}

FidoReason MfaFido::prove(const std::vector<Credential>& keys) {
    if (auto r = check(); r != R::None) return r;
    if (keys.empty()) return R::UnknownKey;
    Devices devices;
    if (auto r = devices.discover(); r != R::None) return r;
    R last = R::Unsupported;
    auto remaining = devices.count * keys.size();
    for (std::size_t i = 0; i < devices.count; ++i) {
        for (const auto& key : keys) {
            if (auto r = check(); r != R::None) return r;
            // Reserve time for other devices. Never extend the original deadline.
            const auto now = Clock::now();
            const auto until = now + (deadline_ - now) / static_cast<int>(remaining--);
            Device device;
            auto r = device.open(devices, i, until, key.protocol);
            if (auto stop = check(); stop != R::None) return stop;
            if (r == R::None) r = assertion(device, rp_, key, until);
            if (auto stop = check(); stop != R::None) return stop;
            if (r == R::None || r == R::Refused || r == R::Cancelled || r == R::Random) return r;
            if (r != R::Unsupported) last = r;
        }
    }
    return last;
}

FidoResult MfaFido::finish(R r, const SubjectData* next, const PinVerification* pin) {
    std::shared_ptr<void> lease;
    if (auto stop = check(); stop != R::None) r = stop;
    if (r == R::None && pin) {
        if (*pin) lease = (*pin)();
        if (!lease) r = R::Conflict;
    }
    if (r == R::None) {
        status_ = store_.finishFido(*snapshot_, next, deadline_, [&] {
            r = check();
            if (r != R::None) return false;
            auto expected = Phase::Active;
            if (phase_.compare_exchange_strong(expected, Phase::Finished)) return true;
            r = R::Cancelled;
            return false;
        });
        if (status_ == S::Busy && Clock::now() >= deadline_) r = R::Timeout;
        if (r == R::None && status_ != (next ? S::Updated : S::Ready))
            r = status_ == S::Conflict ? R::Conflict : R::Storage;
        if (r == R::None && epoch_.load() != initial_) r = R::Conflict;
        if (r == R::None && Clock::now() >= deadline_) r = R::Timeout;
    }
    auto expected = Phase::Active;
    phase_.compare_exchange_strong(expected, Phase::Finished);
    if (phase_.load() == Phase::Cancelled) r = R::Cancelled;
    reason_ = r;
    if (r == R::None) return {Verified{}, r, status_};
    if (denied(r)) return {Denied{}, r, status_};
    return {Unavailable{}, r, status_};
}

Confirm::Result MfaFido::confirmCandidate() {
    reason_ = pending_ ? prove({*pending_}) : R::Conflict;
    pending_.reset();
    if (reason_ == R::None) return RegistrationCandidate{};
    if (denied(reason_)) return Denied{};
    return Unavailable{};
}

FidoResult MfaFido::confirm() {
    if (!std::holds_alternative<RegistrationCandidate>(confirmCandidate()))
        return finish(reason_, nullptr);
    auto next = snapshot_->record.data;
    next.state = Confirmed{generation_ + 1, registration_};
    return finish(R::None, &next);
}

Verify::Result MfaFido::verifyCandidate(const FidoRegistration& reg) {
    reason_ = check();
    if (reason_ == R::None && reg.relyingParty != rp_) reason_ = R::WrongRp;
    if (reason_ == R::None && (reg.keys.empty() || reg.keys.size() > FidoProfile::maxKeys ||
        (reg.keys.size() == 2 && reg.keys[0].id == reg.keys[1].id))) reason_ = R::InvalidKey;
    if (reason_ == R::None) {
        for (const auto& c : reg.keys)
            if (!importKey(c)) reason_ = R::InvalidKey;
    }
    if (reason_ == R::None) reason_ = prove(reg.keys);
    if (reason_ == R::None) return VerificationCandidate{};
    if (denied(reason_)) return Denied{};
    return Unavailable{};
}

FidoResult MfaFido::verify() {
    return verify(nullptr);
}

FidoResult MfaFido::verify(const PinVerification& pin) {
    return verify(&pin);
}

FidoResult MfaFido::verify(const PinVerification* pin) {
    const auto r = load();
    if (r != R::None) return finish(r, nullptr);
    if (registration_.keys.empty()) return finish(R::UnknownKey, nullptr);
    const auto proof = verifyCandidate(registration_);
    if (!std::holds_alternative<VerificationCandidate>(proof)) return finish(reason_, nullptr);
    return finish(R::None, nullptr, pin);
}

StoreStatus MfaFido::remove(const Snapshot& snapshot, const std::string& id, const Subject* survivor) {
    if (check() != R::None || snapshot_ || snapshot.record.subject.uid != subject_.uid ||
        snapshot.record.subject.name != subject_.name) return S::Conflict;
    auto data = snapshot.record.data;
    auto* confirmed = std::get_if<Confirmed>(&data.state);
    auto* reg = confirmed ? std::get_if<FidoRegistration>(&confirmed->factor) : nullptr;
    if (!reg || reg->relyingParty != rp_) return S::Incompatible;
    auto& keys = reg->keys;
    auto it = std::find_if(keys.begin(), keys.end(), [&](const auto& key) { return key.id == id; });
    if (it == keys.end()) return S::Invalid;
    auto expected = Phase::Active;
    if (!phase_.compare_exchange_strong(expected, Phase::Finished)) return S::Conflict;
    if (keys.size() == 1) return survivor ? store_.revoke(snapshot, *survivor) : S::LastRegistration;
    if (confirmed->generation == UINT64_MAX) return S::Invalid;
    ++confirmed->generation;
    keys.erase(it);
    return store_.update(snapshot, data);
}

} // namespace fic::identity::pam::mfa_v2
