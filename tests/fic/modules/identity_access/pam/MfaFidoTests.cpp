#include "modules/identity_access/pam/MfaFido.h"
#include "MfaSubjectTestSupport.h"
#ifdef FIC_TEST_ENROLLMENT_FLOW
#include "modules/identity_access/pam/MfaEnrollmentFlow.h"
#endif

#include <fido.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <thread>

// Only the fixed assertion vector and the RNG failure test use this seam.
enum class RandomMode { Normal, Fixed, Failure };
static RandomMode randomMode{};
extern "C" int __real_RAND_bytes(unsigned char*, int);
extern "C" int __wrap_RAND_bytes(unsigned char* out, int n) {
    if (randomMode == RandomMode::Failure) return 0;
    if (randomMode == RandomMode::Normal) return __real_RAND_bytes(out, n);
    CHECK(n == 32);
    std::memset(out, 'C', 32);
    return 1;
}

namespace {
using R = FidoReason;
using namespace std::chrono_literals;
using Clock = MfaFido::Clock;
std::atomic_uint64_t epoch{1};
const std::string rp = "fic.test";

// Small CTAP2 response fixtures at libfido2's transport boundary. Never
// intercept makeCredential, getAssertion, key import or either verifier.
struct Signer {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free};

    std::string xy() const {
        unsigned char buf[65];
        size_t n = 0;
        CHECK(key && EVP_PKEY_get_octet_string_param(key.get(), "pub", buf, sizeof buf, &n));
        CHECK(n == 65 && buf[0] == 4);
        return {reinterpret_cast<char*>(buf + 1), 64};
    }

    std::string sign(const std::string& data) const {
        auto* ctx = EVP_MD_CTX_new();
        CHECK(ctx && EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key.get()));
        unsigned char sig[80];
        size_t n = sizeof sig;
        CHECK(EVP_DigestSign(ctx, sig, &n, reinterpret_cast<const unsigned char*>(data.data()), data.size()));
        EVP_MD_CTX_free(ctx);
        return {reinterpret_cast<char*>(sig), n};
    }
};

enum class Fault { None, NoUp, ExtraUv, Challenge, Signature, Rp, Id, Replay, Truncated,
                   Negotiation, Pin, Refuse, Unplug, Timeout, Algorithm, OtherKey, Legacy };
// Independently signed P-256 vector for SHA256("fic.test"), UP, zero
// signCount and 32 bytes of 0x43. Only the public point and DER are retained.
constexpr char fixedXY[] =
        "\x67\xd8\xf3\x00\xd1\x40\xce\xfe\xf6\x95\x07\x75\x6d\x37\x4c\xf2"
        "\x7a\x8c\xb1\x08\xf3\xa5\x25\xea\xa0\x54\x99\x20\xa5\xfc\xc7\xef"
        "\x4f\xbc\x4c\xec\xcc\x71\x48\x94\xdf\x5b\x44\x11\xea\x29\x1e\x2c"
        "\xa3\x44\x10\x54\xcb\x57\x0b\xf0\x5e\x8f\x3c\xa0\x28\xe8\xa5\x29";
constexpr char fixedSignature[] =
        "\x30\x45\x02\x21\x00\xc5\xa4\xce\x63\xd7\x4a\x0e\x9b\xd2\x8e\x79"
        "\xc9\xf9\xb2\x95\x79\x2d\xf3\xd8\xc5\x01\xd5\x28\x21\x63\x6b\x89"
        "\xc9\x21\x54\x14\xa5\x02\x20\x62\x26\x16\x1d\x10\x3b\xb1\xc2\x28"
        "\x6d\x5e\x7d\x61\x30\xa9\xe0\x3d\x42\x62\x51\xf9\xc4\x97\x59\x87"
        "\xb2\x4e\x92\x85\xa7\x60\x98";

enum class Descriptor { Present, Omitted, WrongType, EmptyId, InvalidId };

struct Token {
    Signer signer;
    std::string id, reply, previous, lastHash;
    Fault fault{};
    Descriptor descriptor{};
    bool supports21 = false;
    const Signer* substitute = nullptr;
    unsigned messages{};
    std::function<void()> touch;

    explicit Token(char c) : id(16, c) {}
    Credential credential() const { return {KeyProtocol::Fido2, id, signer.xy()}; }

    std::string answer(bool make, std::string hash) {
        CHECK(hash.size() == 32 && hash != lastHash);
        lastHash = hash;
        if (touch) touch();
        if (fault == Fault::Replay) return previous;
        if (fault == Fault::Pin) return "\x36";
        if (fault == Fault::Refuse) return "\x27";
        if (fault == Fault::Algorithm) return "\x26";
        if (fault == Fault::Truncated) return std::string("\0\xa3", 2);
        if (fault == Fault::Challenge) hash[0] ^= 1;
        std::string auth(32, 0);
        CHECK(SHA256(reinterpret_cast<const unsigned char*>(rp.data()), rp.size(),
                     reinterpret_cast<unsigned char*>(auth.data())));
        if (fault == Fault::Rp) auth[0] ^= 1;
        auth += char((make ? 64 : 0) | (fault == Fault::NoUp ? 0 : fault == Fault::ExtraUv ? 5 : 1));
        auth.append(4, 0); // zero signCount
        if (make) {
            auto xy = signer.xy();
            auth += std::string(17, 0) + "\x10" + id + "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20"
                  + xy.substr(0, 32) + "\x22\x58\x20" + xy.substr(32);
        }
        const auto& signingKey = !make && substitute ? *substitute : signer;
        auto sig = fault == Fault::OtherKey ? Signer{}.sign(auth + hash) : signingKey.sign(auth + hash);
        if (randomMode == RandomMode::Fixed) sig.assign(fixedSignature, sizeof fixedSignature - 1);
        if (fault == Fault::Signature) sig.back() ^= 1;
        std::string result(1, 0);
        if (make) {
            result += "\xa3\x01\x66packed\x02\x58";
            result += char(auth.size()) + auth + "\x03\xa2\x63" "alg\x26\x63sig\x58";
        } else {
            switch (descriptor) {
            case Descriptor::Present:
                result += "\xa3\x01\xa2\x62id\x50";
                result += (fault == Fault::Id ? std::string(16, '?') : id);
                result += "\x64type\x6apublic-key";
                break;
            case Descriptor::Omitted: result += "\xa2"; break;
            case Descriptor::WrongType: result += "\xa3\x01\xf6"; break;
            case Descriptor::EmptyId: result += "\xa3\x01\xa1\x62id\x40"; break;
            case Descriptor::InvalidId: result += "\xa3\x01\xa1\x62id\xf6"; break;
            }
            result += "\x02\x58\x25" + auth + "\x03\x58";
        }
        previous = result + char(sig.size()) + sig;
        return previous;
    }
};

std::vector<Token*> devices;

int tx(fido_dev_t* dev, uint8_t cmd, const unsigned char* buf, size_t n) {
    auto& t = *static_cast<Token*>(fido_dev_io_handle(dev));
    std::string request(reinterpret_cast<const char*>(buf), n);
    if (cmd == CTAP_CMD_INIT) {
        CHECK(n == 8);
        t.reply = request + std::string(8, 1) + char(t.fault == Fault::Legacy ? 0 : FIDO_CAP_CBOR);
    } else if (cmd == CTAP_CMD_MSG) {
        ++t.messages;
        return -1;
    } else if (cmd == CTAP_CMD_CBOR && buf[0] == CTAP_CBOR_GETINFO) {
        t.reply = t.fault == Fault::Negotiation ? "\x12" :
            std::string(1, 0) + "\xa2\x01" +
            (t.supports21 ? "\x82\x68" "FIDO_2_1\x68" "FIDO_2_0" : "\x81\x68" "FIDO_2_0") +
            "\x03\x50" + std::string(16, 0);
    } else {
        CHECK(cmd == CTAP_CMD_CBOR && (buf[0] == CTAP_CBOR_ASSERT || buf[0] == CTAP_CBOR_MAKECRED));
        bool make = buf[0] == CTAP_CBOR_MAKECRED;
        CHECK(request.find(rp) != std::string::npos);
        if (make) CHECK(request.find("\x62rk\xf4") != std::string::npos);
        // Key 3 is a one-element allowList, also when the subject has two keys.
        if (!make) CHECK(request.find("\x03\x81\xa2\x62id\x50") != std::string::npos);
        if (!make && request.find(t.id) == std::string::npos) {
            t.reply = "\x2e";
            return 0;
        }
        auto pos = request.find(make ? "\x01\x58\x20" : "\x02\x58\x20");
        CHECK(pos != std::string::npos);
        t.reply = t.answer(make, request.substr(pos + 3, 32));
    }
    return 0;
}

int rx(fido_dev_t* dev, uint8_t, unsigned char* buf, size_t n, int ms) {
    auto& t = *static_cast<Token*>(fido_dev_io_handle(dev));
    if (t.fault == Fault::Unplug) return -1;
    if (t.fault == Fault::Timeout) {
        CHECK(ms >= 0 && ms < 1000);
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        return -1;
    }
    CHECK(n >= t.reply.size());
    std::memcpy(buf, t.reply.data(), t.reply.size());
    return static_cast<int>(t.reply.size());
}
} // namespace

extern "C" int __wrap_fido_dev_info_manifest(fido_dev_info_t* list, size_t capacity, size_t* count) {
    const fido_dev_io_t io{
        [](const char* path) -> void* { return devices.at(std::stoul(path)); },
        [](void*) {}, nullptr, nullptr};
    const fido_dev_transport_t transport{rx, tx};
    *count = devices.size();
    CHECK(*count <= capacity);
    for (size_t i = 0; i < *count; ++i)
        CHECK(!fido_dev_info_set(list, i, std::to_string(i).c_str(), "Test", "Fixture", &io, &transport));
    return FIDO_OK;
}

namespace {
void unit() {
    Token a('a'), b('b');
    FidoRegistration reg{rp, {a.credential()}};
    auto test = [&](R expected, const MfaProfile& profile) {
        MfaFido op(MfaSubjectStore({{}, {}, {}, {}}, profile), alice, rp, epoch, 80ms);
        auto outcome = op.verifyCandidate(reg);
        if (op.reason() != expected)
            std::fprintf(stderr, "fault %d expected %d got %d\n", int(a.fault), int(expected), int(op.reason()));
        CHECK(op.reason() == expected);
        CHECK(std::holds_alternative<VerificationCandidate>(outcome) == (expected == R::None));
    };
    test(R::Incompatible, {});
    test(R::Incompatible, hotp);
    test(R::NoDevice, fido);
    devices = {&a};
    reg.keys[0].publicKey.assign(fixedXY, sizeof fixedXY - 1);
    randomMode = RandomMode::Failure;
    test(R::Random, fido);
    randomMode = RandomMode::Fixed;
    test(R::None, fido);
    randomMode = RandomMode::Normal;
    a.fault = Fault::Replay;
    test(R::Signature, fido);
    a.fault = Fault::None;
    reg.keys[0] = a.credential();
    test(R::None, fido);
    for (auto [fault, reason] : {
        std::pair{Fault::Replay, R::Signature}, {Fault::Challenge, R::Signature},
        {Fault::NoUp, R::MissingPresence}, {Fault::Signature, R::Signature},
        {Fault::OtherKey, R::Signature}, {Fault::Rp, R::WrongRp}, {Fault::Id, R::UnknownKey},
        {Fault::Truncated, R::Protocol}, {Fault::Negotiation, R::Protocol},
        {Fault::Legacy, R::Unsupported}, {Fault::Pin, R::PinOrUv}, {Fault::Refuse, R::Refused},
        {Fault::Algorithm, R::Unsupported}, {Fault::Unplug, R::Transport},
        {Fault::Timeout, R::Timeout}, {Fault::ExtraUv, R::None}}) {
        a.fault = fault;
        test(reason, fido);
    }
    a.descriptor = Descriptor::Omitted;
    for (auto [fault, reason] : {
        std::pair{Fault::None, R::None}, {Fault::Replay, R::Signature},
        {Fault::Signature, R::Signature}, {Fault::Challenge, R::Signature},
        {Fault::Rp, R::WrongRp}, {Fault::NoUp, R::MissingPresence},
        {Fault::OtherKey, R::Signature}}) {
        a.fault = fault;
        test(reason, fido);
    }
    a.fault = Fault::None;
    a.touch = [&] { a.fault = Fault::Negotiation; }; // GetInfo after the assertion fails
    test(R::Protocol, fido);
    a.touch = {};
    a.fault = Fault::None;
    a.supports21 = true;
    test(R::Protocol, fido);
    a.descriptor = Descriptor::Present;
    test(R::None, fido);
    a.supports21 = false;
    a.descriptor = Descriptor::WrongType;
    test(R::Protocol, fido);
    a.descriptor = Descriptor::InvalidId;
    test(R::Protocol, fido);
    a.descriptor = Descriptor::EmptyId;
    test(R::UnknownKey, fido);
    a.descriptor = Descriptor::Present;
    reg.keys[0].protocol = KeyProtocol::U2f;
    a.fault = Fault::Negotiation;
    test(R::Protocol, fido);
    CHECK(!a.messages);
    reg.keys[0].protocol = KeyProtocol::Fido2;
    a.fault = Fault::None;
    reg.relyingParty = "other";
    test(R::WrongRp, fido);
    reg = {rp, {a.credential(), a.credential()}};
    test(R::InvalidKey, fido);
    reg.keys[1] = b.credential();
    devices = {&b};
    test(R::None, fido);
    reg.keys.push_back(b.credential());
    test(R::InvalidKey, fido);
    reg.keys = {a.credential()};
    test(R::UnknownKey, fido);
    reg.keys[0].id.resize(1024);
    test(R::InvalidKey, fido);
    reg.keys[0] = b.credential();
    reg.keys[0].publicKey.assign(64, 0);
    test(R::InvalidKey, fido);
    reg.keys.clear();
    test(R::InvalidKey, fido);
}
} // namespace

namespace {

bool verified(FidoResult result) {
    CHECK(std::holds_alternative<Verified>(result.completion) == (result.reason == R::None));
    return result.reason == R::None;
}

struct Environment : Fixture {
    Token a{'a'}, b{'b'}, c{'c'};
    Environment() {
        store = MfaSubjectStore(paths, fido);
        CHECK(store.create(alice, {}) == S::Created);
        devices = {&a};
    }
    MfaFido op(std::chrono::milliseconds budget = 5s) {
        return MfaFido(store, alice, rp, epoch, budget);
    }
    void enroll() {
        auto first = op();
        CHECK(std::holds_alternative<Pending>(first.begin()));
        CHECK(std::holds_alternative<Empty>(read().record.data.state));
        CHECK(verified(first.confirm()));
        CHECK(!verified(first.confirm()));
        CHECK(std::get<Confirmed>(read().record.data.state).generation == 1);
    }
};

#ifdef FIC_TEST_ENROLLMENT_FLOW
void enrollmentFlow() {
    using E = EnrollmentResult;
    Environment e;
    EnrollmentAuthority a{alice,fido,Lifecycle::Applied,1,Administrator{true}};
    auto b = a;
    b.evidence = Primary{Route::LoginPassword,true,true,true};
    std::shared_mutex barrier;
    MfaEnrollmentFlow admin(e.store,{barrier,[&]{ return a; }},rp);
    MfaEnrollmentFlow user(e.store,{barrier,[&]{ return b; }},rp);
    EnrollmentToken token;
    GrantInfo info;
    CHECK(admin.issue(token) == E::Ok);
    devices.clear();
    CHECK(user.begin(token.value()) == E::Fido);
    CHECK(admin.status(info) == E::Ok && info.remaining == 3);
    devices = {&e.a};
    CHECK(!std::holds_alternative<Pending>(e.op().begin()));
    e.a.fault = Fault::Refuse;
    CHECK(user.begin(token.value()) == E::Fido);
    CHECK(admin.status(info) == E::Ok && info.remaining == 2);
    e.a.fault = Fault::None;
    CHECK(user.begin(token.value()) == E::Started);
    e.a.touch = [&] { CHECK(admin.revoke(info.id) == E::Ok); };
    CHECK(user.confirm() == E::Stale);
    CHECK(admin.status(info) == E::Missing);
    e.a.touch = {};
    CHECK(admin.issue(token,3600,1) == E::Ok);
    CHECK(user.begin(token.value()) == E::Started);
    CHECK(admin.status(info) == E::Exhausted);
    auto start = Clock::now();
    CHECK(user.confirm() == E::Verified);
    std::printf("flow CTAP2 confirmation us %ld\n",
        std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count());
    CHECK(verified(e.op().verify()) && user.begin(token.value()) == E::Registered);
    devices = {&e.b};
    CHECK(admin.administrative() == E::Started && admin.confirm() == E::Verified);
    auto saved = e.read();
    devices = {&e.c};
    CHECK(admin.administrative() == E::Fido);
    CHECK(admin.administrative(5s,0,e.a.id) == E::Started);
    e.c.fault = Fault::Signature;
    CHECK(admin.confirm() == E::Fido && saved.objectWitness == e.read().objectWitness);
    e.c.fault = Fault::None;
    CHECK(admin.administrative(5s,0,e.a.id) == E::Started && admin.confirm() == E::Verified);
    CHECK(verified(e.op().verify()));
}
#endif

void omittedCredential() {
    Environment e;
    e.a.descriptor = e.b.descriptor = Descriptor::Omitted;
    e.enroll();
    const auto before = e.read();
    CHECK(verified(e.op().verify()));
    CHECK(e.read().objectWitness == before.objectWitness);
    devices = {&e.b};
    auto wrong = e.op();
    CHECK(std::holds_alternative<Pending>(wrong.begin()));
    e.b.substitute = &e.a.signer;
    auto result = wrong.confirm();
    CHECK(!verified(result) && result.reason == R::Signature);
    CHECK(e.read().objectWitness == before.objectWitness);
    e.b.substitute = nullptr;
    auto second = e.op();
    CHECK(std::holds_alternative<Pending>(second.begin()));
    CHECK(verified(second.confirm()));
    auto pair = e.read();
    CHECK(verified(e.op().verify()));
    e.b.substitute = &e.a.signer;
    CHECK(!verified(e.op().verify()));
    devices = {&e.a};
    CHECK(verified(e.op().verify()));
    CHECK(e.read().objectWitness == pair.objectWitness && e.read().receiptWitness == pair.receiptWitness);
}

void changes() {
    Environment e;
    for (auto fault : {Fault::NoUp, Fault::Signature, Fault::Challenge, Fault::Rp,
                       Fault::Truncated, Fault::Algorithm, Fault::Pin}) {
        e.a.fault = fault;
        CHECK(!std::holds_alternative<Pending>(e.op().begin()));
        CHECK(e.read().record.revision == 1);
    }
    e.a.fault = Fault::None;
    e.enroll();
    auto before = e.read();
    CHECK(verified(e.op().verify()));
    CHECK(e.read().objectWitness == before.objectWitness && e.read().receiptWitness == before.receiptWitness);
    CHECK(!std::holds_alternative<Pending>(e.op().begin())); // duplicate
    CHECK(e.op().remove(before, e.a.id) == S::LastRegistration);
    devices = {&e.a, &e.b};
    auto add = e.op();
    CHECK(std::holds_alternative<Pending>(add.begin(1)));
    devices = {&e.a};
    CHECK(!verified(add.confirm())); // old key alone
    CHECK(e.read().objectWitness == before.objectWitness);
    devices = {&e.b};
    auto second = e.op();
    CHECK(std::holds_alternative<Pending>(second.begin()));
    CHECK(verified(second.confirm()));
    CHECK(verified(e.op().verify()));
    devices = {&e.c, &e.a};
    CHECK(verified(e.op().verify()));
    CHECK(!std::holds_alternative<Pending>(e.op().begin()));
    auto replace = e.op();
    CHECK(std::holds_alternative<Pending>(replace.begin(0, e.a.id)));
    CHECK(verified(e.op().verify()));
    CHECK(verified(replace.confirm()));
    devices = {&e.a};
    CHECK(!verified(e.op().verify()));
    devices = {&e.c};
    CHECK(verified(e.op().verify()));
    CHECK(e.op().remove(before, e.a.id, &bob) == S::Conflict);
    CHECK(e.op().remove(e.read(), e.c.id) == S::Updated);
    CHECK(!verified(e.op().verify()));
    devices = {&e.b};
    CHECK(verified(e.op().verify()));
    CHECK(std::get<Confirmed>(e.read().record.data.state).generation == 4);
    CHECK(e.op().remove(e.read(), e.b.id, &bob) == S::LastRegistration);
}

void failures(Descriptor descriptor) {
    Environment e;
    e.a.descriptor = e.b.descriptor = descriptor;
    e.enroll();
    auto original = get(e.file);
    devices = {&e.b};
    for (int test = 0; test < 6; ++test) {
        auto op = e.op();
        CHECK(std::holds_alternative<Pending>(op.begin(0, e.a.id)));
        if (test == 0) CHECK(std::holds_alternative<Cancelled>(op.cancel()));
        if (test == 1) ++epoch;
        if (test == 2) e.b.fault = Fault::Signature;
        if (test == 3) failWrite = 1;
        if (test == 4) failRename = 2;
        if (test == 5) {
            auto current = e.read();
            CHECK(e.store.update(current, current.record.data) == S::Updated);
            original = get(e.file);
        }
        auto result = op.confirm();
        CHECK(!verified(result));
        if (test == 3 || test == 4) CHECK(result.storage == S::WriteFailed);
        if (test == 5) CHECK(result.storage == S::Conflict);
        CHECK(get(e.file) == original);
        e.b.fault = Fault::None;
    }
    auto op = e.op();
    CHECK(std::holds_alternative<Pending>(op.begin()));
    bool installed = false;
    AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) { installed = path == e.file; });
    AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto&) { return !installed; });
    auto result = op.confirm();
    CHECK(!verified(result) && result.storage == S::DurabilityUnknown);
    AtomicFileWriter::setPreInstallHookForTests({});
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    CHECK(get(e.file) != original);
}

void stale(Descriptor descriptor) {
    for (int test = 0; test < 8; ++test) {
        Environment e;
        e.a.descriptor = descriptor;
        e.enroll();
        auto before = e.read();
        auto data = before.record.data;
        CHECK(e.store.create(bob, data) == S::Created);
        e.a.touch = [&] {
            // A second process must finish while the first is waiting for UP.
            auto pid = fork();
            CHECK(pid >= 0);
            if (!pid) {
                CHECK(e.store.read(bob).status == S::Ready);
                switch (test) {
                case 0: CHECK(e.store.revoke(before, bob) == S::Updated); break;
                case 1:
                    std::get<Confirmed>(data.state).factor = FidoRegistration{rp, {e.b.credential()}};
                    CHECK(e.store.update(before, data) == S::Updated);
                    break;
                case 2:
                    ++std::get<Confirmed>(data.state).generation;
                    CHECK(e.store.update(before, data) == S::Updated);
                    break;
                case 3:
                    CHECK(e.store.revoke(before, bob) == S::Updated);
                    CHECK(e.store.eraseEmpty(e.read()) == S::Removed);
                    CHECK(e.store.create(alice, data) == S::Created);
                    break;
                case 4: e.substitute(e.proof); break;
                case 5: put(e.file, "broken"); break;
                case 6: put(e.paths.passwd, "bob:x:1001:1001::/:/bin/sh\n"); break;
                case 7: e.substitute(e.file); put(e.file, *encodeRecord(before.record)); break;
                }
                _exit(0);
            }
            int status;
            CHECK(waitpid(pid, &status, 0) == pid && status == 0);
        };
        CHECK(!verified(e.op().verify()));
        if (test == 1) {
            devices = {&e.b};
            CHECK(verified(e.op().verify()));
        }
    }
}

void limits() {
    Environment e;
    e.enroll();
    int lock = open(e.lock.c_str(), O_RDWR | O_CLOEXEC);
    CHECK(lock >= 0 && !flock(lock, LOCK_EX));
    auto started = Clock::now();
    CHECK(e.op(60ms).verify().reason == R::Timeout);
    CHECK(Clock::now() - started < 1s);
    close(lock);
    auto before = Clock::now();
    e.a.fault = Fault::Timeout;
    CHECK(e.op(100ms).verify().reason == R::Timeout);
    auto elapsed = Clock::now() - before;
    CHECK(elapsed < 1s);
    std::printf("timeout us %ld\n", std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());
    e.a.fault = Fault::None;
    auto op = e.op();
    std::atomic_bool ready{false};
    e.a.touch = [&] {
        ready = true;
        std::this_thread::sleep_for(75ms);
    };
    std::thread worker([&] {
        CHECK(op.verify().reason == R::Cancelled);
    });
    while (!ready) std::this_thread::yield();
    before = Clock::now();
    CHECK(std::holds_alternative<Cancelled>(op.cancel()));
    worker.join();
    std::printf("cancel to join us %ld\n",
        std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - before).count());
    e.a.touch = [] { ++epoch; };
    CHECK(e.op().verify().reason == R::Conflict);
    e.a.touch = [] { std::this_thread::sleep_for(100ms); };
    CHECK(e.op(60ms).verify().reason == R::Timeout);
    e.a.touch = {};
    devices = {&e.b};
    auto replacement = e.op(60ms);
    CHECK(std::holds_alternative<Pending>(replacement.begin(0, e.a.id)));
    std::this_thread::sleep_for(70ms);
    CHECK(replacement.confirm().reason == R::Timeout);
    devices = {&e.a};
    CHECK(verified(e.op().verify()));
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 1) {
        unit();
        return 0;
    }
    CHECK(argc == 2 && std::string(argv[1]) == "--storage");
    if (geteuid() != 0) return 77;
#ifdef FIC_TEST_ENROLLMENT_FLOW
    enrollmentFlow();
#endif
    changes();
    omittedCredential();
    for (auto descriptor : {Descriptor::Present, Descriptor::Omitted}) {
        failures(descriptor);
        stale(descriptor);
    }
    limits();
    Environment e;
    e.enroll();
    bool touched = false;
    e.a.touch = [&] { touched = true; };
    CHECK(e.op().verify([&] {
        CHECK(touched);
        return std::shared_ptr<void>{};
    }).reason == R::Conflict);
    touched = false;
    CHECK(verified(e.op().verify([&] {
        CHECK(touched);
        return std::make_shared<int>(0);
    })));
    CHECK(e.op().verify(PinVerification{}).reason == R::Conflict);
}
