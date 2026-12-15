#include "modules/identity_access/pam/MfaOtp.h"
#include "MfaSubjectTestSupport.h"

#include <oath.h>
#include <atomic>
#include <thread>

enum class Fault { None, Random, Init, Compute, Done, Collision };
static Fault fault;
static std::atomic<unsigned> calls{}, starts{}, stops{};

extern "C" int __real_RAND_bytes(unsigned char*, int);
extern "C" int __wrap_RAND_bytes(unsigned char* data, int length) {
    return fault == Fault::Random ? 0 : __real_RAND_bytes(data, length);
}
extern "C" int __real_oath_init();
extern "C" int __real_oath_done();
extern "C" int __wrap_oath_init() {
    if (fault == Fault::Init) return OATH_CRYPTO_ERROR;
    ++starts;
    return __real_oath_init();
}
extern "C" int __wrap_oath_done() {
    ++stops;
    int rc = __real_oath_done();
    return fault == Fault::Done ? OATH_CRYPTO_ERROR : rc;
}
extern "C" decltype(oath_totp_generate2) __real_oath_totp_generate2;
extern "C" decltype(oath_hotp_generate) __real_oath_hotp_generate;
extern "C" int __wrap_oath_totp_generate2(const char* key, size_t size, time_t now, unsigned period,
                                          time_t start, unsigned digits, int flags, char* output) {
    ++calls;
    if (fault == Fault::Compute) return OATH_CRYPTO_ERROR;
    if (fault == Fault::Collision) now = period;
    return __real_oath_totp_generate2(key, size, now, period, start, digits, flags, output);
}
extern "C" int __wrap_oath_hotp_generate(const char* key, size_t size, uint64_t step, unsigned digits,
                                         bool checksum, size_t offset, char* output) {
    ++calls;
    if (fault == Fault::Compute) return OATH_CRYPTO_ERROR;
    if (fault == Fault::Collision) step = 1;
    return __real_oath_hotp_generate(key, size, step, digits, checksum, offset, output);
}

namespace {
using R = OtpReason;
using U = std::uint64_t;
std::int64_t seconds = 60;
std::int64_t clockNow() { return seconds; }

// Published RFC fixtures, never an enrolled user's material.
const std::string key = "12345678901234567890";
const char* const codes[] = {"755224","287082","359152","969429","338314",
                             "254676","287922","162583","399871","520489"};

MfaProfile timeProfile(TotpProfile p = {}) { return MfaProfile::validate(Mechanism::Totp, p).value(); }
MfaProfile counterProfile(HotpProfile p = {}) { return MfaProfile::validate(Mechanism::Hotp, p).value(); }

SubjectData timed(U last = 0, TotpProvisioning p = {}, const std::string& secret = key) {
    return {Confirmed{1, TotpRegistration{p, secret, last}}, {}};
}
SubjectData counted(U next = 0, int digits = 6, const std::string& secret = key) {
    return {Confirmed{1, HotpRegistration{{digits}, secret, next}}, {}};
}
U position(const SubjectData& data) {
    const auto& factor = std::get<Confirmed>(data.state).factor;
    if (auto* t = std::get_if<TotpRegistration>(&factor)) return t->lastAccepted;
    return std::get<HotpRegistration>(factor).nextCounter;
}

R check(const MfaProfile& p, SubjectData& data, std::int64_t now, std::string_view answer) {
    R reason{};
    auto outcome = verifyCandidate(p, data, now, answer, reason);
    CHECK(std::holds_alternative<VerificationCandidate>(outcome) == (reason == R::None));
    return reason;
}

void vectors() {
    for (unsigned i = 0; i < 10; ++i) {
        auto data = counted(i);
        CHECK(check(hotp, data, 0, codes[i]) == R::None && position(data) == i + 1);
    }
    // RFC 6238 Appendix B. Doubling the timestamp and the period preserves
    // floor(timestamp / period). Six digits are the final six RFC digits.
    const std::int64_t timestamps[] = {59,1111111109,1111111111,1234567890,2000000000,20000000000};
    const char* const expected[][3] = {
        {"94287082","46119246","90693936"}, {"07081804","68084774","25091201"},
        {"14050471","67062674","99943326"}, {"89005924","91819424","93441116"},
        {"69279037","90698825","38618901"}, {"65353130","77737706","47863826"}
    };
    for (unsigned i = 0; i < 6; ++i) {
        unsigned j = 0;
        for (auto digest : {Digest::Sha1, Digest::Sha256, Digest::Sha512}) {
            auto secret = (key + key + key + key).substr(0, j == 0 ? 20 : j == 1 ? 32 : 64);
            for (int digits : {6, 8}) for (int period : {30, 60}) {
                TotpProfile p{{digits, digest, period}};
                auto data = timed(0, p.provisioning, secret);
                auto answer = expected[i][j] + (8 - digits);
                CHECK(check(timeProfile(p), data, timestamps[i] * (period / 30), answer) == R::None);
                CHECK(position(data) == U(timestamps[i] / 30));
            }
            ++j;
        }
    }
    auto eight = counted(1, 8);
    CHECK(check(counterProfile({{8}, 0}), eight, 0, expected[0][0]) == R::None);
}

void edges() {
    for (std::string answer : std::vector<std::string>{"","12345","1234567","12345x"," 12345",
             "+12345","１２３４５６",std::string("12\0" "456", 6)}) {
        auto data = timed();
        CHECK(check({}, data, 60, answer) == R::Format && data.otpAttempts.size() == 1);
    }
    for (int i : {1,2,3,4}) {
        auto data = timed();
        CHECK(check({}, data, 60, codes[i]) == (i == 4 ? R::Mismatch : R::None));
        if (i != 4) CHECK(position(data) == U(i));
    }
    auto strict = timeProfile({{},0});
    auto t = timed();
    CHECK(check(strict, t, 29, codes[1]) == R::Mismatch);
    CHECK(check(strict, t, 30, codes[1]) == R::None);
    CHECK(check({}, t, 30, codes[0]) == R::Replay);
    t = timed(2);
    CHECK(check({}, t, -1, codes[1]) == R::Clock && t.otpAttempts.empty());
    CHECK(check({}, t, 60, codes[1]) == R::Replay && position(t) == 2);
    calls = 0;
    CHECK(check({}, t, INT64_MAX, codes[1]) == R::Mismatch && calls == 2);
    auto h = counted();
    auto zero = counterProfile({{},0});
    CHECK(check(zero, h, 0, codes[1]) == R::Mismatch && !position(h));
    CHECK(check(hotp, h, 0, codes[4]) == R::Mismatch);
    CHECK(check(hotp, h, 0, codes[3]) == R::None && position(h) == 4);
    CHECK(check(hotp, h, 60, codes[2]) == R::Mismatch && position(h) == 4);
    CHECK(check(hotp, h, 60, codes[3]) == R::Mismatch);
    calls = 0;
    for (auto next : {UINT64_MAX, UINT64_MAX-1, UINT64_MAX-3}) {
        auto end = counted(next);
        CHECK(check(hotp, end, 60, codes[1]) == R::Overflow && end.otpAttempts.empty());
    }
    CHECK(!calls);
    char terminal[9]{};
    CHECK(!oath_init() && !oath_hotp_generate(key.data(), key.size(), UINT64_MAX-1, 6, false,
                                               OATH_HOTP_DYNAMIC_TRUNCATION, terminal) && !oath_done());
    auto last = counted(UINT64_MAX-1);
    CHECK(check(zero, last, 60, terminal) == R::None && position(last) == UINT64_MAX);
    CHECK(check(zero, last, 60, terminal) == R::Overflow);
    fault = Fault::Collision;
    calls = 0;
    t = timed(1);
    CHECK(check({}, t, 60, codes[1]) == R::Ambiguous && position(t) == 1 && calls == 3);
    h = counted();
    CHECK(check(counterProfile({{},10}), h, 60, codes[1]) == R::Ambiguous && calls == 14);
    CHECK(position(h) == 0 && h.otpAttempts.size() == 1);
    for (auto error : {Fault::Init, Fault::Compute, Fault::Done}) {
        fault = error;
        h = counted();
        CHECK(check(hotp, h, 0, codes[0]) == R::Backend && h.otpAttempts.empty());
    }
    fault = Fault::None;
    auto bad = timed(0, {}, "short");
    CHECK(check({}, bad, 60, codes[2]) == R::Incompatible);
    CHECK(check(fido, t, 60, codes[1]) == R::Incompatible);
    CHECK(check(hotp, t, 60, codes[1]) == R::Incompatible);
    auto nul = std::string(20, '\0');
    nul.back() = 'a';
    char out[9]{};
    CHECK(!oath_init() && !oath_hotp_generate(nul.data(), nul.size(), 0, 6, false,
                                               OATH_HOTP_DYNAMIC_TRUNCATION, out) && !oath_done());
    auto binary = counted(0, 6, nul);
    CHECK(check(hotp, binary, 0, out) == R::None);
}

void limits() {
    auto data = timed();
    CHECK(check({}, data, 60, codes[2]) == R::None);
    CHECK(check({}, data, 61, codes[2]) == R::Replay);
    CHECK(check({}, data, 62, codes[9]) == R::Mismatch);
    auto before = calls.load();
    CHECK(check({}, data, 119, codes[3]) == R::Limited && calls == before);
    CHECK((data.otpAttempts == std::vector<U>{60,61,62}));
    CHECK(check({}, data, 120, codes[4]) == R::None);
    CHECK(check({}, data, 119, codes[4]) == R::Clock);
    CHECK(check(timeProfile({{},0,{1,300}}), data, 359, codes[4]) == R::Limited);
    CHECK(check(timeProfile({{},0,{1,30}}), data, 360, "") == R::Format);
    CHECK((data.otpAttempts == std::vector<U>{61,62,120,360}));
    data = timed();
    auto fast = timeProfile({{},0,{10,30}});
    for (unsigned i=0; i<100; ++i) CHECK(check(fast, data, i/10*30, "") == R::Format);
    CHECK(data.otpAttempts.size() == 100);
    CHECK(check(fast, data, 299, "") == R::Limited);
    CHECK(check(fast, data, 300, "") == R::Format && data.otpAttempts.size() == 91);
    data.otpAttempts.assign(100, 50);
    CHECK(check(fast, data, 100, "") == R::Overflow && data.otpAttempts.size() == 100);
}

void lifecycle() {
    CHECK(oath_check_version("2.6.0"));
    std::vector<std::thread> threads;
    for (int i=0; i<8; ++i) threads.emplace_back(vectors);
    for (auto& t : threads) t.join();
    CHECK(starts == stops);
    const auto pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        vectors();
        _exit(starts == stops ? 0 : 1);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
}

bool verified(const OtpResult& r) {
    return std::holds_alternative<Verified>(r.completion);
}
std::string response(const OtpEnrollment& context, U at) {
    auto secret = context.secret();
    char digits[9]{};
    CHECK(!oath_init());
    CHECK(!oath_hotp_generate(secret.data(), secret.size(), at, 6, false,
                              OATH_HOTP_DYNAMIC_TRUNCATION, digits));
    CHECK(!oath_done());
    return digits;
}

void pinnedVerification() {
    Fixture fixture;
    CHECK(fixture.store.create(alice, timed()) == S::Created);
    MfaOtp otp(fixture.store, clockNow);
    seconds = 60;
    const auto before = fixture.read();
    const PinVerification refuse = [] { return std::shared_ptr<void>{}; };
    const PinVerification accept = [] { return std::make_shared<int>(0); };

    CHECK(otp.verify(before, codes[2], refuse).storage == S::Conflict);
    CHECK(otp.verify(before, codes[2], PinVerification{}).storage == S::Conflict);
    CHECK(fixture.read().record.revision == before.record.revision);
    CHECK(fixture.read().record.data.otpAttempts.empty());

    CHECK(verified(otp.verify(before, codes[2], accept)));
    CHECK(otp.verify(before, codes[2], accept).storage == S::Conflict);
    CHECK(position(fixture.read().record.data) == 2);
}

void enrollment() {
    Fixture f;
    CHECK(f.store.create(alice, {}) == S::Created);
    OtpEnrollment pending;
    for (auto digest : {Digest::Sha1, Digest::Sha256, Digest::Sha512}) {
        MfaOtp otp({f.paths, timeProfile({{6,digest,30}})}, clockNow);
        CHECK(std::holds_alternative<Pending>(otp.begin(f.read(), pending)));
        CHECK(pending.secret().size() == (digest == Digest::Sha1 ? 20u : digest == Digest::Sha256 ? 32u : 64u));
        CHECK(std::holds_alternative<Cancelled>(otp.cancel(pending)) && pending.secret().empty());
    }
    MfaOtp otp(f.store, clockNow);
    CHECK(std::holds_alternative<Unavailable>(MfaOtp({f.paths,fido}).begin(f.read(), pending)));
    fault = Fault::Random;
    CHECK(std::holds_alternative<Unavailable>(otp.begin(f.read(), pending)) && pending.secret().empty());
    fault = Fault::None;
    CHECK(f.read().record.data.otpAttempts.empty());
    CHECK(otp.verify(alice, "").reason == R::NoRegistration);
    auto permission = grant();
    permission.otpAttempts = {0,0};
    CHECK(f.store.update(f.read(), permission) == S::Updated);
    CHECK(std::holds_alternative<Denied>(otp.begin(f.read(), pending)) && pending.secret().empty());
    f.checkGrant(3);
    permission.state = Empty{};
    CHECK(f.store.update(f.read(), permission) == S::Updated);
    seconds = 60;
    CHECK(std::holds_alternative<Pending>(otp.begin(f.read(), pending)));
    CHECK(get(f.file).find(pending.secret()) == std::string::npos);
    // Avoid depending on distinct codes at adjacent positions for random keys.
    auto next = response(pending, 3);
    if (next == response(pending, 2)) next.clear();
    CHECK(!verified(otp.confirm(pending, next)));
    CHECK(std::holds_alternative<Empty>(f.read().record.data.state));
    CHECK(f.read().record.data.otpAttempts.size() == 3);
    CHECK(std::holds_alternative<Pending>(otp.begin(f.read(), pending)));
    auto answer = response(pending, 2);
    CHECK(verified(otp.confirm(pending, answer)));
    CHECK(pending.secret().empty());
    auto saved = f.read().record;
    CHECK(position(saved.data) == 2 && saved.data.otpAttempts.size() == 4);
    auto replay = otp.verify(alice, answer);
    CHECK(!verified(replay) && (replay.reason == R::Replay || replay.reason == R::Ambiguous));
    seconds = 120;
    CHECK(std::holds_alternative<Pending>(otp.begin(f.read(), pending)));
    CHECK(otp.confirm(pending, "").reason == R::Format);
    CHECK(std::get<TotpRegistration>(std::get<Confirmed>(f.read().record.data.state).factor).secret ==
          std::get<TotpRegistration>(std::get<Confirmed>(saved.data.state).factor).secret);
    CHECK(std::holds_alternative<Pending>(otp.begin(f.read(), pending)));
    CHECK(f.store.revokeReleased(f.read(),released) == S::Updated);
    CHECK(otp.confirm(pending, response(pending, 4)).storage == S::Conflict);
    CHECK(std::holds_alternative<Empty>(f.read().record.data.state));

    Fixture epoch;
    seconds = 0;
    CHECK(epoch.store.create(alice,{}) == S::Created);
    MfaOtp first({epoch.paths, timeProfile({{},0})},clockNow);
    CHECK(std::holds_alternative<Pending>(first.begin(epoch.read(),pending)));
    answer = response(pending, 0);
    CHECK(verified(first.confirm(pending,answer)));
    CHECK(position(epoch.read().record.data) == 0);
    CHECK(first.verify(alice,answer).reason == R::Replay);

    Fixture counter;
    counter.store = MfaSubjectStore(counter.paths,hotp);
    CHECK(counter.store.create(alice,{}) == S::Created);
    MfaOtp h(counter.store,clockNow);
    CHECK(std::holds_alternative<Pending>(h.begin(counter.read(),pending)));
    answer = response(pending,3);
    // A random key could have the same digits twice. Use a fresh context
    // in that case, never suppress ambiguity in the provider.
    for (int n=0; n<3; ++n) {
        if (answer == response(pending,0) || answer == response(pending,1) || answer == response(pending,2) ||
            answer == response(pending,4)) {
            CHECK(std::holds_alternative<Pending>(h.begin(counter.read(),pending)));
            answer = response(pending,3);
        }
    }
    CHECK(verified(h.confirm(pending,answer)));
    CHECK(position(counter.read().record.data) == 4);
    MfaOtp narrowed({counter.paths,counterProfile({{},0})},clockNow);
    CHECK(!verified(narrowed.verify(alice,answer)));
    CHECK(position(counter.read().record.data) == 4);
}

template<class Operation>
int workers(unsigned n, Operation operation) {
    int gate[2];
    CHECK(pipe(gate) == 0);
    std::vector<pid_t> children;
    for (unsigned i=0; i<n; ++i) {
        auto pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            close(gate[1]);
            char token;
            CHECK(read(gate[0], &token, 1) == 0);
            _exit(operation(i) ? 11 : 10);
        }
        children.push_back(pid);
    }
    close(gate[0]);
    close(gate[1]);
    int successes = 0;
    for (pid_t pid : children) {
        int status;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
        CHECK(WEXITSTATUS(status) == 10 || WEXITSTATUS(status) == 11);
        successes += WEXITSTATUS(status) == 11;
    }
    return successes;
}

void concurrent() {
    seconds = 60;
    for (bool counter : {false,true}) {
        Fixture f;
        if (counter) f.store = MfaSubjectStore(f.paths, hotp);
        CHECK(f.store.create(alice, counter ? counted() : timed()) == S::Created);
        CHECK(workers(32,[&](unsigned) {
            auto r = MfaOtp(f.store,clockNow).verify(alice,codes[counter ? 0 : 2]);
            CHECK(!std::holds_alternative<Unavailable>(r.completion));
            return verified(r);
        }) == 1);
        auto saved = f.read().record;
        CHECK(saved.revision == 4 && saved.data.otpAttempts.size() == 3);
        CHECK(position(saved.data) == (counter ? 1u : 2u));
        MfaOtp restarted(f.store,clockNow);
        CHECK(restarted.verify(alice,codes[0]).reason == R::Limited);
        CHECK(f.read().record.revision == 4);
    }
    Fixture mixed;
    mixed.store = MfaSubjectStore(mixed.paths, counterProfile({{},10,{10,60}}));
    CHECK(mixed.store.create(alice,counted()) == S::Created);
    int wins = workers(10,[&](unsigned i) {
        auto result = MfaOtp(mixed.store,clockNow).verify(alice,codes[i]);
        CHECK(verified(result) || result.reason == R::Mismatch);
        return verified(result);
    });
    auto final = mixed.read().record;
    CHECK(wins >= 1 && position(final.data) == 10 && final.data.otpAttempts.size() == 10);
    Fixture f;
    CHECK(f.store.create(alice,timed()) == S::Created);
    MfaOtp otp(f.store,clockNow);
    CHECK(workers(3,[&](unsigned i) { return verified(otp.verify(alice,codes[i ? 9 : 2])); }) == 1);
    CHECK(f.read().record.data.otpAttempts.size() == 3);
    seconds = 120;
    OtpEnrollment pending;
    CHECK(std::holds_alternative<Pending>(otp.begin(f.read(),pending)));
    CHECK(workers(2,[&](unsigned i) {
        auto r = i ? otp.confirm(pending,"") : otp.verify(alice,codes[4]);
        if (i) CHECK(r.reason == R::Format || r.storage == S::Conflict);
        return verified(r);
    }) == 1);
    auto snapshot = f.read();
    CHECK(snapshot.record.data.otpAttempts.size() == snapshot.record.revision - 1);
    seconds = 180;
    CHECK(workers(2,[&](unsigned i) {
        if (i) {
            auto s = f.store.revokeReleased(snapshot,released);
            CHECK(s == S::Updated || s == S::Conflict);
            return s == S::Updated;
        }
        return verified(otp.verify(alice,codes[6]));
    }) == 1);
    auto after = f.read().record;
    CHECK(after.revision == snapshot.record.revision + 1);
    CHECK(std::holds_alternative<Empty>(after.data.state) || position(after.data) == 6);
}

void persistentBudget() {
    seconds = 60;
    Fixture f;
    CHECK(f.store.create(alice, timed()) == S::Created);
    MfaOtp normal(f.store, clockNow);
    fault = Fault::Compute;
    CHECK(normal.verify(alice, codes[2]).reason == R::Backend);
    fault = Fault::None;
    CHECK(f.read().record.revision == 1);
    CHECK(verified(normal.verify(alice, codes[2])));
    fault = Fault::Collision;
    CHECK(normal.verify(alice, codes[1]).reason == R::Ambiguous);
    fault = Fault::None;
    CHECK(normal.verify(alice, codes[9]).reason == R::Mismatch);
    auto before = f.read();
    CHECK(position(before.record.data) == 2 && before.record.data.otpAttempts == std::vector<U>(3,60));
    MfaOtp changed({f.paths,timeProfile({{},0,{1,300}})}, clockNow);
    seconds = 59;
    CHECK(changed.verify(alice, codes[1]).reason == R::Clock);
    seconds = 120;
    CHECK(changed.verify(alice, codes[4]).reason == R::Limited);
    CHECK(f.read().objectWitness == before.objectWitness);
    MfaOtp strict({f.paths,timeProfile({{},0,{1,30}})}, clockNow);
    CHECK(verified(strict.verify(alice, codes[4])));
    CHECK(position(f.read().record.data) == 4);
    OtpEnrollment context;
    seconds = 180;
    CHECK(std::holds_alternative<Pending>(normal.begin(f.read(),context)));
    auto answer = response(context,6);
    auto original = get(f.file);
    failRename = 2;
    CHECK(normal.confirm(context,answer).storage == S::WriteFailed);
    CHECK(get(f.file) == original && position(f.read().record.data) == 4);
    CHECK(std::holds_alternative<Pending>(normal.begin(f.read(),context)));
    CHECK(verified(normal.confirm(context,response(context,6))));
    auto after = f.read().record;
    CHECK(position(after.data) == 6 && std::get<Confirmed>(after.data.state).generation > 1);
    CHECK(after.data.otpAttempts.size() == 5);
}

void failures() {
    Fixture f;
    seconds = 60;
    MfaOtp otp(f.store,clockNow);
    CHECK(f.store.create(alice,timed()) == S::Created);
    auto original = get(f.file);
    for (auto* fail : {&failPrepare,&failWrite,&failRename,&failSync}) {
        for (int n : {1,2}) {
            *fail = n;
            auto r = otp.verify(alice,codes[2]);
            CHECK(std::holds_alternative<Unavailable>(r.completion) && r.storage == S::WriteFailed);
            CHECK(!*fail && get(f.file) == original && f.read().record.data.otpAttempts.empty());
        }
    }
    for (auto target : {f.proof,f.file}) {
        bool publishing = false;
        AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) { publishing = path == target; });
        AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto&) { return !publishing; });
        auto r = otp.verify(alice,codes[2]);
        CHECK(r.storage == S::DurabilityUnknown && !verified(r));
        CHECK(otp.verify(alice,codes[2]).storage == S::DurabilityUnknown);
        AtomicFileWriter::setDirectoryFsyncHookForTests({});
        AtomicFileWriter::setPreInstallHookForTests({});
        auto restored = f.read().record.data;
        CHECK(position(restored) == (target == f.file ? 2u : 0u));
        CHECK(restored.otpAttempts.size() == (target == f.file ? 1u : 0u));
    }
    CHECK(otp.verify(alice,codes[2]).reason == R::Replay);
    AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
        if (path == f.proof) f.substitute(f.proof);
    });
    auto conflict = otp.verify(alice,codes[3]);
    AtomicFileWriter::setPreInstallHookForTests({});
    CHECK(!verified(conflict) && conflict.storage == S::Conflict);
    CHECK(otp.verify(alice,codes[3]).storage == S::Unowned);
}

enum class Cut { BeforeReceipt, BeforeData, AfterData, LostAnswer };
void interrupted(Cut cut, bool counter) {
    Fixture f;
    seconds = 60;
    if (counter) f.store = MfaSubjectStore(f.paths,hotp);
    CHECK(f.store.create(alice,counter ? counted() : timed()) == S::Created);
    auto answer = codes[counter ? 0 : 2];
    auto pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        bool publishing = false;
        auto stop = [] { kill(getpid(),SIGKILL); };
        AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
            if ((cut == Cut::BeforeReceipt && path == f.proof) ||
                (cut == Cut::BeforeData && path == f.file)) stop();
            publishing = path == f.file;
        });
        AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto&) {
            if (publishing && cut == Cut::AfterData) stop();
            return true;
        });
        CHECK(verified(MfaOtp(f.store,clockNow).verify(alice,answer)));
        if (cut == Cut::LostAnswer) stop();
        _exit(1);
    }
    int status;
    CHECK(waitpid(pid,&status,0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    bool installed = cut == Cut::AfterData || cut == Cut::LostAnswer;
    CHECK(workers(1,[&](unsigned) {
        auto saved = f.read().record.data;
        CHECK(saved.otpAttempts.size() == (installed ? 1u : 0u));
        CHECK(position(saved) == (installed ? (counter ? 1u : 2u) : 0u));
        return verified(MfaOtp(f.store,clockNow).verify(alice,answer));
    }) == (installed ? 0 : 1));
    CHECK(f.read().record.data.otpAttempts.size() == (installed ? 2u : 1u));
}
} // namespace

int main(int argc, char** argv) {
    vectors();
    edges();
    limits();
    lifecycle();
    if (argc == 1) return 0;
    CHECK(argc == 2 && std::string(argv[1]) == "--storage");
    if (geteuid() != 0) return 77;
    umask(0077);
    pinnedVerification();
    enrollment();
    concurrent();
    persistentBudget();
    failures();
    for (auto cut : {Cut::BeforeReceipt,Cut::BeforeData,Cut::AfterData,Cut::LostAnswer})
        for (bool counter : {false,true}) interrupted(cut,counter);
    return 0;
}
