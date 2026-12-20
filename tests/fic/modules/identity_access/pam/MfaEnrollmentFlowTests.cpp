#include "modules/identity_access/pam/MfaEnrollmentGrant.h"
#include "MfaSubjectTestSupport.h"
#include <poll.h>
#include <oath.h>
#include <openssl/rand.h>
#include <thread>

using namespace std::chrono_literals;
using R = EnrollmentResult;
using Clock = std::chrono::steady_clock;
using Flow = MfaEnrollmentFlow;
static bool rngFailure;
extern "C" int __real_RAND_bytes(unsigned char*, int);
extern "C" int __wrap_RAND_bytes(unsigned char* data, int length) {
    return rngFailure ? 0 : __real_RAND_bytes(data, length);
}

static Clock::time_point locked;
static int lockFd = -1;
static bool killAtUnlock;
static long lockMicros;
extern "C" int __real_flock(int, int);
extern "C" int __wrap_flock(int fd, int op) {
    int rc = __real_flock(fd, op);
    if (!rc) { locked = Clock::now(); lockFd = fd; }
    return rc;
}

namespace {
std::int64_t seconds = 1700000000;
std::int64_t now() { return seconds; }
std::shared_mutex barrier;
constexpr Primary primary{Route::LoginPassword,true,true,true};

void unit() {
    using namespace enrollment;
    std::string token;
    auto g = std::get<Grant>(grant().state);
    CHECK(generate(token, g.id) && g.id && token.size() == 32);
    CHECK(token.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == token.npos);
    auto hash = verifier(alice, g, token);
    CHECK(hash.size() == 32 && hash != token);
    CHECK(verifier({alice.uid, "bob"}, g, token) != hash);
    CHECK(verifier({bob.uid, "alice"}, g, token) != hash);
    for (int i = 0; i < 4; ++i) {
        auto other = g;
        if (!i) ++other.id;
        if (i == 1) ++other.activation;
        if (i == 2) other.profile = hotp;
        if (i == 3) ++other.expires;
        CHECK(verifier(alice, other, token) != hash);
    }
    for (auto bad : {token+"=", token.substr(1), std::string(32,'a'), std::string(32,'0')})
        CHECK(verifier(alice,g,bad).empty());
    g.attempts.clear();
    for (int i = 0; i < 5; ++i) CHECK(charge(g, 100) == R::Ok);
    CHECK(charge(g,99) == R::Clock && charge(g,159) == R::Limited);
    CHECK(charge(g,160) == R::Ok && g.attempts.size() == 1);
    rngFailure = true;
    CHECK(!generate(token,g.id));
    rngFailure = false;
    for (int i = 0; i < 3; ++i) {
        auto start = Clock::now();
        for (int j = 0; j < 1000; ++j) {
            if (!i) { token.clear(); CHECK(generate(token,g.id)); }
            if (i == 1) CHECK(verifier(alice,g,token).size() == 32);
            if (i == 2) CHECK(charge(g,220+j*60) == R::Ok);
        }
        std::printf("generate/hash/charge %d mean ns %ld\n",i,
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-start).count()/1000);
    }
}
}

extern "C" int __real_close(int);
extern "C" int __wrap_close(int fd) {
    if (fd >= 0 && fd == lockFd) {
        if (killAtUnlock) kill(getpid(),SIGKILL);
        lockMicros = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-locked).count();
        lockFd = -1;
    }
    return __real_close(fd);
}

namespace {
std::string code(std::string_view key, std::uint64_t counter) {
    char buf[10]{};
    CHECK(!key.empty() && oath_init() == OATH_OK);
    CHECK(oath_hotp_generate(key.data(), key.size(), counter, 6, false, 0, buf) == OATH_OK);
    CHECK(oath_done() == OATH_OK);
    return buf;
}

// Isolated guest only. A dedicated serial peer holds the issued token in
// memory across boots. Neither the console nor the test disk receives it.
void guest(std::string action) {
    CHECK(geteuid() == 0 && fs::exists("/guest-fixture"));
    umask(0077);
    StorePaths paths{"/mnt/data","/mnt/proof","/run/flow","/mnt/passwd"};
    fs::create_directories(paths.runtime);
    put(paths.runtime/"store.lock","");
    const bool device = action == "dual" || action == "legacy";
    if (action == "issue" || device) {
        CHECK(fs::create_directory(paths.records) && fs::create_directory(paths.receipts));
        put(paths.passwd,"alice:x:1000:1000::/:/bin/sh\n");
        put("/mnt/activation","83");
    }
    auto profile = device ? fido : hotp;
    const auto generation = std::stoull(get("/mnt/activation"));
    EnrollmentAuthority a{alice,profile,Lifecycle::Applied,generation,Administrator{true}};
    auto b = a;
    b.evidence = primary;
    MfaSubjectStore store(paths,profile);
    Flow admin(store,{barrier,[&]{return a;}});
    Flow user(store,{barrier,[&]{return b;}},"fic.test");
    EnrollmentToken token;
    GrantInfo info;
    if (device) {
        CHECK(admin.issue(token) == R::Ok);
        CHECK(user.begin(token.value()) == R::Started);
        CHECK(admin.status(info) == R::Ok && info.remaining == 2);
        CHECK(user.confirm() == R::Verified);
        CHECK(admin.status(info) == R::Registered);
        auto data = store.read(alice).snapshot->record.data;
        auto& keys = std::get<FidoRegistration>(std::get<Confirmed>(data.state).factor).keys;
        CHECK(keys.size() == 1 && keys.front().protocol ==
            (action == "dual" ? KeyProtocol::Fido2 : KeyProtocol::U2f));
        std::atomic_uint64_t epoch{generation};
        MfaFido verify(store,alice,"fic.test",epoch);
        CHECK(std::holds_alternative<Verified>(verify.verify().completion));
        return;
    }
    int fd = open("/dev/ttyS1",O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0);
    if (action == "issue") {
        CHECK(admin.issue(token) == R::Ok && admin.status(info) == R::Ok && info.remaining == 3);
        CHECK(write(fd,token.value().data(),32) == 32);
        put("/mnt/expiry",std::to_string(info.expires));
        sync();
    }
    char input[32];
    for (int n = 0; n < 32;) {
        auto count = read(fd,input+n,32-n);
        CHECK(count > 0);
        n += count;
    }
    close(fd);
    std::string_view presented(input,32);
    if (action == "check") {
        CHECK(admin.status(info) == R::Registered && user.begin(presented) == R::Registered);
        return;
    }
    CHECK(admin.status(info) == R::Ok && info.expires == std::stoull(get("/mnt/expiry")));
    CHECK(info.remaining == (action == "issue" ? 3u : 2u));
    CHECK(user.begin(presented) == R::Started);
    CHECK(admin.status(info) == R::Ok && info.remaining == (action == "issue" ? 2u : 1u));
    CHECK(std::get<Grant>(store.read(alice).snapshot->record.data.state).attempts.size() == 3-info.remaining);
    std::printf("remaining=%u ttl=%lu expiry=%lu now=%ld\n",info.remaining,info.expires-info.issued,
                info.expires,time(nullptr));
    if (action == "confirm") {
        CHECK(user.confirm(code(user.secret(),0)) == R::Verified);
        CHECK(admin.status(info) == R::Registered);
    } else {
        CHECK(action == "issue");
        std::puts("PENDING");
        std::fflush(stdout);
        for (;;) pause();
    }
}
}

namespace {
struct Scenario : Fixture {
    EnrollmentAuthority a{alice,{},Lifecycle::Applied,42,Administrator{true}};
    EnrollmentAuthority b{alice,{},Lifecycle::Applied,42,primary};
    EnrollmentToken token;
    GrantInfo info;
    explicit Scenario(MfaProfile profile = {}) {
        seconds = 1700000000;
        store = MfaSubjectStore(paths,profile);
        a.profile = b.profile = profile;
    }
    Flow admin() { return Flow(store,{barrier,[this]{ return a; }},{},now); }
    Flow user() { return Flow(store,{barrier,[this]{ return b; }},{},now); }
    void issue(unsigned uses = 3) {
        CHECK(admin().issue(token,3600,uses) == R::Ok);
        CHECK(admin().status(info) == R::Ok && info.id && info.remaining == uses);
        CHECK(info.expires == info.issued+3600 && get(file).find(token.value()) == std::string::npos);
    }
    Grant saved() { return std::get<Grant>(read().record.data.state); }
};

void issuance() {
    Scenario f;
    auto admin = f.admin();
    for (auto ttl : {299,300,3600,86400,86401}) {
        for (auto uses : {0,1,3,5,6}) {
            auto result = admin.issue(f.token,ttl,uses);
            if (ttl < 300 || ttl > 86400 || !uses || uses > 5) {
                CHECK(result == R::Invalid && f.token.value().empty());
                continue;
            }
            CHECK(result == R::Ok && admin.status(f.info) == R::Ok);
            CHECK(f.info.remaining == unsigned(uses) && f.info.expires-f.info.issued == unsigned(ttl));
            CHECK(admin.issue(f.token) == R::Existing && f.token.value().empty());
            CHECK(admin.revoke(f.info.id) == R::Ok);
        }
    }
    seconds = INT64_MAX;
    CHECK(admin.issue(f.token) == R::Clock);
    seconds = -1;
    CHECK(admin.issue(f.token) == R::Clock);
    seconds = 600;
    rngFailure = true;
    CHECK(admin.issue(f.token) == R::Random && f.token.value().empty());
    rngFailure = false;
    CHECK(f.user().issue(f.token) == R::Unauthorized);
    CHECK(admin.issue(f.token) == R::Ok && admin.status(f.info) == R::Ok);
    CHECK(f.info.remaining == 3 && f.info.expires == 4200);
    f.a.profile = hotp;
    CHECK(admin.issue(f.token) == R::Unauthorized);
    Flow changed({f.paths,hotp},{barrier,[&]{return f.a;}},{},now);
    CHECK(changed.issue(f.token) == R::Stale);
    CHECK(changed.status(f.info) == R::Stale && !f.info.current);
    CHECK(changed.revoke(f.info.id) == R::Ok);
}

void secretExpiry() {
    for (int scenario : {0,1,2,3}) {
        Scenario f(hotp);
        f.issue();
        auto flow = f.user();
        CHECK(flow.begin(f.token.value()) == R::Started);
        const auto before = f.read();
        const auto answer = code(flow.secret(),0);
        seconds = f.info.expires-1;
        CHECK(!flow.secret().empty() && f.read().objectWitness == before.objectWitness);
        if (scenario == 1) {
            CHECK(f.admin().revoke(f.info.id) == R::Ok);
            CHECK(f.admin().issue(f.token,7200) == R::Ok && f.admin().status(f.info) == R::Ok);
        }
        if (scenario == 2) failWrite = 1;
        if (scenario == 3) {
            bool installing = false;
            AtomicFileWriter::setPreInstallHookForTests([&](const auto& path){ installing = path == f.file; });
            AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto&){ return !installing; });
            ++seconds;
            CHECK(flow.secret().empty());
            AtomicFileWriter::setDirectoryFsyncHookForTests({});
            AtomicFileWriter::setPreInstallHookForTests({});
        } else {
            seconds = std::get<Grant>(before.record.data.state).expires;
            CHECK(flow.secret().empty());
        }
        seconds = 1700000000;
        CHECK(flow.confirm(answer) == R::Closed && flow.secret().empty());
        CHECK(flow.confirm(answer) == R::Closed);
        if (!scenario) CHECK(flow.storage() == S::Updated && flow.begin(f.token.value()) == R::Missing);
        if (scenario == 1) CHECK(f.saved().id == f.info.id && f.saved().remaining == 3);
        if (scenario == 2) CHECK(flow.storage() == S::WriteFailed && f.saved().remaining == 2);
        if (scenario == 3) CHECK(flow.storage() == S::DurabilityUnknown);
        CHECK(f.user().begin(f.token.value()) != R::Busy);
    }
}

void limits() {
    Scenario f;
    f.issue();
    auto flow = f.user();
    auto token = f.token.value();
    --seconds;
    CHECK(flow.begin(token) == R::Clock);
    ++seconds;
    CHECK(flow.begin(f.saved().verifier) == R::WrongToken);
    CHECK(flow.begin("bad") == R::WrongToken);
    CHECK(flow.begin(token) == R::Started);
    CHECK(flow.cancel() == R::Cancelled && flow.secret().empty());
    CHECK(flow.begin("") == R::WrongToken && flow.begin("") == R::WrongToken);
    CHECK(f.user().begin(token) == R::Limited);
    CHECK(f.saved().remaining == 2 && f.saved().attempts.size() == 5);
    seconds += 60;
    CHECK(flow.begin(token) == R::Started);
    CHECK(flow.confirm("bad") == R::Otp && flow.confirm("") == R::Closed);
    CHECK(f.saved().remaining == 1 && f.saved().attempts.size() == 1);
    CHECK(f.read().record.data.otpAttempts.size() == 1);
    --seconds;
    CHECK(flow.begin(token) == R::Clock);
    seconds = f.info.expires-1;
    CHECK(flow.begin(token) == R::Started && f.saved().remaining == 0);
    CHECK(flow.cancel() == R::Cancelled && flow.begin(token) == R::Exhausted);
    ++seconds;
    CHECK(flow.begin(token) == R::Expired);
    --seconds;
    CHECK(flow.begin(token) == R::Missing);
    f.issue();
    seconds = f.info.expires+1;
    CHECK(f.admin().status(f.info) == R::Expired);
    CHECK(std::holds_alternative<Empty>(f.read().record.data.state));
}

template<class Op> R measure(const char* label, Op op) {
    lockMicros = 0;
    auto start = Clock::now();
    auto result = op();
    std::printf("%s us %ld last lock us %ld\n",label,
        std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count(),lockMicros);
    return result;
}

void enroll(MfaProfile profile, bool counter) {
    Scenario f(profile);
    CHECK(measure("issue",[&]{ return f.admin().issue(f.token,3600,1); }) == R::Ok);
    auto flow = f.user();
    CHECK(measure("begin",[&]{ return flow.begin(f.token.value()); }) == R::Started);
    CHECK(f.saved().remaining == 0 && f.read().record.revision == 2);
    CHECK(get(f.file).find(flow.secret()) == std::string::npos);
    CHECK(measure("busy",[&]{ return f.user().begin(f.token.value()); }) == R::Busy);
    CHECK(f.admin().administrative() == R::Busy);
    auto answer = code(flow.secret(),counter ? 1 : seconds/30);
    bool fenced = false;
    AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
        if (path == f.file) {
            std::thread writer([&] {
                fenced = !barrier.try_lock();
                if (!fenced) barrier.unlock();
            });
            writer.join();
        }
    });
    CHECK(measure("confirm",[&]{ return flow.confirm(answer); }) == R::Verified);
    AtomicFileWriter::setPreInstallHookForTests({});
    CHECK(fenced && barrier.try_lock());
    barrier.unlock();
    CHECK(flow.secret().empty() && flow.confirm(answer) == R::Closed);
    CHECK(f.read().record.revision == 3 && f.read().record.data.otpAttempts.size() == 1);
    auto saved = std::get<Confirmed>(f.read().record.data.state);
    if (counter) CHECK(std::get<HotpRegistration>(saved.factor).nextCounter == 2);
    else CHECK(std::get<TotpRegistration>(saved.factor).lastAccepted == std::uint64_t(seconds/30));
    CHECK(!std::holds_alternative<Verified>(MfaOtp(f.store,now).verify(alice,answer).completion));
    CHECK(f.user().begin(f.token.value()) == R::Registered);
    CHECK(f.admin().issue(f.token) == R::Registered);
}

void authority() {
    Scenario f;
    f.issue();
    auto token = f.token.value();
    for (auto p : {Primary{Route::Unsupported,true,true,true},Primary{Route::SshPassword,false,true,true},
                   Primary{Route::LoginPassword,true,false,true},Primary{Route::SshPublicKey,true,true,false},
                   Primary{Route::LightDmPassword,true,true,true},Primary{Route::GdmPassword,true,true,true}}) {
        f.b.evidence = p;
        CHECK(f.user().begin(token) == R::Unauthorized);
    }
    f.b.evidence = primary;
    f.b.subject = {alice.uid,"other"};
    CHECK(f.user().begin(token) == R::Storage);
    f.b.subject = alice;
    ++f.b.activation;
    CHECK(f.user().begin(token) == R::Stale);
    CHECK(f.saved().attempts.empty());
    for (int i = 0; i < 10; ++i) {
        Scenario s;
        s.issue();
        std::weak_ptr<void> publicationLease;
        Flow flow(s.store, {barrier, [&] { return s.b; }, [&] {
            auto lease = std::make_shared<int>(0);
            publicationLease = lease;
            return lease;
        }}, {}, now);
        CHECK(flow.begin(s.token.value()) == R::Started);
        auto answer = code(flow.secret(),seconds/30);
        if (!i) s.b.lifecycle = Lifecycle::Released;
        if (i == 1) s.b.profile = fido;
        if (i == 2) ++s.b.activation;
        if (i == 3) { s.b.lifecycle = Lifecycle::Released; ++s.b.activation; s.b.lifecycle = Lifecycle::Applied; }
        if (i == 4) s.b.subject = bob;
        if (i == 5) s.b.evidence = Primary{Route::SshPublicKey,true,true,true};
        if (i == 6) seconds = s.info.expires;
        if (i == 7) CHECK(s.store.update(s.read(),s.read().record.data) == S::Updated);
        if (i >= 8) AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
            if (path == s.proof) {
                CHECK(!publicationLease.expired());
                if (i == 8) ++s.b.activation;
                else seconds = s.info.expires;
            }
        });
        auto result = flow.confirm(answer);
        AtomicFileWriter::setPreInstallHookForTests({});
        CHECK(publicationLease.expired());
        if (i == 6 || i == 9) {
            CHECK(result == R::Expired && std::holds_alternative<Empty>(s.read().record.data.state));
        } else {
            CHECK(result == (i == 7 ? R::Stale : R::Unauthorized));
            CHECK(s.saved().remaining == 2);
        }
    }
}

void bootstrap() {
    Scenario f;
    f.a.lifecycle = Lifecycle::Released;
    f.a.activation = 0;
    auto admin = f.admin();
    CHECK(admin.issue(f.token) == R::Unauthorized);
    CHECK(f.user().administrative() == R::Unauthorized);
    CHECK(admin.administrative() == R::Started);
    CHECK(admin.confirm(code(admin.secret(),seconds/30)) == R::Verified);
    auto old = std::get<Confirmed>(f.read().record.data.state);
    CHECK(admin.administrative() == R::Started && admin.confirm("") == R::Otp);
    CHECK(std::get<Confirmed>(f.read().record.data.state).generation == old.generation);
    CHECK(admin.administrative() == R::Started);
    CHECK(admin.confirm(code(admin.secret(),seconds/30)) == R::Verified);
    CHECK(std::get<Confirmed>(f.read().record.data.state).generation > old.generation);
}
}

namespace {
void waitFor(pid_t pid, bool killed = false) {
    int status;
    CHECK(waitpid(pid,&status,0) == pid);
    if (killed) CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    else CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
}

void parallel() {
    Scenario f;
    f.issue();
    int ready[2], release[2];
    CHECK(!pipe(ready) && !pipe(release));
    std::vector<pid_t> workers;
    for (int i = 0; i < 32; ++i) {
        auto pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            auto flow = f.user();
            auto result = flow.begin(f.token.value());
            char win = result == R::Started;
            CHECK(win || (result == R::Busy && flow.secret().empty()));
            CHECK(write(ready[1],&win,1) == 1);
            if (win) CHECK(read(release[0],&win,1) == 1);
            _exit(0);
        }
        workers.push_back(pid);
    }
    int wins = 0;
    for (int i = 0; i < 32; ++i) {
        char win;
        CHECK(read(ready[0],&win,1) == 1);
        wins += win;
    }
    CHECK(wins == 1 && f.saved().remaining == 2 && f.saved().attempts.size() == 1);
    CHECK(write(release[1],"x",1) == 1);
    for (auto pid : workers) waitFor(pid);
    for (auto fd : {ready[0],ready[1],release[0],release[1]}) close(fd);
    auto flow = f.user();
    CHECK(flow.begin(f.token.value()) == R::Started);
    auto child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(flow.secret().empty() && flow.confirm("") == R::Unauthorized);
        CHECK(f.admin().administrative() == R::Busy);
        CHECK(f.admin().issue(f.token) == R::Existing);
        f.a.subject = f.b.subject = bob;
        f.issue();
        CHECK(f.user().begin(f.token.value()) == R::Started);
        _exit(0);
    }
    waitFor(child);
    CHECK(measure("revoke",[&]{return f.admin().revoke(f.info.id);}) == R::Ok);
    auto oldId = f.info.id;
    f.issue();
    CHECK(f.admin().revoke(oldId) == R::Stale);
    CHECK(flow.confirm(code(flow.secret(),seconds/30)) == R::Stale);
    CHECK(f.saved().remaining == 3);
    CHECK(f.admin().revoke(f.info.id) == R::Ok);
    auto pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        auto result = f.admin().issue(f.token);
        CHECK(result == R::Existing || result == R::Ok);
        _exit(result == R::Ok ? 0 : 7);
    }
    auto result = f.admin().issue(f.token);
    int status;
    CHECK(waitpid(pid,&status,0) == pid && WIFEXITED(status));
    CHECK((result == R::Existing && WEXITSTATUS(status) == 0) ||
          (result == R::Ok && WEXITSTATUS(status) == 7));
    CHECK(f.saved().remaining == 3);
}

void races() {
    {
        Scenario f;
        f.issue();
        auto pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            CHECK(f.admin().issue(f.token) == R::Existing);
            _exit(0);
        }
        CHECK(f.user().begin(f.token.value()) == R::Started);
        waitFor(pid);
        CHECK(f.saved().remaining == 2);
    }
    for (bool confirm : {false,true}) {
        Scenario f;
        f.issue();
        auto flow = f.user();
        if (confirm) CHECK(flow.begin(f.token.value()) == R::Started);
        int pipefd[2];
        CHECK(!pipe(pipefd));
        auto pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            char signal;
            CHECK(read(pipefd[0],&signal,1) == 1);
            auto result = f.admin().revoke(f.info.id);
            CHECK(result == R::Ok || (confirm && result == R::Registered));
            _exit(result == R::Ok ? 0 : 7);
        }
        CHECK(write(pipefd[1],"x",1) == 1);
        auto result = confirm ? flow.confirm(code(flow.secret(),seconds/30)) : flow.begin(f.token.value());
        int status;
        CHECK(waitpid(pid,&status,0) == pid && WIFEXITED(status));
        close(pipefd[0]);
        close(pipefd[1]);
        if (WEXITSTATUS(status)) {
            CHECK(WEXITSTATUS(status) == 7 && confirm && result == R::Verified);
            CHECK(std::holds_alternative<Confirmed>(f.read().record.data.state));
        } else {
            if (confirm) CHECK(result == R::Stale);
            else CHECK(result == R::Started || result == R::Missing);
            CHECK(std::holds_alternative<Empty>(f.read().record.data.state));
        }
    }
}

void independentEnrollment() {
    Scenario fixture;
    fixture.issue();
    EnrollmentToken bobToken;
    fixture.a.subject = bob;
    CHECK(fixture.admin().issue(bobToken) == R::Ok);
    fixture.a.subject = alice;

    int entered[2], resume[2];
    CHECK(pipe(entered) == 0 && pipe(resume) == 0);
    const auto start = [&](const Subject& subject, const EnrollmentToken& token) {
        const auto pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            fixture.b.subject = subject;
            bool first = true;
            const auto receipt = fixture.paths.receipts/std::to_string(subject.uid);
            AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
                if (!first || path != receipt) return;
                first = false;
                char marker = 'x';
                CHECK(write(entered[1], &marker, 1) == 1);
                pollfd gate{resume[0], POLLIN, 0};
                CHECK(poll(&gate, 1, 5000) == 1 && read(resume[0], &marker, 1) == 1);
            });
            auto flow = fixture.user();
            CHECK(flow.begin(token.value()) == R::Started);
            CHECK(flow.confirm(code(flow.secret(),seconds/30)) == R::Verified);
            _exit(0);
        }
        return pid;
    };
    const auto a = start(alice, fixture.token);
    const auto b = start(bob, bobToken);
    for (int i = 0; i < 2; ++i) {
        char marker;
        pollfd gate{entered[0], POLLIN, 0};
        CHECK(poll(&gate, 1, 4000) == 1 && read(entered[0], &marker, 1) == 1);
    }
    CHECK(write(resume[1], "xx", 2) == 2);
    waitFor(a);
    waitFor(b);
    for (const int fd : {entered[0], entered[1], resume[0], resume[1]}) close(fd);
    CHECK(std::holds_alternative<Confirmed>(fixture.read().record.data.state));
    CHECK(std::holds_alternative<Confirmed>(fixture.read(bob).record.data.state));
}

void locks() {
    Scenario f;
    f.issue();
    auto flow = f.user();
    auto token = f.token.value();
    auto path = f.paths.runtime/"attempt-1000.lock";
    fs::create_symlink(f.lock,path);
    CHECK(flow.begin(token) == R::Storage);
    fs::remove(path);
    fs::create_hard_link(f.lock,path);
    CHECK(flow.begin(token) == R::Storage);
    fs::remove(path);
    put(path,"");
    CHECK(!chmod(path.c_str(),0644) && flow.begin(token) == R::Storage);
    CHECK(f.saved().attempts.empty());
    CHECK(!chmod(path.c_str(),0600));
    CHECK(flow.begin(token,200ms) == R::Started);
    std::this_thread::sleep_for(210ms);
    CHECK(flow.secret().empty() && flow.confirm("") == R::Timeout);
    CHECK(flow.begin(token) == R::Started);
    f.substitute(path);
    CHECK(flow.confirm("") == R::Unauthorized && f.saved().remaining == 1);
    CHECK(flow.begin(token) == R::Started && flow.cancel() == R::Cancelled);
}

void faults() {
    Scenario lost;
    failWrite = 1;
    CHECK(lost.admin().issue(lost.token) == R::Storage && lost.token.value().empty());
    lost.issue();
    CHECK(lost.admin().revoke(lost.info.id) == R::Ok);
    bool publishing = false;
    AtomicFileWriter::setPreInstallHookForTests([&](const auto& path){ publishing = path == lost.file; });
    AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto&){ return !publishing; });
    auto admin = lost.admin();
    CHECK(admin.issue(lost.token) == R::Storage && admin.storage() == S::DurabilityUnknown);
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    AtomicFileWriter::setPreInstallHookForTests({});
    CHECK(lost.token.value().empty() && admin.status(lost.info) == R::Ok);
    CHECK(admin.issue(lost.token) == R::Existing);
    CHECK(admin.revoke(lost.info.id) == R::Ok);

    for (int phase : {0,1}) {
        for (auto* fault : {&failPrepare,&failWrite,&failSync,&failRename}) {
            for (int n : {1,2}) {
                Scenario f;
                f.issue();
                auto flow = f.user();
                if (phase) CHECK(flow.begin(f.token.value()) == R::Started);
                auto before = get(f.file);
                *fault = n;
                auto result = phase ? flow.confirm(code(flow.secret(),seconds/30)) : flow.begin(f.token.value());
                CHECK(!*fault && result == R::Storage && flow.storage() == S::WriteFailed);
                CHECK(flow.secret().empty() && get(f.file) == before && f.saved().remaining == 3u-phase);
            }
        }
        for (bool object : {false,true}) {
            Scenario f;
            f.issue();
            auto flow = f.user();
            if (phase) CHECK(flow.begin(f.token.value()) == R::Started);
            bool installed = false;
            AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
                installed = path == (object ? f.file : f.proof);
            });
            AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto&){ return !installed; });
            auto result = phase ? flow.confirm(code(flow.secret(),seconds/30)) : flow.begin(f.token.value());
            AtomicFileWriter::setDirectoryFsyncHookForTests({});
            AtomicFileWriter::setPreInstallHookForTests({});
            CHECK(result == R::Storage && flow.storage() == S::DurabilityUnknown && flow.secret().empty());
            if (phase && object) CHECK(std::holds_alternative<Confirmed>(f.read().record.data.state));
            else CHECK(f.saved().remaining == 3u-phase-object);
        }
    }
}

void crashes() {
    for (int phase = 0; phase <= 6; ++phase) {
        Scenario f;
        f.issue();
        auto pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            auto flow = f.user();
            auto die = [] { kill(getpid(),SIGKILL); };
            AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
                if ((phase == 0 && path == f.proof) || (phase == 1 && path == f.file)) die();
            });
            // The StoreLock descriptor closes after durable publication,
            // before the provider or worker receives a successful result.
            killAtUnlock = phase == 2;
            CHECK(flow.begin(f.token.value()) == R::Started);
            CHECK(phase != 2);
            CHECK(!flow.secret().empty());
            if (phase == 3) die();
            auto answer = code(flow.secret(),seconds/30);
            if (phase == 4) die();
            AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
                if (phase == 5 && path == f.proof) die();
            });
            killAtUnlock = phase == 6;
            (void)flow.confirm(answer);
            _exit(2);
        }
        waitFor(pid,true);
        auto reader = fork();
        CHECK(reader >= 0);
        if (!reader) {
            auto current = f.read();
            auto rows = f.store.inventory();
            CHECK(rows && rows->size() == 1 && rows->front().status == S::Ready);
            CHECK(rows->front().proven && rows->front().proven->objectWitness == current.objectWitness);
            if (phase == 6) CHECK(f.user().begin(f.token.value()) == R::Registered);
            else {
                CHECK(f.saved().remaining == (phase < 2 ? 3u : 2u));
                CHECK(f.saved().expires == f.info.expires);
                CHECK(f.user().begin(f.token.value()) == R::Started);
            }
            _exit(0);
        }
        waitFor(reader);
    }
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 1) { unit(); return 0; }
    if (argc == 3 && std::string(argv[1]) == "--guest") { guest(argv[2]); return 0; }
    CHECK(argc == 2 && std::string(argv[1]) == "--storage");
    if (geteuid()) return 77;
    issuance();
    secretExpiry();
    limits();
    enroll({},false);
    enroll(hotp,true);
    authority();
    bootstrap();
    parallel();
    independentEnrollment();
    races();
    locks();
    faults();
    crashes();
}
