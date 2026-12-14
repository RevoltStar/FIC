#include "modules/identity_access/pam/MfaSubjectStore.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/integrity/ContentDigest.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace fic::identity::pam::mfa_v2;
namespace fs = std::filesystem;
using S = StoreStatus;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #expr); \
    std::exit(1); } } while (false)

// Only linked into this test. Count regular file syncs separately from
// revalidation of directory entries.
static int failPrepare, failWrite, failSync, failRename;
extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" int __real_mkstemp(char*);
extern "C" int __real_fsync(int);
extern "C" int __real_rename(const char*, const char*);
extern "C" int __wrap_mkstemp(char* path) {
    if (failPrepare && !--failPrepare) { errno = ENOSPC; return -1; }
    return __real_mkstemp(path);
}
extern "C" ssize_t __wrap_write(int fd, const void* data, size_t size) {
    if (failWrite && !--failWrite) { errno = ENOSPC; return -1; }
    return __real_write(fd, data, size);
}
extern "C" int __wrap_fsync(int fd) {
    struct stat st{};
    if (failSync && !fstat(fd, &st) && S_ISREG(st.st_mode) && !--failSync) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}
extern "C" int __wrap_rename(const char* from, const char* to) {
    if (failRename && !--failRename) { errno = EIO; return -1; }
    return __real_rename(from, to);
}

namespace {
const Subject alice{1000, "alice"}, bob{1001, "bob"};
const auto hotp = *MfaProfile::validate(Mechanism::Hotp, HotpProfile{});
const auto fido = *MfaProfile::validate(Mechanism::Fido, FidoProfile{});
constexpr ProfileChangeFacts released{Desired::Disable, Lifecycle::Released, Journal::Usable,
                                      Owner::Absent, Owner::Absent};
SubjectData grant(unsigned left = 3) {
    return {Grant{17, {}, 9, 1700000000, 1700000600, left, std::string(32, 'v'), {1}}, {1, 2}};
}
SubjectData timeFactor(unsigned step = 1) {
    return {Confirmed{1, TotpRegistration{{}, std::string(20, 't'), step}}, {3}};
}
SubjectData counterFactor(unsigned next) {
    return {Confirmed{2, HotpRegistration{{}, std::string(20, 'h'), next}}, {4}};
}
SubjectData hardware(unsigned count) {
    FidoRegistration registration{"fic.example", {}};
    for (unsigned i = 0; i < count; ++i)
        registration.keys.push_back({i ? KeyProtocol::Fido2 : KeyProtocol::U2f,
                                     std::string(64, char(i)), std::string(64, 'k')});
    return {Confirmed{3, registration}, {}};
}

void codec() {
    SubjectRecord r{alice, std::string(16, 'i'), 1, {}};
    auto encode = [&](SubjectData data) {
        r.data = data;
        return encodeRecord(r);
    };
    for (auto data : {SubjectData{}, grant(), grant(0), timeFactor(), counterFactor(0),
                      hardware(1), hardware(2)}) {
        auto bytes = encode(data);
        CHECK(bytes && decodeRecord(*bytes));
        CHECK(encodeRecord(*decodeRecord(*bytes)) == bytes);
        for (size_t i = 0; i < bytes->size(); ++i) CHECK(!decodeRecord(bytes->substr(0, i)));
        CHECK(!decodeRecord(*bytes + *encode(grant())));
        (*bytes)[11] = 2;
        CHECK(!decodeRecord(*bytes));
    }
    auto oversized = *encode({});
    oversized.resize(maxRecordBytes + 1);
    CHECK(!decodeRecord(oversized));
    auto empty = *encode({});
    empty.back() = 9;
    CHECK(!decodeRecord(empty));
    empty[20] = 1; // impossible high byte of username length
    CHECK(!decodeRecord(empty));
    CHECK(!encode({Confirmed{0, HotpRegistration{{}, std::string(20, 'x'), 1}}, {}}));
    CHECK(!encode(hardware(0)) && !encode(hardware(3)));
    auto keys = hardware(2);
    auto& list = std::get<FidoRegistration>(std::get<Confirmed>(keys.state).factor).keys;
    list[1].id = list[0].id;
    CHECK(!encode(keys));
    list.pop_back();
    list[0].publicKey.clear();
    CHECK(!encode(keys));
    CHECK(!encode(grant(6)));
    auto g = grant();
    auto& value = std::get<Grant>(g.state);
    for (auto p : {hotp, fido, MfaProfile{}}) {
        value.profile = p;
        CHECK(compatible(p, decodeRecord(*encode(g))->data));
    }
    value.expires = value.issued - 1;
    CHECK(!encode(g));
    value.expires = value.issued + 300;
    value.attempts.resize(6);
    CHECK(!encode(g));
    value.attempts.clear();
    value.verifier.resize(31);
    CHECK(!encode(g));
    auto t = timeFactor();
    t.otpAttempts = {9, 1};
    CHECK(!encode(t));
    t.otpAttempts.assign(101, 1);
    CHECK(!encode(t));
    t.otpAttempts.clear();
    auto& factor = std::get<TotpRegistration>(std::get<Confirmed>(t.state).factor);
    factor.provisioning.digits = -1;
    CHECK(!encode(t));
    factor.provisioning = {8, Digest::Sha256, 60};
    CHECK(!encode(t));
    factor.secret.resize(32);
    CHECK(encode(t) && !compatible({}, t));
    TotpProfile profile;
    profile.window = 0;
    auto runtime = *MfaProfile::validate(Mechanism::Totp, profile);
    CHECK(compatible(runtime, timeFactor()) && !compatible(runtime, grant()));
    CHECK(!compatible(hotp, timeFactor()) && !compatible({}, hardware(1)));
    r.subject.name = "../alice";
    CHECK(!encode({}));
    r.subject = alice;
    r.revision = 0;
    CHECK(!encode({}));
}

void put(const fs::path& path, const std::string& contents) {
    std::ofstream stream(path);
    stream << contents;
    stream.close();
    CHECK(stream && chmod(path.c_str(), 0600) == 0);
}
std::string get(const fs::path& path) {
    std::ifstream stream(path);
    CHECK(stream);
    return {std::istreambuf_iterator<char>(stream), {}};
}

struct Fixture {
    fs::path dir;
    StorePaths paths;
    MfaSubjectStore store;
    fs::path file, proof, lock;

    static fs::path directory() {
        char path[] = "/root/fic-store-XXXXXX";
        CHECK(mkdtemp(path));
        return path;
    }
    Fixture() : dir(directory()), paths{dir/"data", dir/"proof", dir/"run", dir/"passwd"},
                store(paths, {}), file(paths.records/"1000"), proof(paths.receipts/"1000"),
                lock(paths.runtime/"store.lock") {
        for (auto path : {paths.records, paths.receipts, paths.runtime}) CHECK(!mkdir(path.c_str(), 0700));
        put(lock, "");
        put(paths.passwd, "alice:x:1000:1000::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\n");
    }
    ~Fixture() { fs::remove_all(dir); }
    void substitute(const fs::path& target) {
        put(dir/"new", "foreign");
        fs::rename(dir/"new", target);
    }
    Snapshot read(const Subject& subject = alice) {
        auto result = store.read(subject);
        CHECK(result.status == S::Ready && result.snapshot);
        return *result.snapshot;
    }
    void checkGrant(unsigned left) {
        auto snapshot = read();
        auto& g = std::get<Grant>(snapshot.record.data.state);
        CHECK(g.remaining == left && g.expires == 1700000600);
    }
};

void receiptIdentity() {
    Fixture f;
    CHECK(f.store.create(alice, {}) == S::Created);
    auto first = f.read();
    using fic::core::ContentDigest;
    auto checksum = [](const std::string& body) {
        return ContentDigest::sha256Hex(body) + "\n" + body;
    };
    auto witness = [](const fs::path& path, const std::string& live) {
        struct stat st{};
        CHECK(!stat(path.c_str(), &st));
        const auto persistent = std::to_string(st.st_ino) + ":" + ContentDigest::sha256Hex(get(path));
        CHECK(live == std::to_string(st.st_dev) + ":" + persistent);
        return persistent + "\n";
    };
    const auto original = get(f.proof);
    const auto old = witness(f.file, first.objectWitness);
    witness(f.proof, first.receiptWitness);
    CHECK(original == checksum("FICR1\n" + old));

    // Simulate only the device component being stale, independently on each path.
    for (auto member : {&Snapshot::objectWitness, &Snapshot::receiptWitness}) {
        auto stale = first;
        auto& identity = stale.*member;
        identity.replace(0, identity.find(':'), identity[0] == '0' ? "1" : "0");
        CHECK(f.store.update(stale, grant()) == S::Conflict);
        CHECK(f.store.eraseEmpty(stale) == S::Conflict);
    }
    // Correct checksums cannot authorize legacy, unknown or mixed formats.
    const auto legacy = first.objectWitness + "\n";
    for (const auto& body : {legacy, "FICR2\n" + old, "FICR1\n" + old + legacy,
                             "FICR1\n" + old + old, "FICR1\n" + old + "\n"}) {
        put(f.proof, checksum(body));
        CHECK(f.store.read(alice).status == S::Unowned);
        CHECK(f.store.eraseEmpty(first) == S::Unowned);
        CHECK(get(f.proof) == checksum(body));
    }
    put(f.proof, original);
    fs::rename(f.proof, f.dir/"saved");
    put(f.proof, original);
    auto current = f.read();
    CHECK(first.receiptWitness != current.receiptWitness);
    CHECK(f.store.update(first, grant()) == S::Conflict);
    CHECK(f.store.eraseEmpty(first) == S::Conflict);
    CHECK(f.store.update(current, grant()) == S::Updated);
    CHECK(get(f.proof) == checksum("FICR1\n" + old + witness(f.file, f.read().objectWitness)));
}

void transitions() {
    Fixture f;
    auto& s = f.store;
    CHECK(s.read(alice).status == S::Missing);
    CHECK(s.create(alice, hardware(1)) == S::Incompatible);
    CHECK(s.create(alice, grant()) == S::Created);
    auto first = f.read();
    auto fake = first;
    ++fake.record.revision;
    CHECK(s.update(fake, grant(2)) == S::Conflict);
    fake = first;
    fake.receiptWitness.clear();
    CHECK(s.update(fake, grant(2)) == S::Conflict);
    CHECK(s.update(first, grant(2)) == S::Updated);
    f.checkGrant(2);
    CHECK(s.update(first, grant()) == S::Conflict);
    auto before = f.read();
    CHECK(s.revoke(before, bob) == S::Updated);
    CHECK(s.update(before, timeFactor()) == S::Conflict);
    auto empty = f.read();
    CHECK(std::holds_alternative<Empty>(empty.record.data.state));
    CHECK(empty.record.data.otpAttempts == before.record.data.otpAttempts);
    CHECK(s.eraseEmpty(empty) == S::Removed);
    CHECK(s.read(alice).status == S::Missing);
    CHECK(s.create(alice, grant()) == S::Created);
    CHECK(f.read().record.incarnation != first.record.incarnation);
    CHECK(s.update(first, timeFactor()) == S::Conflict);
    CHECK(s.update(f.read(), timeFactor()) == S::Updated);
    CHECK(s.update(f.read(), timeFactor(2)) == S::Updated);
    CHECK(std::get<TotpRegistration>(std::get<Confirmed>(f.read().record.data.state).factor).lastAccepted == 2);
    CHECK(s.update(f.read(), {}) == S::Invalid);
    CHECK(s.revoke(f.read(), alice) == S::LastRegistration);
    CHECK(s.revokeReleased(f.read(), {}) == S::Invalid);
    MfaSubjectStore counter(f.paths, hotp);
    auto mismatch = counter.read(alice);
    CHECK(mismatch.status == S::Incompatible && mismatch.snapshot);
    CHECK(counter.update(*mismatch.snapshot, counterFactor(1)) == S::Incompatible);
    CHECK(counter.revokeReleased(*mismatch.snapshot, released) == S::Updated);
    for (auto profile : {hotp, fido}) {
        MfaSubjectStore other(f.paths, profile);
        const bool h = profile.compatible(HotpProvisioning{});
        for (unsigned n : {1, 2}) {
            auto data = h ? counterFactor(n) : hardware(n);
            CHECK(other.update(*other.read(alice).snapshot, data) == S::Updated);
            auto current = other.read(alice);
            CHECK(current.status == S::Ready);
            auto expected = current.snapshot->record;
            expected.data = data;
            CHECK(encodeRecord(expected) == get(f.file));
        }
        CHECK(other.revokeReleased(*other.read(alice).snapshot, released) == S::Updated);
    }
}

void trust() {
    Fixture f;
    auto& s = f.store;
    CHECK(s.create(alice, {}) == S::Created);
    auto initial = f.read();
    CHECK(s.read({1000, "other"}).status == S::WrongSubject);
    CHECK(s.read({1001, "alice"}).status == S::WrongSubject);
    auto aliased = f.paths;
    aliased.receipts = aliased.records;
    CHECK(MfaSubjectStore(aliased, {}).read(alice).status == S::Unavailable);
    auto passwd = get(f.paths.passwd);
    put(f.paths.passwd, passwd + passwd);
    CHECK(s.read(alice).status == S::WrongSubject);
    put(f.paths.passwd, passwd);
    auto denied = [&](S status) {
        CHECK(s.read(alice).status == status);
        CHECK(s.revokeReleased(initial, released) == status);
        CHECK(s.eraseEmpty(initial) == status);
        CHECK(s.create(alice, {}) == status);
    };
    auto backup = f.dir/"backup";
    for (auto path : {f.file, f.proof}) {
        const auto bytes = get(path);
        CHECK(!chmod(path.c_str(), 0644));
        denied(S::Unsafe);
        CHECK(!chmod(path.c_str(), 0600));
        CHECK(!chown(path.c_str(), 1, 1));
        denied(S::Unsafe);
        CHECK(!chown(path.c_str(), 0, 0));
        fs::create_hard_link(path, backup);
        denied(S::Unsafe);
        fs::remove(backup);
        fs::rename(path, backup);
        denied(S::Unowned);
        fs::create_symlink(backup, path);
        denied(S::Unsafe);
        CHECK(fs::is_symlink(path));
        fs::remove(path);
        CHECK(!mkfifo(path.c_str(), 0600));
        denied(S::Unsafe);
        CHECK(fs::is_fifo(path));
        fs::remove(path);
        put(path, "unknown");
        denied(path == f.file ? S::Corrupt : S::Unowned);
        CHECK(get(path) == "unknown");
        if (path == f.file) {
            put(path, bytes);
            denied(S::Unowned); // identical bytes, different inode
        }
        fs::rename(backup, path);
        CHECK(get(path) == bytes);
    }
    auto changed = initial.record;
    ++changed.revision;
    put(f.file, *encodeRecord(changed));
    denied(S::Unowned);
    put(f.file, *encodeRecord(initial.record));
    auto original = get(f.proof);
    auto damaged = original;
    damaged[0] ^= 1;
    put(f.proof, damaged);
    denied(S::Unowned);
    put(f.proof, original);
    CHECK(!chmod(f.dir.c_str(), 0777));
    denied(S::Unavailable);
    CHECK(!chmod(f.dir.c_str(), 0700));
    fs::rename(f.paths.records, backup);
    denied(S::Unavailable);
    fs::rename(backup, f.paths.records);
    fs::remove(f.lock);
    denied(S::Unavailable);
    CHECK(!fs::exists(f.lock));
    put(f.lock, "");
    AtomicFileWriter::setRemovePreunlinkHookForTests([&](const auto& path) {
        if (path == f.file) f.substitute(path);
    });
    CHECK(s.eraseEmpty(initial) == S::Conflict);
    AtomicFileWriter::setRemovePreunlinkHookForTests({});
    CHECK(get(f.file) == "foreign" && get(f.proof) == original);
}

template<class Work>
void race(int count, Work work, S loser = S::Conflict) {
    int gate[2];
    CHECK(!pipe(gate));
    std::vector<pid_t> children;
    for (int i = 0; i < count; ++i) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            close(gate[1]);
            char byte;
            CHECK(read(gate[0], &byte, 1) == 0);
            _exit(static_cast<int>(work(i)) + 10);
        }
        children.push_back(pid);
    }
    close(gate[0]);
    close(gate[1]);
    int won = 0;
    for (auto pid : children) {
        int status;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
        auto result = static_cast<S>(WEXITSTATUS(status) - 10);
        if (result == S::Created || result == S::Updated) ++won;
        else CHECK(result == loser);
    }
    CHECK(won == 1);
}

void processes() {
    Fixture f;
    auto& s = f.store;
    race(2, [&](int) { return s.create(alice, grant()); });
    auto initial = f.read();
    int lock = open(f.lock.c_str(), O_RDWR);
    CHECK(lock >= 0 && !flock(lock, LOCK_EX));
    auto pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        close(lock);
        _exit(s.update(initial, grant(2)) == S::Busy ? 0 : 1);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    close(lock);
    f.checkGrant(3);
    race(32, [&](int) { return s.update(initial, grant(2)); });
    f.checkGrant(2);
    auto two = f.read();
    CHECK(two.record.revision == 2);
    race(2, [&](int i) { return i ? s.revoke(two, bob) : s.update(two, timeFactor()); });
    if (std::holds_alternative<Empty>(f.read().record.data.state))
        CHECK(s.update(f.read(), timeFactor()) == S::Updated);
    CHECK(s.create(bob, timeFactor()) == S::Created);
    auto a = f.read(), b = f.read(bob);
    race(2, [&](int i) { return i ? s.revoke(a, bob) : s.revoke(b, alice); }, S::LastRegistration);
    CHECK(std::holds_alternative<Confirmed>(f.read().record.data.state) !=
          std::holds_alternative<Confirmed>(f.read(bob).record.data.state));
}

void publicationConflict(bool receipt) {
    Fixture f;
    CHECK(f.store.create(alice, grant()) == S::Created);
    auto before = f.read();
    auto target = receipt ? f.proof : f.file;
    AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
        if (path == target) f.substitute(path);
    });
    CHECK(f.store.update(before, grant(2)) == S::Conflict);
    AtomicFileWriter::setPreInstallHookForTests({});
    CHECK(get(target) == "foreign");
    if (receipt) CHECK(get(f.file) == encodeRecord(before.record));
    CHECK(!f.store.read(alice).snapshot);
}

void failures() {
    Fixture f;
    auto& s = f.store;
    CHECK(s.create(alice, grant()) == S::Created);
    for (auto* fault : {&failPrepare, &failWrite, &failSync, &failRename}) {
        for (int stage : {1, 2}) {
            auto before = f.read();
            *fault = stage;
            CHECK(s.update(before, grant(2)) == S::WriteFailed);
            CHECK(!*fault);
            f.checkGrant(3);
            CHECK(f.read().record.revision == before.record.revision);
        }
    }
    for (auto target : {f.proof, f.file}) {
        auto before = f.read();
        bool installed = false;
        AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
            installed = path == target;
        });
        AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto&) { return !installed; });
        CHECK(s.update(before, grant(2)) == S::DurabilityUnknown);
        auto uncertain = s.read(alice);
        CHECK(uncertain.status == S::DurabilityUnknown && !uncertain.snapshot);
        CHECK(s.update(before, grant()) == S::DurabilityUnknown);
        AtomicFileWriter::setPreInstallHookForTests({});
        AtomicFileWriter::setDirectoryFsyncHookForTests({});
        f.checkGrant(target == f.file ? 2 : 3);
        CHECK(s.update(before, grant()) == S::Conflict);
    }
    CHECK(s.update(f.read(), timeFactor()) == S::Updated);
    CHECK(std::holds_alternative<Confirmed>(f.read().record.data.state));
    CHECK(s.revokeReleased(f.read(), released) == S::Updated);
    AtomicFileWriter::setRemovePreunlinkHookForTests([&](const auto& path) {
        if (path == f.proof) f.substitute(path);
    });
    CHECK(s.eraseEmpty(f.read()) == S::ReceiptCleanupFailed);
    AtomicFileWriter::setRemovePreunlinkHookForTests({});
    CHECK(!fs::exists(f.file) && get(f.proof) == "foreign");
    CHECK(s.read(alice).status == S::Unowned);
}

enum class Cut { BeforeReceipt, ReceiptRenamed, ReceiptDurable, DataRenamed, Durable };
void interrupted(Cut cut, bool creating = false) {
    Fixture f;
    auto& s = f.store;
    if (!creating) CHECK(s.create(alice, grant()) == S::Created);
    auto before = s.read(alice);
    auto pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        auto stop = [] { kill(getpid(), SIGKILL); };
        bool publishing = false;
        AtomicFileWriter::setPreInstallHookForTests([&](const auto& path) {
            publishing = true;
            if ((path == f.proof && cut == Cut::BeforeReceipt) ||
                (path == f.file && cut == Cut::ReceiptDurable)) stop();
        });
        AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto& path) {
            if (publishing && ((path == f.proof && cut == Cut::ReceiptRenamed) ||
                               (path == f.file && cut == Cut::DataRenamed))) stop();
            return true;
        });
        if (creating) CHECK(s.create(alice, grant()) == S::Created);
        else CHECK(s.update(*before.snapshot, grant(2)) == S::Updated);
        if (cut == Cut::Durable) stop();
        _exit(1);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    if (creating) {
        CHECK(s.read(alice).status == S::Unowned && !fs::exists(f.file));
        CHECK(s.create(alice, grant()) == S::Unowned);
        return;
    }
    const bool changed = cut == Cut::DataRenamed || cut == Cut::Durable;
    f.checkGrant(changed ? 2 : 3);
    if (changed) CHECK(s.update(*before.snapshot, grant()) == S::Conflict);
    CHECK(s.update(f.read(), grant(1)) == S::Updated);
    f.checkGrant(1);
}
} // namespace

int main(int argc, char** argv) {
    codec();
    if (argc == 1) return 0;
    CHECK(argc == 2 && std::string(argv[1]) == "--storage");
    if (geteuid() != 0) return 77;
    umask(0077);
    receiptIdentity();
    transitions();
    trust();
    processes();
    publicationConflict(true);
    publicationConflict(false);
    failures();
    for (auto cut : {Cut::BeforeReceipt, Cut::ReceiptRenamed, Cut::ReceiptDurable,
                     Cut::DataRenamed, Cut::Durable}) interrupted(cut);
    interrupted(Cut::ReceiptDurable, true);
    return 0;
}
