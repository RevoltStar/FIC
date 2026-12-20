#include "MfaSubjectStore.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <fcntl.h>
#include <set>
#include <sstream>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
using namespace fic::core;
using Status = StoreStatus;
using Path = std::filesystem::path;

struct Fd {
    int fd;
    explicit Fd(int value) : fd(value) {}
    ~Fd() { if (fd >= 0) ::close(fd); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};

bool privateDir(int fd) {
    struct stat s{};
    return fd >= 0 && ::fstat(fd, &s) == 0 && s.st_uid == 0 && s.st_gid == 0 &&
           (s.st_mode & 07777) == 0700;
}

// Independent open descriptions also serialize threads of the same process.
// The global file is provisioned externally. UID files persist for the lifetime
// of the private runtime directory and are never unlinked by a transaction.
struct StoreLock {
    Fd global{-1};
    Fd subject{-1};
    Status status = Status::Unavailable;

    using Clock = std::chrono::steady_clock;
    explicit StoreLock(const StorePaths& paths, std::optional<std::uint32_t> uid = std::nullopt,
                       Clock::time_point until = Clock::time_point::max()) {
        const auto deadline = std::min(until, Clock::now() + std::chrono::seconds(2));
        std::string error;
        Fd dir(openRootControlledDirectory(paths.runtime, error));
        if (!privateDir(dir.fd)) return;
        status = acquire(global, dir.fd, "store.lock", uid ? LOCK_SH : LOCK_EX, false, deadline);
        if (status != Status::Ready) return;
        if (uid) {
            status = acquire(subject, dir.fd, "store-uid-" + std::to_string(*uid) + ".lock",
                             LOCK_EX, true, deadline);
            if (status != Status::Ready) return;
        }
        status = Status::Unavailable;
        Fd data(openRootControlledDirectory(paths.records, error));
        Fd proof(openRootControlledDirectory(paths.receipts, error));
        struct stat a{}, b{};
        if (!privateDir(data.fd) || !privateDir(proof.fd) ||
            ::fstat(data.fd, &a) || ::fstat(proof.fd, &b) ||
            (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) return;
        status = Status::Ready;
    }

private:
    static bool provisionUidLock(int dir, const std::string& name) {
        Fd pending(::openat(dir, ".", O_RDWR | O_CLOEXEC | O_TMPFILE, 0600));
        if (pending.fd < 0 || ::fchown(pending.fd, 0, 0) != 0 ||
            ::fchmod(pending.fd, 0600) != 0) return false;
        // Publish the prepared inode only if no concurrent caller won first.
        // The proc fd path also works without CAP_DAC_READ_SEARCH.
        const auto source = "/proc/self/fd/" + std::to_string(pending.fd);
        return ::linkat(AT_FDCWD, source.c_str(), dir, name.c_str(), AT_SYMLINK_FOLLOW) == 0 ||
               errno == EEXIST;
    }

    static Status acquire(Fd& handle, int dir, const std::string& name, int mode, bool create,
                          Clock::time_point deadline) {
        constexpr int flags = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
        handle.fd = ::openat(dir, name.c_str(), flags);
        if (handle.fd < 0 && errno == ENOENT && create && provisionUidLock(dir, name))
            handle.fd = ::openat(dir, name.c_str(), flags);
        const auto trusted = [](const struct stat& st) {
            return S_ISREG(st.st_mode) && !st.st_uid && !st.st_gid &&
                   (st.st_mode & 07777) == 0600 && st.st_nlink == 1;
        };
        struct stat opened{}, named{};
        if (handle.fd < 0 || ::fstat(handle.fd, &opened) || !trusted(opened))
            return Status::Unavailable;
        for (;;) {
            if (Clock::now() >= deadline) return Status::Busy;
            if (::flock(handle.fd, mode | LOCK_NB) == 0) break;
            if (errno != EWOULDBLOCK && errno != EINTR) return Status::Unavailable;
            std::this_thread::sleep_until(std::min(deadline, Clock::now() + std::chrono::milliseconds(2)));
        }
        if (::fstatat(dir, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) || !trusted(named) ||
            named.st_dev != opened.st_dev || named.st_ino != opened.st_ino) return Status::Unavailable;
        return Status::Ready;
    }
};

bool decimal(std::string_view value, std::uint64_t& n) {
    if (value.empty() || (value.size() > 1 && value.front() == '0')) return false;
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, n);
    return result.ec == std::errc{} && result.ptr == end;
}

// AtomicFileWriter stages .<uid>.tmp.XXXXXX beside the published object.
// This is a namespace filter only: never read, adopt or remove a candidate.
bool temporaryEntry(const std::filesystem::directory_entry& entry, std::string_view name) {
    constexpr std::string_view marker = ".tmp.";
    const auto split = name.find(marker);
    if (split == name.npos || split < 2 || name.front() != '.' ||
        name.size() != split + marker.size() + 6) return false;
    std::uint64_t uid;
    if (!decimal(name.substr(1, split - 1), uid) || uid >= UINT32_MAX) return false;
    const auto suffix = name.substr(split + marker.size());
    if (suffix.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") !=
        suffix.npos) return false;
    return std::filesystem::is_regular_file(entry.symlink_status());
}

// Local file identity only. Neither a PAM primary proof nor an NSS lookup.
Status localIdentity(const Path& passwd, const Subject& subject, bool retiring = false, Subject* lookup = nullptr) {
    std::string error;
    Fd parent(openRootControlledDirectory(passwd.parent_path(), error));
    if (parent.fd < 0) return Status::Unavailable;
    SecureStateFileExpectation e;
    e.owner = 0;
    e.forbiddenMode = 0022;
    e.requireSingleLink = true;
    auto source = readSecureFileBounded(passwd, e, 4 * 1024 * 1024);
    if (source.status != SecureStateReadStatus::Proven) return Status::Unavailable;
    std::istringstream input(source.content);
    std::string line;
    bool found = false;
    while (std::getline(input, line)) {
        const auto first = line.find(':');
        if (first == std::string::npos || first == 0 || std::count(line.begin(), line.end(), ':') != 6 ||
            line.find('\0') != std::string::npos) return Status::Unavailable;
        const auto start = line.find(':', first + 1) + 1;
        std::uint64_t uid;
        if (!decimal(std::string_view(line).substr(start, line.find(':', start) - start), uid) ||
            uid >= UINT32_MAX) return Status::Unavailable;
        const bool sameName = line.compare(0, first, subject.name) == 0;
        if (lookup) {
            if (sameName) {
                if (found) return Status::WrongSubject;
                lookup->uid = static_cast<std::uint32_t>(uid);
                found = true;
            }
            continue;
        }
        if (sameName || uid == subject.uid) {
            // Orphan retirement must prove absence of the exact old pair.
            // A conflicting row must not hide a later exact match.
            if (retiring) {
                if (sameName && uid == subject.uid) return Status::Conflict;
                continue;
            }
            if (found || !sameName || uid != subject.uid) return Status::WrongSubject;
            found = true;
        }
    }
    return found ? Status::Ready : Status::WrongSubject;
}

// Device numbers can change after a reboot of the same filesystem.
constexpr char receiptVersion[] = "FICR1";

std::string ownershipWitness(const AtomicTargetState& state) {
    const auto hash = ContentDigest::sha256Hex(state.content);
    if (hash.empty()) return {};
    return std::to_string(state.identity.inode) + ":" + hash;
}

// A live snapshot must still distinguish devices for both paths.
std::string snapshotWitness(dev_t device, const std::string& witness) {
    return std::to_string(device) + ":" + witness;
}

bool validWitness(const std::string& line) {
    const auto split = line.find(':');
    std::uint64_t inode;
    return split != std::string::npos && decimal(line.substr(0, split), inode) &&
           ContentDigest::isCanonicalSha256Hex(line.substr(split + 1));
}

// The checksum also covers the inactive witness. It detects corruption, not
// a privileged rewrite of both files.
bool proves(const std::string& proof, const std::string& actual) {
    const auto split = proof.find('\n');
    if (split != 64 || proof.back() != '\n') return false;
    const auto body = proof.substr(split + 1);
    if (ContentDigest::sha256Hex(body) != proof.substr(0, split)) return false;
    std::istringstream lines(body);
    std::string version, first, second;
    if (!std::getline(lines, version) || version != receiptVersion) return false;
    if (!std::getline(lines, first) || !validWitness(first)) return false;
    if (!std::getline(lines, second)) return first == actual;
    return first != second && validWitness(second) && lines.peek() == EOF &&
           (first == actual || second == actual);
}

struct Pair {
    Path file, proof;
    SecureStateReadResult data, receipt;
    std::optional<Snapshot> snapshot;
    std::string ownership;

    Pair(const StorePaths& paths, std::uint32_t uid)
        : file(paths.records / std::to_string(uid)), proof(paths.receipts / std::to_string(uid)) {}

    Status load(const Subject& subject, const MfaProfile& profile, bool inspect = false) {
        SecureStateFileExpectation e;
        e.owner = e.group = e.parentOwner = e.parentGroup = 0;
        e.exactMode = 0600;
        e.exactParentMode = 0700;
        e.requireSingleLink = true;
        e.maxSize = maxRecordBytes;
        data = readSecureStateFile(file, e);
        e.maxSize = 320;
        receipt = readSecureStateFile(proof, e);
        using Read = SecureStateReadStatus;
        if (data.status == Read::Unprovable || receipt.status == Read::Unprovable) return Status::Unsafe;
        if (data.status == Read::Missing && receipt.status == Read::Missing) {
            return AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(file) &&
                   AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(proof)
                ? Status::Missing : Status::DurabilityUnknown;
        }
        if (data.status != Read::Proven || receipt.status != Read::Proven) return Status::Unowned;
        auto record = decodeRecord(data.content);
        if (!record) return Status::Corrupt;
        if (record->subject.uid != subject.uid || (!inspect && record->subject.name != subject.name))
            return Status::WrongSubject;
        ownership = ownershipWitness(data.targetState);
        const auto receiptId = ownershipWitness(receipt.targetState);
        if (ownership.empty() || receiptId.empty()) return Status::Unavailable;
        if (!proves(receipt.content, ownership)) return Status::Unowned;

        // Both temp files were fsynced before installation. Re-prove both
        // directory entries, including after a writer died between barriers.
        if (!AtomicFileWriter::ensureTargetDurableIfCurrentState(proof, receipt.targetState) ||
            !AtomicFileWriter::ensureTargetDurableIfCurrentState(file, data.targetState))
            return Status::DurabilityUnknown;
        snapshot = Snapshot{std::move(*record),
                            snapshotWitness(data.targetState.identity.device, ownership),
                            snapshotWitness(receipt.targetState.identity.device, receiptId)};
        return compatible(profile, snapshot->record.data) ? Status::Ready : Status::Incompatible;
    }

    bool matches(const Snapshot& expected) const {
        return snapshot && snapshot->objectWitness == expected.objectWitness &&
               snapshot->receiptWitness == expected.receiptWitness &&
               encodeRecord(expected.record) == data.content;
    }
};

AtomicWriteOptions options(const SecureStateReadResult& prior) {
    AtomicWriteOptions o;
    o.rejectSymlink = true;
    o.fileOwner = o.fileGroup = 0;
    o.fileMode = 0600;
    o.metadataPolicy = FileMetadataPolicy::EnforceProvided;
    if (prior.status == SecureStateReadStatus::Missing) o.createIfMissing = o.exclusiveCreate = true;
    else o.expectedTargetState = prior.targetState;
    return o;
}

using Gate = std::function<bool()>;

Status publish(const Pair& prior, const SubjectRecord& next, const Gate& gate = {}) {
    bool refused = false;
    const auto bytes = encodeRecord(next);
    if (!bytes) return Status::Invalid;
    auto write = options(prior.data);
    AtomicWriteResult receipt, object;
    write.beforePublish = [&](const AtomicTargetState& prepared, std::string& error) {
        // Never install a first receipt for a refused exclusive create.
        if (gate && !gate()) { refused = true; return false; }
        const auto fresh = ownershipWitness(prepared);
        if (fresh.empty()) return false;
        std::string body = receiptVersion;
        body += "\n";
        if (prior.snapshot) body += prior.ownership + "\n";
        body += fresh + "\n";
        const auto hash = ContentDigest::sha256Hex(body);
        const bool durable = !hash.empty() && AtomicFileWriter::writeWithResult(
            prior.proof, hash + "\n" + body, options(prior.receipt), &error, &receipt) &&
            receipt.durabilityConfirmed;
        // A two-witness receipt still proves the old object on refusal.
        if (durable && prior.snapshot && gate && !gate()) refused = true;
        return durable && !refused;
    };
    const bool ok = AtomicFileWriter::writeWithResult(prior.file, *bytes, write, nullptr, &object);
    if ((object.installed && !object.durabilityConfirmed) ||
        (receipt.installed && !receipt.durabilityConfirmed)) return Status::DurabilityUnknown;
    if (refused || object.preconditionFailed || receipt.preconditionFailed) return Status::Conflict;
    if (!ok || !object.durabilityConfirmed || !receipt.durabilityConfirmed) return Status::WriteFailed;
    return prior.snapshot ? Status::Updated : Status::Created;
}

Status reload(const StorePaths& paths, const MfaProfile& profile, const Snapshot& expected, Pair& pair) {
    const auto& subject = expected.record.subject;
    auto status = localIdentity(paths.passwd, subject);
    if (status != Status::Ready) return status;
    status = pair.load(subject, profile);
    if (status == Status::Missing) return Status::Conflict;
    if (pair.snapshot && !pair.matches(expected)) return Status::Conflict;
    return status;
}

Status replace(const Pair& pair, const SubjectData& next, const Gate& gate = {}) {
    auto record = pair.snapshot->record;
    if (record.revision == UINT64_MAX) return Status::Invalid;
    ++record.revision;
    record.data = next;
    return publish(pair, record, gate);
}

} // namespace

MfaSubjectStore::MfaSubjectStore(StorePaths paths, MfaProfile profile)
    : paths_(std::move(paths)), profile_(profile) {}

std::optional<Subject> MfaSubjectStore::resolve(const std::string& name) const {
    Subject target{0, name};
    // Verify uniqueness in both directions. Every mutation rechecks the pair.
    if (localIdentity(paths_.passwd, target, false, &target) != Status::Ready ||
        localIdentity(paths_.passwd, target) != Status::Ready) return {};
    return target;
}

StoreRead MfaSubjectStore::read(const Subject& subject) const {
    return readUntil(subject, Deadline::max());
}

StoreRead MfaSubjectStore::readUntil(const Subject& subject, Deadline until) const {
    StoreLock lock(paths_, subject.uid, until);
    if (lock.status != Status::Ready) return {lock.status, {}};
    const auto status = localIdentity(paths_.passwd, subject);
    if (status != Status::Ready) return {status, {}};
    Pair pair(paths_, subject.uid);
    const auto result = pair.load(subject, profile_);
    return {result, std::move(pair.snapshot)};
}

Status MfaSubjectStore::create(const Subject& subject, const SubjectData& data) const {
    StoreLock lock(paths_, subject.uid);
    if (lock.status != Status::Ready) return lock.status;
    auto status = localIdentity(paths_.passwd, subject);
    if (status != Status::Ready) return status;
    Pair pair(paths_, subject.uid);
    status = pair.load(subject, profile_);
    if (pair.snapshot) return Status::Conflict;
    if (status != Status::Missing) return status;
    if (!compatible(profile_, data)) return Status::Incompatible;
    std::string id(16, '\0');
    if (::getrandom(id.data(), id.size(), 0) != static_cast<ssize_t>(id.size())) return Status::Unavailable;
    return publish(pair, {subject, id, 1, data});
}

// The only mutable states here are Missing, Empty and Grant. A terminal
// grant can be retired even if the configured profile has since changed.
Status MfaSubjectStore::grantOperation(const Subject& subject, bool retire,
        const std::function<bool(const Snapshot*, SubjectData&)>& prepare,
        const Gate& admit, Snapshot* committed) const {
    StoreLock lock(paths_, subject.uid);
    if (lock.status != Status::Ready) return lock.status;
    const auto identity = localIdentity(paths_.passwd, subject);
    if (identity != Status::Ready) return identity;
    Pair pair(paths_, subject.uid);
    const auto status = pair.load(subject, profile_);
    if (status != Status::Ready && status != Status::Missing &&
        !(retire && status == Status::Incompatible && pair.snapshot &&
          std::holds_alternative<Grant>(pair.snapshot->record.data.state))) return status;
    const auto* prior = pair.snapshot ? &*pair.snapshot : nullptr;
    SubjectData next;
    if (prior) next = prior->record.data;
    const bool write = prepare(prior, next);
    if (!write) {
        if (prior && committed) *committed = *prior;
        return Status::Ready;
    }
    if ((prior && std::holds_alternative<Confirmed>(prior->record.data.state)) ||
        std::holds_alternative<Confirmed>(next.state) || !compatible(profile_, next))
        return Status::Invalid;
    SubjectRecord expected;
    if (prior) {
        expected = prior->record;
        if (expected.revision == UINT64_MAX) return Status::Invalid;
        ++expected.revision;
    } else {
        expected.subject = subject;
        expected.incarnation.resize(16);
        expected.revision = 1;
        if (::getrandom(expected.incarnation.data(), 16, 0) != 16) return Status::Unavailable;
    }
    expected.data = next;
    const auto result = publish(pair, expected, admit);
    if ((result != Status::Updated && result != Status::Created) || !committed) return result;
    Pair fresh(paths_, subject.uid);
    const auto loaded = fresh.load(subject, profile_);
    if (loaded != Status::Ready) return loaded;
    if (encodeRecord(expected) != fresh.data.content) return Status::Conflict;
    *committed = std::move(*fresh.snapshot);
    return result;
}

Status MfaSubjectStore::applyOtp(const Subject& subject, const Snapshot* expected,
                                 const std::function<bool(SubjectRecord&)>& evaluate) const {
    StoreLock lock(paths_, subject.uid);
    if (lock.status != Status::Ready) return lock.status;
    Pair pair(paths_, subject.uid);
    const auto identity = localIdentity(paths_.passwd, subject);
    if (identity != Status::Ready) return identity;
    const auto status = pair.load(subject, profile_);
    if (expected && (status == Status::Missing || (pair.snapshot && !pair.matches(*expected))))
        return Status::Conflict;
    if (status != Status::Ready) return status;
    auto& record = pair.snapshot->record;
    if (record.revision == UINT64_MAX) return Status::Invalid;
    if (expected && std::holds_alternative<Grant>(record.data.state) && !enrollmentGate_)
        return Status::Conflict;
    if (expected && enrollmentGate_ && !enrollmentGate_()) return Status::Conflict;
    if (!evaluate(record)) return Status::Ready;
    if (!compatible(profile_, record.data)) return Status::Incompatible;
    ++record.revision;
    return publish(pair, record, enrollmentGate_);
}

// No transport or prompts here. The admission check only samples local
// cancellation, deadline and the caller's current profile generation.
Status MfaSubjectStore::finishFido(const Snapshot& expected, const SubjectData* next, Deadline until,
                                   const std::function<bool()>& admit) const {
    StoreLock lock(paths_, expected.record.subject.uid, until);
    if (lock.status != Status::Ready) return lock.status;
    Pair pair(paths_, expected.record.subject.uid);
    const auto status = reload(paths_, profile_, expected, pair);
    if (status != Status::Ready) return status;
    if (!profile_.compatible(FidoProfile{}) || (next && !compatible(profile_, *next)))
        return Status::Incompatible;
    if (next && std::holds_alternative<Grant>(expected.record.data.state) && !enrollmentGate_)
        return Status::Conflict;
    if (!admit()) return Status::Conflict;
    return next ? replace(pair, *next, enrollmentGate_) : Status::Ready;
}

Status MfaSubjectStore::update(const Snapshot& expected, const SubjectData& data) const {
    StoreLock lock(paths_, expected.record.subject.uid);
    if (lock.status != Status::Ready) return lock.status;
    Pair pair(paths_, expected.record.subject.uid);
    const auto status = reload(paths_, profile_, expected, pair);
    if (status != Status::Ready) return status;
    if (!compatible(profile_, data)) return Status::Incompatible;
    if (std::holds_alternative<Confirmed>(expected.record.data.state) &&
        !std::holds_alternative<Confirmed>(data.state)) return Status::Invalid;
    return replace(pair, data);
}

Status MfaSubjectStore::withdraw(const Snapshot& expected, const Subject* survivor) const {
    StoreLock lock(paths_, survivor ? std::nullopt : std::optional{expected.record.subject.uid});
    if (lock.status != Status::Ready) return lock.status;
    Pair pair(paths_, expected.record.subject.uid);
    const auto status = reload(paths_, profile_, expected, pair);
    if (status != Status::Ready && status != Status::Incompatible) return status;
    if (survivor && std::holds_alternative<Confirmed>(expected.record.data.state)) {
        if (survivor->uid == expected.record.subject.uid) return Status::LastRegistration;
        const auto identity = localIdentity(paths_.passwd, *survivor);
        if (identity != Status::Ready) return identity;
        Pair other(paths_, survivor->uid);
        if (other.load(*survivor, profile_) != Status::Ready ||
            !std::holds_alternative<Confirmed>(other.snapshot->record.data.state))
            return Status::LastRegistration;
    }
    return replace(pair, {Empty{}, expected.record.data.otpAttempts});
}

Status MfaSubjectStore::revoke(const Snapshot& expected, const Subject& survivor) const {
    return withdraw(expected, &survivor);
}

Status MfaSubjectStore::revokeReleased(const Snapshot& expected, ProfileChangeFacts facts) const {
    if (!mayChangeProfile(facts)) return Status::Invalid;
    return withdraw(expected, nullptr);
}

std::optional<std::vector<InventoryEntry>> MfaSubjectStore::inventory() const {
    StoreLock lock(paths_);
    if (lock.status != Status::Ready) return {};
    std::set<std::uint32_t> ids;
    for (const auto& dir : {paths_.records, paths_.receipts}) {
        for (const auto& entry : std::filesystem::directory_iterator(dir)) {
            std::uint64_t id;
            const auto name = entry.path().filename().string();
            if (!decimal(name, id) || id >= UINT32_MAX) {
                if (temporaryEntry(entry, name)) continue;
                return {};
            }
            ids.insert(id);
        }
    }
    std::vector<InventoryEntry> rows;
    for (auto uid : ids) {
        Pair pair(paths_, uid);
        auto status = pair.load({uid, {}}, profile_, true);
        if (pair.snapshot) {
            const auto identity = localIdentity(paths_.passwd, pair.snapshot->record.subject);
            if (identity != Status::Ready) status = identity;
        }
        rows.push_back({uid, status, std::move(pair.snapshot),
            pair.data.status == SecureStateReadStatus::Missing,
            pair.receipt.status == SecureStateReadStatus::Missing});
    }
    return rows;
}

static Status removePair(const Pair& pair);

Status MfaSubjectStore::retireOrphan(const Snapshot& expected) const {
    StoreLock lock(paths_, expected.record.subject.uid);
    if (lock.status != Status::Ready) return lock.status;
    const auto& subject = expected.record.subject;
    Pair pair(paths_, subject.uid);
    const auto state = pair.load(subject, profile_);
    if (state != Status::Ready && state != Status::Incompatible) return state;
    if (!pair.matches(expected) || localIdentity(paths_.passwd, subject, true) != Status::WrongSubject)
        return Status::Conflict;
    return removePair(pair);
}

Status MfaSubjectStore::eraseEmpty(const Snapshot& expected) const {
    StoreLock lock(paths_, expected.record.subject.uid);
    if (lock.status != Status::Ready) return lock.status;
    Pair pair(paths_, expected.record.subject.uid);
    const auto status = reload(paths_, profile_, expected, pair);
    if (status != Status::Ready) return status;
    if (!std::holds_alternative<Empty>(expected.record.data.state)) return Status::Invalid;
    return removePair(pair);
}

static Status removePair(const Pair& pair) {
    AtomicRemoveResult removal;
    const bool ok = AtomicFileWriter::removeIfCurrentState(pair.file, pair.data.targetState, nullptr, &removal);
    if (removal.preconditionFailed) return Status::Conflict;
    if (removal.removed && !removal.durabilityConfirmed) return Status::DurabilityUnknown;
    if (!ok || !removal.removed) return Status::WriteFailed;
    AtomicRemoveResult cleanup;
    if (!AtomicFileWriter::removeIfCurrentState(pair.proof, pair.receipt.targetState, nullptr, &cleanup))
        return cleanup.removed ? Status::DurabilityUnknown : Status::ReceiptCleanupFailed;
    return cleanup.removed && cleanup.durabilityConfirmed ? Status::Removed : Status::ReceiptCleanupFailed;
}

} // namespace fic::identity::pam::mfa_v2
