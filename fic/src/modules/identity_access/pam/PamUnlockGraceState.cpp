#include "modules/identity_access/pam/PamUnlockGraceState.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/runtime/FicPathDefaults.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace fic::identity::pam {
namespace {

using ::AtomicFileWriter;
using ::AtomicRemoveResult;
using ::AtomicTargetState;
using ::AtomicWriteOptions;
using ::AtomicWriteResult;
using ::FileMetadataPolicy;
using ::fic::core::SecureStateReadStatus;

bool parseUnsigned(std::string_view value, std::uint64_t& output) {
    if (value.empty() || value.size() > 20) return false;
    if (value.size() > 1 && value.front() == '0') return false;
    std::uint64_t accumulated = 0;
    for (const char digit : value) {
        if (digit < '0' || digit > '9') return false;
        const auto number = static_cast<std::uint64_t>(digit - '0');
        if (accumulated > (std::numeric_limits<std::uint64_t>::max() - number) / 10)
            return false;
        accumulated = accumulated * 10 + number;
    }
    output = accumulated;
    return true;
}

// "key=value": a lower-case key, one separator, a bounded value.
bool splitField(std::string_view line, std::string_view& key,
                std::string_view& value) {
    const auto separator = line.find('=');
    if (separator == std::string_view::npos) return false;
    key = line.substr(0, separator);
    value = line.substr(separator + 1);
    if (key.empty() || key.size() > 32 || value.size() > 128) return false;
    return std::all_of(key.begin(), key.end(), [](char character) {
        return (character >= 'a' && character <= 'z') || character == '_';
    });
}

// Proves the store directory against the configured expectations BEFORE a lock
// file is created or a record is published.
//
// A directory whose owner/group/mode do not match the contract makes both reads
// and writes untrusted: reporting Written there would publish trust that the
// very next read refuses. `openRootControlledDirectory()` alone is not enough
// (it proves the ancestor chain, not the exact 0700 root:root contract), so the
// metadata expectations of the store are proved as well.
//
// On success, when `directoryFd` is not null, it receives an owned descriptor of
// the proved directory (or -1 when only the metadata proof ran).
bool proveStoreDirectory(const UnlockGraceStorePaths& paths, std::string& error,
                         int* directoryFd = nullptr) {
    int descriptor = -1;
    if (paths.enforceRootControlledPath) {
        descriptor =
            ::fic::core::openRootControlledDirectory(paths.directory, error);
        if (descriptor < 0) return false;
    }
    // parentOwner/parentGroup/exactParentMode of the expectation describe this
    // directory: it is the parent of every state file.
    if (!::fic::core::proveSafeParentDirectory(paths.directory,
                                               paths.expectation, error)) {
        if (descriptor >= 0) ::close(descriptor);
        return false;
    }
    if (directoryFd != nullptr) *directoryFd = descriptor;
    else if (descriptor >= 0) ::close(descriptor);
    error.clear();
    return true;
}

// Serializes every store mutation and makes the read-modify-write of one store
// atomic against parallel completions. The lock file lives inside the proved
// store directory and must itself be a 0600, single-link, root-private regular
// file. Reads are deliberately lock-free (see UnlockGraceStore).
class StoreLock {
public:
    StoreLock(const UnlockGraceStorePaths& paths, std::string& error) {
        int directory = -1;
        if (!proveStoreDirectory(paths, error, &directory)) return;
        if (directory >= 0) {
            descriptor_ = ::openat(directory, "lock",
                                   O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            created_ = descriptor_ >= 0;
            if(descriptor_ < 0 && errno == EEXIST)
                descriptor_ = ::openat(directory,"lock",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
            ::close(directory);
        } else {
            descriptor_ = ::open((paths.directory / "lock").c_str(),
                                 O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            created_ = descriptor_ >= 0;
            if(descriptor_ < 0 && errno == EEXIST)
                descriptor_ = ::open((paths.directory / "lock").c_str(),
                                     O_RDWR|O_NOFOLLOW|O_CLOEXEC);
        }
        if (descriptor_ < 0) {
            error = std::string("unlock grace store lock is unavailable: ") +
                    std::strerror(errno);
            return;
        }
        struct stat info {};
        const uid_t owner = paths.expectation.owner.value_or(::geteuid());
        const gid_t group = paths.expectation.group.value_or(::getegid());
        if (created_ && (::fchown(descriptor_,owner,group)!=0 ||
                         ::fchmod(descriptor_,0600)!=0)) {
            ::close(descriptor_);descriptor_=-1;
            error="cannot set newly created grace lock metadata";
            return;
        }
        if (::fstat(descriptor_, &info) != 0 || !S_ISREG(info.st_mode) ||
            info.st_uid != owner || info.st_gid != group ||
            info.st_nlink != 1 || (info.st_mode & 07777) != 0600) {
            ::close(descriptor_);
            descriptor_ = -1;
            error = "unlock grace store lock metadata is untrusted";
            return;
        }
        while (::flock(descriptor_, LOCK_EX) != 0) {
            if (errno == EINTR) continue;
            error = std::string("unlock grace store lock failed: ") +
                    std::strerror(errno);
            ::close(descriptor_);
            descriptor_ = -1;
            return;
        }
        error.clear();
    }

    ~StoreLock() {
        if (descriptor_ >= 0) {
            ::flock(descriptor_, LOCK_UN);
            ::close(descriptor_);
        }
    }

    StoreLock(const StoreLock&) = delete;
    StoreLock& operator=(const StoreLock&) = delete;

    explicit operator bool() const { return descriptor_ >= 0; }

private:
    bool created_ = false;
    int descriptor_ = -1;
};

} // namespace

UnlockGraceStorePaths UnlockGraceStorePaths::production() {
    UnlockGraceStorePaths paths;
    paths.directory = ::fic::core::path_defaults::MFA_GRACE_RUNTIME_DIR;
    paths.expectation.owner = 0;
    paths.expectation.group = 0;
    paths.expectation.exactMode = 0600;
    paths.expectation.forbiddenMode = 0022;
    paths.expectation.maxSize = unlockGraceStateMaxBytes;
    paths.expectation.requireSingleLink = true;
    paths.expectation.parentOwner = 0;
    paths.expectation.parentGroup = 0;
    paths.expectation.exactParentMode = 0700;
    paths.enforceRootControlledPath = true;
    return paths;
}

bool validUnlockGraceRecord(const UnlockGraceRecord& record, std::string& error) {
    if (!validUnlockSessionIdentity(record.session, error)) return false;
    if (record.lastFullMfaNanoseconds == 0) {
        error = "grace state carries no full MFA timestamp";
        return false;
    }
    error.clear();
    return true;
}

std::string serializeUnlockGraceRecord(const UnlockGraceRecord& record) {
    std::string body;
    body.reserve(160);
    body += "schema=" + std::to_string(unlockGraceStateSchemaVersion) + "\n";
    body += "boot=" + record.session.bootId + "\n";
    body += "uid=" + std::to_string(record.session.uid) + "\n";
    body += "sid=" + record.session.sessionId + "\n";
    body += "incarnation=" +
            std::to_string(record.session.sessionIncarnation) + "\n";
    body += "generation=" + std::to_string(record.activationGeneration) + "\n";
    body += "full=" + std::to_string(record.lastFullMfaNanoseconds) + "\n";
    return body;
}

bool parseUnlockGraceRecord(std::string_view content, UnlockGraceRecord& record,
                            std::string& error) {
    record = UnlockGraceRecord{};
    if (content.empty()) {
        error = "grace state body is empty";
        return false;
    }
    if (content.size() > unlockGraceStateMaxBytes) {
        error = "grace state body exceeds its bound";
        return false;
    }
    bool haveSchema = false;
    bool haveBoot = false;
    bool haveUid = false;
    bool haveSession = false;
    bool haveIncarnation = false;
    bool haveGeneration = false;
    bool haveFull = false;
    std::size_t offset = 0;
    std::size_t fields = 0;
    while (offset < content.size()) {
        const auto newline = content.find('\n', offset);
        if (newline == std::string_view::npos) {
            error = "grace state body is not line terminated";
            return false;
        }
        if (++fields > 7) {
            error = "grace state body carries too many fields";
            return false;
        }
        const std::string_view line = content.substr(offset, newline - offset);
        offset = newline + 1;
        std::string_view key;
        std::string_view value;
        if (!splitField(line, key, value)) {
            error = "grace state body has a malformed field";
            return false;
        }
        std::uint64_t number = 0;
        bool* presence = nullptr;
        if (key == "schema") {
            presence = &haveSchema;
            if (!parseUnsigned(value, number) ||
                number != unlockGraceStateSchemaVersion) {
                error = "grace state schema version is unsupported";
                return false;
            }
        } else if (key == "boot") {
            presence = &haveBoot;
            if (!validUnlockBootId(std::string(value))) {
                error = "grace state boot id is invalid";
                return false;
            }
            record.session.bootId = std::string(value);
        } else if (key == "uid") {
            presence = &haveUid;
            if (!parseUnsigned(value, number) || number == 0 ||
                number > std::numeric_limits<uid_t>::max()) {
                error = "grace state uid is invalid";
                return false;
            }
            record.session.uid = static_cast<uid_t>(number);
        } else if (key == "sid") {
            presence = &haveSession;
            if (!validUnlockSessionId(std::string(value))) {
                error = "grace state session id is invalid";
                return false;
            }
            record.session.sessionId = std::string(value);
        } else if (key == "incarnation") {
            presence = &haveIncarnation;
            if (!parseUnsigned(value, record.session.sessionIncarnation)) {
                error = "grace state incarnation is invalid";
                return false;
            }
        } else if (key == "generation") {
            presence = &haveGeneration;
            if (!parseUnsigned(value, record.activationGeneration)) {
                error = "grace state activation generation is invalid";
                return false;
            }
        } else if (key == "full") {
            presence = &haveFull;
            if (!parseUnsigned(value, record.lastFullMfaNanoseconds)) {
                error = "grace state full MFA timestamp is invalid";
                return false;
            }
        } else {
            error = "grace state body carries an unknown field";
            return false;
        }
        if (*presence) {
            error = "grace state body repeats a field";
            return false;
        }
        *presence = true;
    }
    if (!haveSchema || !haveBoot || !haveUid || !haveSession ||
        !haveIncarnation || !haveGeneration || !haveFull) {
        error = "grace state body misses a required field";
        return false;
    }
    return validUnlockGraceRecord(record, error);
}


UnlockGraceStore::UnlockGraceStore(UnlockGraceStorePaths paths)
    : paths_(std::move(paths)) {}

std::filesystem::path UnlockGraceStore::pathFor(
    const UnlockSessionIdentity& session, std::string& error) const {
    if (!validUnlockSessionIdentity(session, error)) return {};
    error.clear();
    return paths_.directory /
           (std::to_string(session.uid) + "-" + session.sessionId);
}

UnlockGraceStore::RawRead UnlockGraceStore::readRaw(
    const std::filesystem::path& path) const {
    RawRead raw;
    const auto read = ::fic::core::readSecureFileBounded(
        path, paths_.expectation, unlockGraceStateMaxBytes);
    if (read.status == SecureStateReadStatus::Missing) {
        raw.absent = true;
        return raw;
    }
    if (read.status != SecureStateReadStatus::Proven) {
        raw.detail = read.detail;
        return raw;
    }
    raw.snapshotValid = true;
    raw.snapshot = read.targetState;
    std::string error;
    if (parseUnlockGraceRecord(read.content, raw.record, error)) {
        raw.parsed = true;
        raw.detail.clear();
    } else {
        raw.record = UnlockGraceRecord{};
        raw.detail = error;
    }
    return raw;
}

UnlockGraceReadResult UnlockGraceStore::read(
    const UnlockSessionIdentity& session,
    std::uint64_t activationGeneration) const {
    UnlockGraceReadResult result;
    std::string error;
    const auto path = pathFor(session, error);
    if (path.empty()) {
        result.status = UnlockGraceReadStatus::Unreadable;
        result.detail = error;
        return result;
    }
    // A store directory that never existed is honest absence (no session has
    // ever completed a full MFA on this boot), not a proof failure. A symlink
    // or any other object at that path is NOT absence and falls through.
    struct stat directoryInfo {};
    if (::lstat(paths_.directory.c_str(), &directoryInfo) != 0 &&
        errno == ENOENT) {
        result.status = UnlockGraceReadStatus::Absent;
        return result;
    }
    if (paths_.enforceRootControlledPath || paths_.expectation.parentOwner ||
        paths_.expectation.parentGroup ||
        paths_.expectation.exactParentMode != 0) {
        if (!proveStoreDirectory(paths_, error)) {
            result.status = UnlockGraceReadStatus::Unreadable;
            result.detail = error;
            return result;
        }
    }
    const auto read = ::fic::core::readSecureFileBounded(
        path, paths_.expectation, unlockGraceStateMaxBytes);
    if (read.status == SecureStateReadStatus::Missing) {
        result.status = UnlockGraceReadStatus::Absent;
        return result;
    }
    if (read.status != SecureStateReadStatus::Proven) {
        result.status = UnlockGraceReadStatus::Unreadable;
        result.detail = read.detail;
        return result;
    }
    UnlockGraceRecord record;
    if (!parseUnlockGraceRecord(read.content, record, error)) {
        result.status = UnlockGraceReadStatus::Corrupt;
        result.detail = error;
        return result;
    }
    const auto& stored = record.session;
    if (stored.bootId != session.bootId || stored.uid != session.uid ||
        stored.sessionId != session.sessionId ||
        stored.sessionIncarnation != session.sessionIncarnation) {
        result.status = UnlockGraceReadStatus::Mismatch;
        result.detail = "grace state belongs to another session identity";
        return result;
    }
    if (record.activationGeneration != activationGeneration) {
        result.status = UnlockGraceReadStatus::Mismatch;
        result.detail = "grace state belongs to another MFA activation generation";
        return result;
    }
    result.status = UnlockGraceReadStatus::Valid;
    result.record = std::move(record);
    return result;
}

UnlockGraceWriteResult UnlockGraceStore::write(
    const UnlockGraceRecord& record) const {
    UnlockGraceWriteResult result;
    std::string error;
    if (!validUnlockGraceRecord(record, error)) {
        result.status = UnlockGraceWriteStatus::Rejected;
        result.detail = error;
        return result;
    }
    const auto path = pathFor(record.session, error);
    if (path.empty()) {
        result.status = UnlockGraceWriteStatus::Rejected;
        result.detail = error;
        return result;
    }
    StoreLock lock(paths_, error);
    if (!lock) {
        // The lock acquisition proves the directory contract first: an
        // untrusted directory is never written into, so `Written` can never be
        // contradicted by the next read.
        result.status = UnlockGraceWriteStatus::Failed;
        result.detail = error;
        return result;
    }
    const RawRead current = readRaw(path);
    // Monotonicity is only defined inside ONE identity: a body for another
    // session/boot is a foreign object and is replaced, never compared.
    const bool sameIdentity =
        current.parsed &&
        current.record.session.bootId == record.session.bootId &&
        current.record.session.uid == record.session.uid &&
        current.record.session.sessionId == record.session.sessionId &&
        current.record.session.sessionIncarnation ==
            record.session.sessionIncarnation;
    if (sameIdentity) {
        if (current.record.activationGeneration > record.activationGeneration) {
            result.status = UnlockGraceWriteStatus::RefusedStale;
            result.detail =
                "grace state belongs to a newer MFA activation generation";
            return result;
        }
        if (current.record.activationGeneration ==
                record.activationGeneration &&
            current.record.lastFullMfaNanoseconds >=
                record.lastFullMfaNanoseconds) {
            result.status = UnlockGraceWriteStatus::RefusedStale;
            result.detail = "grace state already carries an equal or newer "
                            "full MFA timestamp";
            return result;
        }
    }
    AtomicWriteOptions options;
    options.createIfMissing = true;
    options.rejectSymlink = true;
    options.metadataPolicy = FileMetadataPolicy::EnforceProvided;
    options.fileMode =
        paths_.expectation.exactMode != 0 ? paths_.expectation.exactMode : 0600;
    options.fileOwner = paths_.expectation.owner.value_or(::geteuid());
    options.fileGroup = paths_.expectation.group.value_or(::getegid());
    if (current.snapshotValid) options.expectedTargetState = current.snapshot;
    AtomicWriteResult written;
    const bool ok = AtomicFileWriter::writeWithResult(
        path.string(), serializeUnlockGraceRecord(record), options, &error,
        &written);
    if (!ok || !written.installed) {
        result.status = UnlockGraceWriteStatus::Failed;
        result.detail =
            error.empty() ? "grace state write failed" : std::move(error);
        return result;
    }
    result.status = UnlockGraceWriteStatus::Written;
    if (!written.durabilityConfirmed)
        result.detail = "grace state installed; directory durability unconfirmed";
    return result;
}

bool UnlockGraceStore::remove(const UnlockSessionIdentity& session,
                              std::string& error) const {
    const auto path = pathFor(session, error);
    if (path.empty()) return false;
    // Nothing was ever recorded on this boot: cleanup already succeeded.
    struct stat directoryInfo {};
    if (::lstat(paths_.directory.c_str(), &directoryInfo) != 0 &&
        errno == ENOENT) {
        error.clear();
        return true;
    }
    StoreLock lock(paths_, error);
    if (!lock) return false;
    const RawRead current = readRaw(path);
    if (current.absent) {
        error.clear();
        return true;
    }
    if (!current.parsed || !current.snapshotValid) {
        error = current.detail.empty()
                    ? std::string("grace state is not provable")
                    : current.detail;
        return false;
    }
    const auto& stored = current.record.session;
    if (stored.bootId != session.bootId || stored.uid != session.uid ||
        stored.sessionId != session.sessionId ||
        stored.sessionIncarnation != session.sessionIncarnation) {
        error = "grace state belongs to another session identity";
        return false;
    }
    AtomicRemoveResult removal;
    std::string removalError;
    if (!AtomicFileWriter::removeIfCurrentState(path.string(), current.snapshot,
                                                &removalError, &removal)) {
        error = removalError.empty() ? "grace state removal failed"
                                     : std::move(removalError);
        return false;
    }
    if (!removal.removed) {
        error = removal.preconditionFailed
                    ? "grace state changed during removal"
                    : "grace state removal failed";
        return false;
    }
    error.clear();
    return true;
}

} // namespace fic::identity::pam
