#include "modules/identity_access/pam/PamMfaActivationState.h"

#include "modules/identity_access/pam/PamUnlockGraceDecision.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/FicPathDefaults.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <optional>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <utility>

namespace fic::identity::pam {
namespace {

using ::AtomicFileWriter;
using ::AtomicTargetState;
using ::AtomicWriteOptions;
using ::AtomicWriteResult;
using ::FileMetadataPolicy;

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

bool parseGrace(std::string_view value, std::int64_t& output) {
    if (!value.empty() && value.front() == '-') {
        value.remove_prefix(1);
        if (value != "1") return false;
        output = -1;
        return true;
    }
    std::uint64_t parsed = 0;
    if (!parseUnsigned(value, parsed) || parsed > 60) return false;
    output = static_cast<std::int64_t>(parsed);
    return true;
}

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

} // namespace

std::string serializeMfaActivationState(const MfaActivationState& state) {
    std::string body;
    body.reserve(220);
    body += "schema=" + std::to_string(mfaActivationStateSchemaVersion) + "\n";
    body += "activation=" + std::to_string(state.activationIdentity) + "\n";
    body += std::string("applied=") + (state.applied ? "1" : "0") + "\n";
    body += "generation=" + std::to_string(state.generation) + "\n";
    body += "revision=" + std::to_string(state.revision) + "\n";
    body += "grace=" + std::to_string(state.graceMinutes) + "\n";
    body += "graph=" + state.graphDigest + "\n";
    return body;
}

bool parseMfaActivationState(std::string_view content, MfaActivationState& state,
                             std::string& error) {
    state = MfaActivationState{};
    if (content.empty() || content.size() > mfaActivationStateMaxBytes) {
        error = "activation state body is empty or oversized";
        return false;
    }
    bool haveSchema = false, haveActivation = false, haveApplied = false;
    bool haveGeneration = false, haveRevision = false, haveGrace = false;
    bool haveGraph = false;
    bool applied = false;
    std::size_t offset = 0;
    std::size_t fields = 0;
    while (offset < content.size()) {
        const auto newline = content.find('\n', offset);
        if (newline == std::string_view::npos) {
            error = "activation state body is not line terminated";
            return false;
        }
        if (++fields > 7) {
            error = "activation state body carries too many fields";
            return false;
        }
        const std::string_view line = content.substr(offset, newline - offset);
        offset = newline + 1;
        std::string_view key;
        std::string_view value;
        if (!splitField(line, key, value)) {
            error = "activation state body has a malformed field";
            return false;
        }
        bool* presence = nullptr;
        if (key == "schema") {
            presence = &haveSchema;
            std::uint64_t schema = 0;
            if (!parseUnsigned(value, schema) ||
                schema != mfaActivationStateSchemaVersion) {
                error = "activation state schema version is unsupported";
                return false;
            }
        } else if (key == "activation") {
            presence = &haveActivation;
            if (!parseUnsigned(value, state.activationIdentity) ||
                state.activationIdentity == 0) {
                error = "activation state identity is invalid";
                return false;
            }
        } else if (key == "applied") {
            presence = &haveApplied;
            if (value != "0" && value != "1") {
                error = "activation state applied flag is invalid";
                return false;
            }
            applied = value == "1";
        } else if (key == "generation") {
            presence = &haveGeneration;
            if (!parseUnsigned(value, state.generation) || state.generation == 0) {
                error = "activation state generation is invalid";
                return false;
            }
        } else if (key == "revision") {
            presence = &haveRevision;
            if (!parseUnsigned(value, state.revision)) {
                error = "activation state revision is invalid";
                return false;
            }
        } else if (key == "grace") {
            presence = &haveGrace;
            if (!parseGrace(value, state.graceMinutes)) {
                error = "activation state grace value is invalid";
                return false;
            }
        } else if (key == "graph") {
            presence = &haveGraph;
            if (!value.empty() &&
                !::fic::core::ContentDigest::isCanonicalSha256Hex(
                    std::string(value))) {
                error = "activation state graph digest is invalid";
                return false;
            }
            state.graphDigest = std::string(value);
        } else {
            error = "activation state body carries an unknown field";
            return false;
        }
        if (*presence) {
            error = "activation state body repeats a field";
            return false;
        }
        *presence = true;
    }
    if (!haveSchema || !haveActivation || !haveApplied || !haveGeneration ||
        !haveRevision || !haveGrace || !haveGraph) {
        error = "activation state body misses a required field";
        return false;
    }
    state.applied = applied;
    if (state.applied && state.graphDigest.empty()) {
        error = "applied activation state carries no approved graph digest";
        return false;
    }
    if (!state.applied && !state.graphDigest.empty()) {
        error = "released activation state carries a graph digest";
        return false;
    }
    error.clear();
    return true;
}

MfaActivationPaths MfaActivationPaths::production() {
    MfaActivationPaths paths;
    paths.file = std::filesystem::path(::fic::core::path_defaults::DATA_DIR) /
                 "mfa-activation.state";
    paths.expectation.owner = 0;
    paths.expectation.group = 0;
    paths.expectation.exactMode = 0600;
    paths.expectation.forbiddenMode = 0022;
    paths.expectation.maxSize = mfaActivationStateMaxBytes;
    paths.expectation.requireSingleLink = true;
    paths.expectation.parentOwner = 0;
    paths.expectation.parentGroup = 0;
    paths.enforceRootControlledPath = true;
    return paths;
}

MfaActivationStore::MfaActivationStore(MfaActivationPaths paths)
    : paths_(std::move(paths)) {}

MfaActivationStore::Raw MfaActivationStore::readRaw() const {
    Raw raw;
    if (paths_.file.empty()) {
        raw.detail = "activation state path is empty";
        return raw;
    }
    if (paths_.enforceRootControlledPath) {
        std::string error;
        const int directory = ::fic::core::openRootControlledDirectory(
            paths_.file.parent_path(), error);
        if (directory < 0) {
            raw.detail = error;
            return raw;
        }
        ::close(directory);
    }
    const auto read = ::fic::core::readSecureFileBounded(
        paths_.file, paths_.expectation, mfaActivationStateMaxBytes);
    if (read.status == ::fic::core::SecureStateReadStatus::Missing) {
        raw.status = MfaActivationReadStatus::Missing;
        return raw;
    }
    if (read.status != ::fic::core::SecureStateReadStatus::Proven) {
        raw.detail = read.detail;
        return raw;
    }
    raw.snapshot = read.targetState;
    MfaActivationState state;
    std::string error;
    if (!parseMfaActivationState(read.content, state, error)) {
        raw.status = MfaActivationReadStatus::Corrupt;
        raw.detail = error;
        return raw;
    }
    raw.status = MfaActivationReadStatus::Valid;
    raw.state = std::move(state);
    return raw;
}

MfaActivationContextLease::MfaActivationContextLease(
    const MfaActivationPaths& paths, bool exclusive, std::string& error) {
    if (paths.file.empty()) { error="activation context path is empty"; return; }
    const auto parent=paths.file.parent_path();
    const int directory=paths.enforceRootControlledPath
        ? ::fic::core::openRootControlledDirectory(parent,error)
        : ::open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(directory<0) { error="activation context parent is unavailable: "+error; return; }
    const std::string name=paths.file.filename().string()+".context-lock";
    bool created=true;
    int fd=::openat(directory,name.c_str(),O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0&&errno==EEXIST) {
        created=false;
        fd=::openat(directory,name.c_str(),O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    }
    const uid_t owner=paths.expectation.owner.value_or(0);
    const gid_t group=paths.expectation.group.value_or(0);
    struct stat info{},named{};
    bool ok=fd>=0;
    // Root DM may already have the target user's effective GID. Set metadata
    // only on our exclusively created file; never adopt an existing object.
    if(ok&&created) ok=::fchown(fd,owner,group)==0&&::fchmod(fd,0600)==0;
    if(ok) ok=::fstat(fd,&info)==0&&S_ISREG(info.st_mode)&&info.st_uid==owner&&
        info.st_gid==group&&info.st_nlink==1&&(info.st_mode&07777)==0600;
    if(ok) ok=::flock(fd,(exclusive?LOCK_EX:LOCK_SH)|LOCK_NB)==0;
    if(ok) ok=::fstatat(directory,name.c_str(),&named,AT_SYMLINK_NOFOLLOW)==0&&
        named.st_dev==info.st_dev&&named.st_ino==info.st_ino;
    ::close(directory);
    if(!ok) {
        if(fd>=0)::close(fd);
        error="activation context lease is busy or untrusted";
        return;
    }
    descriptor_=fd;
    error.clear();
}
MfaActivationContextLease::~MfaActivationContextLease() {
    if(descriptor_>=0) { ::flock(descriptor_,LOCK_UN);::close(descriptor_); }
}

MfaActivationReadResult MfaActivationStore::read() const {
    const Raw raw = readRaw();
    MfaActivationReadResult result;
    result.status = raw.status;
    result.detail = raw.detail;
    result.state = raw.state;
    return result;
}

MfaActivationPublishResult MfaActivationStore::write(
    const MfaActivationState& next, const Raw& current) {
    MfaActivationPublishResult result;
    if (paths_.file.empty()) {
        result.detail = "activation state path is empty";
        return result;
    }
    AtomicWriteOptions options;
    options.rejectSymlink = true;
    options.metadataPolicy = FileMetadataPolicy::EnforceProvided;
    options.fileMode =
        paths_.expectation.exactMode != 0 ? paths_.expectation.exactMode : 0600;
    options.fileOwner = paths_.expectation.owner.value_or(0);
    options.fileGroup = paths_.expectation.group.value_or(0);
    if (current.status == MfaActivationReadStatus::Missing) {
        // Proven absence: the first creation must not race a concurrent writer.
        options.createIfMissing = true;
        options.exclusiveCreate = true;
    } else {
        options.createIfMissing = true;
        // A proven body is replaced only while it is still exactly the state we
        // read. A corrupt/unproven body is replaced without a CAS: the new
        // record is derived from a fresh proof, never from the old bytes.
        if (current.snapshot.has_value())
            options.expectedTargetState = current.snapshot;
    }
    AtomicWriteResult written;
    std::string error;
    const bool ok = AtomicFileWriter::writeWithResult(
        paths_.file.string(), serializeMfaActivationState(next), options, &error,
        &written);
    if (!written.installed) {
        // Nothing was published: either the atomic precondition failed or the
        // write failed before the rename.
        result.outcome = written.preconditionFailed
                             ? MfaActivationWriteOutcome::RefusedConflict
                             : MfaActivationWriteOutcome::NotInstalled;
        result.detail = error.empty() ? "activation state write failed" : error;
        if (written.preconditionFailed)
            result.detail = "activation state changed concurrently: " + result.detail;
        return result;
    }
    // The rename happened, so the record is visible to the running system.
    result.authoritative = true;
    if (!ok || !written.durabilityConfirmed) {
        // A crash may still lose the record; without it no grace is granted, so
        // this stays a warning, never a rollback of the publication.
        result.outcome = MfaActivationWriteOutcome::InstalledNotDurable;
        result.detail =
            "activation state installed; directory durability unconfirmed";
        return result;
    }
    result.outcome = MfaActivationWriteOutcome::Published;
    return result;
}

namespace {

// A new activation generation must never reuse a value that could still be
// referenced by a runtime trust record of THIS boot. The previous value is the
// only authority we have; the boot clock gives a strictly larger seed when the
// record is lost (every earlier seed was read at an earlier instant and every
// counter increment took measurable time).
bool nextGeneration(const std::optional<MfaActivationState>& previous,
                    std::optional<std::uint64_t> nowNanoseconds,
                    std::uint64_t& generation, std::string& error) {
    if (previous.has_value()) {
        if (previous->generation == std::numeric_limits<std::uint64_t>::max()) {
            error = "activation generation overflow";
            return false;
        }
        generation = previous->generation + 1;
        if (nowNanoseconds.has_value() && *nowNanoseconds > generation)
            generation = *nowNanoseconds;
        return true;
    }
    if (!nowNanoseconds.has_value() || *nowNanoseconds == 0) {
        error = "a fresh activation generation needs the boot clock";
        return false;
    }
    generation = *nowNanoseconds;
    return true;
}

bool bumpRevision(std::uint64_t& revision, std::string& error) {
    if (revision == std::numeric_limits<std::uint64_t>::max()) {
        error = "configuration revision overflow";
        return false;
    }
    revision += 1;
    return true;
}

} // namespace

MfaActivationPublishResult MfaActivationStore::publishApplied(
    std::uint64_t activationIdentity, const std::string& graphDigest,
    std::optional<std::int64_t> graceMinutes) {
    MfaActivationPublishResult result;
    if (activationIdentity == 0) {
        result.detail = "activation identity is required";
        return result;
    }
    if (!::fic::core::ContentDigest::isCanonicalSha256Hex(graphDigest)) {
        result.detail = "approved graph digest is not canonical";
        return result;
    }
    if (graceMinutes.has_value() &&
        (*graceMinutes < -1 || *graceMinutes > 60)) {
        result.detail = "applied grace value is outside -1..60";
        return result;
    }
    MfaActivationContextLease lease(paths_, true, result.detail);
    if (!lease.held()) return result;
    const Raw raw = readRaw();
    if (raw.status == MfaActivationReadStatus::Unreadable) {
        result.detail = "activation state cannot be proven: " + raw.detail;
        return result;
    }
    const std::optional<MfaActivationState> previous =
        raw.status == MfaActivationReadStatus::Valid ? raw.state : std::nullopt;
    MfaActivationState next;
    next.activationIdentity = activationIdentity;
    next.applied = true;
    next.graphDigest = graphDigest;
    // An omitted value keeps the applied setting: a plain reapply must never
    // reset an already published grace period.
    next.graceMinutes = graceMinutes.has_value()
                            ? *graceMinutes
                            : (previous.has_value() ? previous->graceMinutes : 0);
    const bool reapply = previous.has_value() && previous->applied &&
                         previous->activationIdentity == activationIdentity;
    std::string error;
    if (reapply) {
        next.generation = previous->generation;
        next.revision = previous->revision;
        if (previous->graceMinutes != next.graceMinutes &&
            !bumpRevision(next.revision, error)) {
            result.detail = error;
            return result;
        }
        // A changed approved-graph fingerprint is detected by the digest itself;
        // it is not a configuration revision.
    } else {
        // A NEW activation: a different System MFA transaction identity, a
        // released record, or no trustworthy record at all. This is what keeps
        // a previous generation from returning after a failed release
        // publication or after the record was lost.
        std::string clockError;
        const auto now = boottimeNanoseconds(clockError);
        if (!nextGeneration(previous, now, next.generation, error)) {
            result.detail = error;
            return result;
        }
        next.revision = previous.has_value() ? previous->revision : 0;
        const std::int64_t previousGrace =
            previous.has_value() ? previous->graceMinutes : 0;
        if (previousGrace != next.graceMinutes &&
            !bumpRevision(next.revision, error)) {
            result.detail = error;
            return result;
        }
    }
    return write(next, raw);
}

MfaActivationPublishResult MfaActivationStore::noteGracePeriod(
    std::int64_t graceMinutes) {
    MfaActivationPublishResult result;
    if (graceMinutes < -1 || graceMinutes > 60) {
        result.detail = "grace value is outside -1..60";
        return result;
    }
    MfaActivationContextLease lease(paths_, true, result.detail);
    if (!lease.held()) return result;
    const Raw raw = readRaw();
    if (raw.status == MfaActivationReadStatus::Unreadable) {
        result.detail = "activation state cannot be proven: " + raw.detail;
        return result;
    }
    if (raw.status != MfaActivationReadStatus::Valid || !raw.state->applied) {
        result.detail = "no applied activation state to revise";
        return result;
    }
    if (raw.state->graceMinutes == graceMinutes) {
        result.outcome = MfaActivationWriteOutcome::Published;
        result.authoritative = true;
        result.detail = "grace value unchanged";
        return result;
    }
    MfaActivationState next = *raw.state;
    std::string error;
    if (!bumpRevision(next.revision, error)) {
        result.detail = error;
        return result;
    }
    next.graceMinutes = graceMinutes;
    return write(next, raw);
}

MfaActivationPublishResult MfaActivationStore::publishReleased(
    std::uint64_t activationIdentity) {
    MfaActivationPublishResult result;
    if (activationIdentity == 0) {
        result.detail = "activation identity is required";
        return result;
    }
    MfaActivationContextLease lease(paths_, true, result.detail);
    if (!lease.held()) return result;
    const Raw raw = readRaw();
    if (raw.status == MfaActivationReadStatus::Unreadable) {
        result.detail = "activation state cannot be proven: " + raw.detail;
        return result;
    }
    if (raw.status == MfaActivationReadStatus::Missing) {
        // Nothing is applied: absence already means "no grace".
        result.outcome = MfaActivationWriteOutcome::Published;
        result.authoritative = true;
        result.detail = "no activation state to release";
        return result;
    }
    MfaActivationState next;
    next.applied = false;
    next.activationIdentity = activationIdentity;
    if (raw.status == MfaActivationReadStatus::Valid) {
        next.generation = raw.state->generation;
        next.revision = raw.state->revision;
        next.graceMinutes = raw.state->graceMinutes;
    } else {
        // A corrupt body is replaced by a proven release: without `applied`
        // nothing can grant grace, and a later activation gets a fresh
        // generation from the boot clock.
        next.revision = 0;
        next.graceMinutes = 0;
        std::string clockError;
        std::string error;
        const auto now = boottimeNanoseconds(clockError);
        if (!nextGeneration(std::nullopt, now, next.generation, error)) {
            result.detail = error;
            return result;
        }
    }
    return write(next, raw);
}

} // namespace fic::identity::pam
