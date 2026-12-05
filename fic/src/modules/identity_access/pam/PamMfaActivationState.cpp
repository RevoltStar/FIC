#include "modules/identity_access/pam/PamMfaActivationState.h"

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
#include <unistd.h>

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
    body.reserve(200);
    body += "schema=" + std::to_string(mfaActivationStateSchemaVersion) + "\n";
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
    bool haveSchema = false, haveApplied = false, haveGeneration = false;
    bool haveRevision = false, haveGrace = false, haveGraph = false;
    bool applied = false;
    std::size_t offset = 0;
    std::size_t fields = 0;
    while (offset < content.size()) {
        const auto newline = content.find('\n', offset);
        if (newline == std::string_view::npos) {
            error = "activation state body is not line terminated";
            return false;
        }
        if (++fields > 6) {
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
    if (!haveSchema || !haveApplied || !haveGeneration || !haveRevision ||
        !haveGrace || !haveGraph) {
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

MfaActivationReadResult MfaActivationStore::read() const {
    const Raw raw = readRaw();
    MfaActivationReadResult result;
    result.status = raw.status;
    result.detail = raw.detail;
    result.state = raw.state;
    return result;
}

bool MfaActivationStore::write(
    const MfaActivationState& next,
    const std::optional<::AtomicTargetState>& expected, std::string& error) const {
    AtomicWriteOptions options;
    options.createIfMissing = true;
    options.rejectSymlink = true;
    options.metadataPolicy = FileMetadataPolicy::EnforceProvided;
    options.fileMode =
        paths_.expectation.exactMode != 0 ? paths_.expectation.exactMode : 0600;
    options.fileOwner = paths_.expectation.owner.value_or(0);
    options.fileGroup = paths_.expectation.group.value_or(0);
    if (expected.has_value()) options.expectedTargetState = expected;
    AtomicWriteResult written;
    if (!AtomicFileWriter::writeWithResult(
            paths_.file.string(), serializeMfaActivationState(next), options,
            &error, &written) ||
        !written.installed) {
        if (error.empty()) error = "activation state write failed";
        return false;
    }
    error.clear();
    return true;
}


bool MfaActivationStore::publishApplied(const std::string& graphDigest,
                                        std::int64_t graceMinutes,
                                        std::string& error) {
    if (!::fic::core::ContentDigest::isCanonicalSha256Hex(graphDigest)) {
        error = "approved graph digest is not canonical";
        return false;
    }
    if (graceMinutes < -1 || graceMinutes > 60) {
        error = "applied grace value is outside -1..60";
        return false;
    }
    const Raw raw = readRaw();
    if (raw.status == MfaActivationReadStatus::Unreadable) {
        error = "activation state cannot be proven: " + raw.detail;
        return false;
    }
    MfaActivationState next;
    next.applied = true;
    next.graphDigest = graphDigest;
    next.graceMinutes = graceMinutes;
    if (raw.status == MfaActivationReadStatus::Valid && raw.state->applied) {
        // Idempotent reapply: the generation MUST survive, otherwise every
        // reapply would silently invalidate a correct trust record.
        next.generation = raw.state->generation;
        next.revision = raw.state->revision;
    } else if (raw.status == MfaActivationReadStatus::Valid) {
        // DISABLE -> ENABLE: a new generation, so no old trust can return.
        next.generation = raw.state->generation + 1;
        next.revision = raw.state->revision;
        if (next.generation == 0) {
            error = "activation generation overflow";
            return false;
        }
    } else {
        next.generation = 1;
        next.revision = 0;
    }
    return write(next, raw.snapshot, error);
}

bool MfaActivationStore::noteGracePeriod(std::int64_t graceMinutes,
                                         bool& changed, std::string& error) {
    changed = false;
    if (graceMinutes < -1 || graceMinutes > 60) {
        error = "grace value is outside -1..60";
        return false;
    }
    const Raw raw = readRaw();
    if (raw.status != MfaActivationReadStatus::Valid || !raw.state->applied) {
        error = "no applied activation state to revise";
        return false;
    }
    if (raw.state->graceMinutes == graceMinutes) {
        error.clear();
        return true;
    }
    MfaActivationState next = *raw.state;
    if (next.revision == std::numeric_limits<std::uint64_t>::max()) {
        error = "configuration revision overflow";
        return false;
    }
    next.revision += 1;
    next.graceMinutes = graceMinutes;
    if (!write(next, raw.snapshot, error)) return false;
    changed = true;
    return true;
}

bool MfaActivationStore::publishReleased(std::string& error) {
    const Raw raw = readRaw();
    if (raw.status == MfaActivationReadStatus::Missing) {
        error.clear();
        return true;
    }
    if (raw.status == MfaActivationReadStatus::Unreadable) {
        error = "activation state cannot be proven: " + raw.detail;
        return false;
    }
    if (raw.status == MfaActivationReadStatus::Valid && !raw.state->applied) {
        error.clear();
        return true;
    }
    MfaActivationState next;
    next.applied = false;
    if (raw.status == MfaActivationReadStatus::Valid) {
        next.generation = raw.state->generation;
        next.revision = raw.state->revision;
        next.graceMinutes = raw.state->graceMinutes;
    } else {
        // A corrupt body is replaced by a proven release: without "applied"
        // nothing can grant grace, and a later publish starts a new generation.
        next.generation = 1;
        next.revision = 0;
        next.graceMinutes = 0;
    }
    return write(next, raw.snapshot, error);
}

} // namespace fic::identity::pam
