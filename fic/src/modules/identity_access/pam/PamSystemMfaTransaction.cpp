#include "modules/identity_access/pam/PamSystemMfaTransaction.h"

#include "modules/identity_access/pam/PamProviderManagedLock.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "rollback/MutationJournal.h"
#include "rollback/MutationRecord.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/process/VerifiedProcessExecutor.h>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <sstream>

namespace fic::identity::pam {
namespace {

namespace fs = std::filesystem;
using namespace fic::rollback;

constexpr char kDefaultStateDirectory[] = "/var/lib/pam";
constexpr char kDefaultConfigDirectory[] = "/etc/pam.d";
constexpr char kDefaultProfileDirectory[] = "/usr/share/pam-configs";

const PolicyRef policy{"IDENTITY_ACCESS", "PAM", systemMfaPolicy};
const std::string resource = std::string("capability/") + systemMfaPolicy;

std::string processFailure(const ProcessResult& result) {
    if (!result.error.empty()) return result.error;
    if (result.timedOut) return "pam-auth-update timed out";
    return "pam-auth-update exited with code " + std::to_string(result.exitCode) +
           (result.standardError.empty() ? "" : ": " + result.standardError);
}

bool fail(std::string& error, const std::string& message) {
    error = message;
    return false;
}

bool readPlain(const fs::path& path, std::string& content) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream.is_open()) return false;
    content.assign(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
    return true;
}

fs::path stateDirectory(const PamSystemMfaTransactionOptions& options) {
    return options.stateDirectory.empty() ? fs::path(kDefaultStateDirectory)
                                          : options.stateDirectory;
}

fs::path configDirectory(const PamSystemMfaTransactionOptions& options) {
    return options.configDirectory.empty() ? fs::path(kDefaultConfigDirectory)
                                           : options.configDirectory;
}

fs::path profileDirectory(const PamSystemMfaTransactionOptions& options) {
    return options.profileDirectory.empty() ? fs::path(kDefaultProfileDirectory)
                                            : options.profileDirectory;
}

// SSSD is in use when its PAM profile is selected, or (after an interrupted
// publication) when the FIC derivative is selected.
bool sssdActive(const fs::path& state) {
    std::string content;
    if (!readPlain(state / "auth", content)) return false;
    std::istringstream lines(content);
    for (std::string line; std::getline(lines, line);) {
        if (line == "Module: sss" || line == std::string("Module: ") + systemMfaSssdProfile)
            return true;
    }
    return false;
}

bool mfaProfilesPresent(const fs::path& state) {
    std::string content;
    if (!readPlain(state / "auth", content)) return false;
    std::istringstream lines(content);
    for (std::string line; std::getline(lines, line);) {
        if (line == std::string("Module: ") + systemMfaBeforeProfile) return true;
    }
    return false;
}

bool runPamAuthUpdate(const fic::platform::PlatformExecutableResolver& executables,
                      PamSystemMfaTransactionOptions& options,
                      const std::vector<std::string>& arguments, std::string& error) {
    fs::path executable;
    if (!executables.resolve(fic::platform::ExecutableId::PamAuthUpdate, executable, error))
        return false;
    ProcessOptions processOptions;
    processOptions.timeout = std::chrono::seconds(60);
    processOptions.clearEnvironment = true;
    const ProcessResult result = options.runner(executable.string(), arguments, processOptions);
    if (!result.success())
        return fail(error, "pam-auth-update failed: " + processFailure(result));
    error.clear();
    return true;
}

using StateSnapshot = std::map<fs::path, std::optional<std::string>>;

bool snapshotState(const PamSystemMfaTransactionOptions& options,
                   StateSnapshot& snapshot, std::string& error) {
    snapshot.clear();
    const auto state = stateDirectory(options);
    const auto config = configDirectory(options);
    std::vector<fs::path> paths{
        state / "auth", state / "account", state / "password", state / "session",
        state / "session-noninteractive", state / "seen", config / "common-auth",
        config / "common-account", config / "common-password", config / "common-session",
        config / "common-session-noninteractive"};
    for (const auto& path : paths) {
        std::string content;
        if (readPlain(path, content)) {
            snapshot[path] = content;
        } else if (!fs::exists(path)) {
            snapshot[path] = std::nullopt;
        } else {
            return fail(error, "cannot snapshot PAM state file " + path.string());
        }
    }
    error.clear();
    return true;
}

bool restoreState(const StateSnapshot& snapshot, std::string& error) {
    for (const auto& [path, content] : snapshot) {
        if (!content) {
            std::error_code ignored;
            fs::remove(path, ignored);
            continue;
        }
        AtomicWriteOptions writeOptions;
        writeOptions.createIfMissing = true;
        std::string writeError;
        if (!AtomicFileWriter::write(path.string(), *content, writeOptions, &writeError))
            return fail(error, "cannot restore " + path.string() + ": " + writeError);
    }
    error.clear();
    return true;
}

} // namespace

std::vector<std::string> systemMfaEnableArguments(bool sssd) {
    std::vector<std::string> arguments;
    if (sssd) {
        arguments.push_back("--disable");
        arguments.push_back("sss");
    }
    arguments.push_back("--enable");
    for (const auto* profile : {systemMfaBeforeProfile, systemMfaGuardProfile,
                                systemMfaAfterProfile})
        arguments.push_back(profile);
    if (sssd) arguments.push_back(systemMfaSssdProfile);
    return arguments;
}

std::vector<std::string> systemMfaDisableArguments(bool sssd) {
    std::vector<std::string> arguments{"--disable"};
    for (const auto* profile : {systemMfaBeforeProfile, systemMfaGuardProfile,
                                systemMfaAfterProfile})
        arguments.push_back(profile);
    if (sssd) {
        arguments.push_back(systemMfaSssdProfile);
        arguments.push_back("--enable");
        arguments.push_back("sss");
    }
    return arguments;
}

bool applySystemMfa(const fic::platform::PlatformProfile& platform,
                    const fic::platform::PlatformExecutableResolver& executables,
                    MutationJournal& journal, PamSystemMfaTransactionOptions options,
                    std::string& error) {
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return fail(error, "system MFA is only supported on Debian 13");
    if (!options.runner) options.runner = VerifiedProcessExecutor::execute;
    const auto state = stateDirectory(options);
    const auto profiles = profileDirectory(options);
    PamProviderManagedLock::Handle lock;
    if (!PamProviderManagedLock::acquire(lock, error)) return false;
    if (!journal.usable()) return fail(error, "system MFA journal is not usable");
    if (mfaProfilesPresent(state)) {
        // Idempotent re-apply. The topology must verify; an existing record is
        // only confirmed, never duplicated.
        const auto records = journal.activeRecords(policy);
        if (records.size() > 1)
            return fail(error, "ambiguous system MFA journal provenance");
        if (!verifyDebian13SystemMfa(platform, profiles.string(), error)) return false;
        if (records.empty())
            return fail(error, "system MFA is active without journal provenance");
        const auto& record = records.front();
        return record.status == MutationStatus::Applied ||
               journal.setStatus(record.id, MutationStatus::Applied, error);
    }

    if (!verifySystemMfaPackageProfiles(profiles.string(), error)) return false;
    const bool sssd = sssdActive(state);
    if (sssd && !verifySystemMfaSssdProfile(profiles.string(), state.string(), false, error))
        return false;
    if (!proveDebian13MfaPrerequisites(platform, sssd, error)) return false;

    StateSnapshot snapshot;
    if (!snapshotState(options, snapshot, error)) return false;

    MutationRecord prepared;
    prepared.policy = policy;
    prepared.resource = resource;
    prepared.undo.backend = MutationBackend::Pam;
    UndoDisablePamCapability undo;
    undo.capability = systemMfaPolicy;
    undo.topology = PamTopologyKind::PamAuthUpdate;
    undo.activationIdentifiers = {systemMfaBeforeProfile, systemMfaGuardProfile,
                                  systemMfaAfterProfile};
    if (sssd) undo.activationIdentifiers.push_back(systemMfaSssdProfile);
    prepared.undo.payload = std::move(undo);
    MutationId id = 0;
    if (!journal.prepareMutation(std::move(prepared), id, error)) return false;

    std::string failure;
    if (runPamAuthUpdate(executables, options, systemMfaEnableArguments(sssd), failure) &&
        verifyDebian13SystemMfa(platform, profiles.string(), failure) &&
        (!sssd || verifySystemMfaSssdProfile(profiles.string(), state.string(), true, failure))) {
        return journal.setStatus(id, MutationStatus::Applied, error);
    }
    if (failure.empty()) failure = "system MFA publication was not proven";
    std::string compensation;
    if (!restoreState(snapshot, compensation)) {
        error = failure + "; system MFA compensation failed: " + compensation;
        return false;
    }
    if (!journal.discard(id, compensation))
        error = failure + "; prepared system MFA record retained: " + compensation;
    else
        error = failure;
    return false;
}

bool releaseSystemMfa(const fic::platform::PlatformProfile& platform,
                      const fic::platform::PlatformExecutableResolver& executables,
                      std::uint64_t mutationId, PamSystemMfaTransactionOptions options,
                      bool& changed, std::string& error) {
    changed = false;
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return fail(error, "system MFA is only supported on Debian 13");
    if (!options.runner) options.runner = VerifiedProcessExecutor::execute;
    const auto state = stateDirectory(options);
    const auto profiles = profileDirectory(options);
    PamProviderManagedLock::Handle lock;
    if (!PamProviderManagedLock::acquire(lock, error)) return false;
    if (mutationId == 0) return fail(error, "system MFA release has no journal mutation id");
    if (!mfaProfilesPresent(state))
        return verifySystemMfaPackageProfiles(profiles.string(), error) &&
               verifyDebian13SystemMfaAbsent(platform, profiles.string(), state.string(), error);

    const bool sssd = sssdActive(state);
    StateSnapshot snapshot;
    if (!snapshotState(options, snapshot, error)) return false;
    std::string failure;
    if (runPamAuthUpdate(executables, options, systemMfaDisableArguments(sssd), failure) &&
        verifyDebian13SystemMfaAbsent(platform, profiles.string(), state.string(), failure)) {
        changed = true;
        error.clear();
        return true;
    }
    if (failure.empty()) failure = "system MFA release was not proven";
    std::string compensation;
    if (!restoreState(snapshot, compensation)) {
        error = failure + "; system MFA release compensation failed: " + compensation;
        return false;
    }
    return fail(error, failure);
}

} // namespace fic::identity::pam

