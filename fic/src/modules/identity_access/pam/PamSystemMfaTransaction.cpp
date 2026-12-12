#include "modules/identity_access/pam/PamSystemMfaTransaction.h"

#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamMfaAuthGraph.h"
#include "modules/identity_access/pam/PamTrustedFile.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
#include "modules/identity_access/pam/PamUnlockEnvelopePublication.h"
#include "modules/identity_access/pam/PamUnlockEnvelopeRenderer.h"
#include "modules/identity_access/pam/PamProviderManagedLock.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "rollback/MutationJournal.h"
#include "modules/identity_access/pam/PamConfiguration.h"
#include "rollback/MutationRecord.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/logging/Logger.h>
#include <fic/core/process/VerifiedProcessExecutor.h>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <vector>

namespace fic::identity::pam {
namespace {

namespace fs = std::filesystem;
using namespace fic::rollback;

// Applied proof is derived from the verified System owner publication. A failed
// derived publication is reported separately from the already installed PAM
// effects; it must not silently preserve stale activation/grace authority.
bool approvedUnlockEnvelopes(std::uint64_t id, const MfaAuthGraphPaths &paths, std::string &error) {
    for (const auto &route : unlockEnvelopeRoutes()) {
        const auto outer = readTrustedPamFile(paths.pamServices / route.service, 0644,
                                              mfaAuthGraphFileMaxBytes, error);
        if (outer.status == ::fic::core::SecureStateReadStatus::Missing)
            continue;
        std::uint64_t owner = 0;
        std::string original;
        if (outer.status != ::fic::core::SecureStateReadStatus::Proven ||
            !inspectOwnedUnlockOuterEnvelope(route, outer.content, paths.pamServices, owner,
                                             original, error))
            return false;
        if (owner) {
            if (owner != id) {
                error = "unlock projection has foreign System owner";
                return false;
            }
            const auto proof =
                verifyUnlockOuterEnvelope(route, original, outer.content, paths, paths.pamServices);
            if (!proof.ok) {
                error = proof.detail;
                return false;
            }
        } else if(!route.rootDm) {
            for (const auto &entry : std::vector<std::pair<fs::path, std::string>>{
                     {paths.unlockEnvelopes / route.service, unlockFullEnvelopeBody},
                     {paths.unlockPasswordEnvelopes / route.service, unlockPasswordEnvelopeBody}}) {
                const auto read =
                    readTrustedPamFile(entry.first, 0644, mfaAuthGraphFileMaxBytes, error);
                if (read.status != ::fic::core::SecureStateReadStatus::Missing) {
                    error = "unapproved legacy private envelope: " + entry.first.string();
                    return false;
                }
            }
        }
    }
    return true;
}

MfaAuthGraphPaths authGraphPaths(const PamSystemMfaTransactionOptions& options) {
    MfaAuthGraphPaths paths = MfaAuthGraphPaths::production();
    // Fixture transactions must describe their own resources; production call
    // sites leave both directories empty and get the real Debian layout.
    if (!options.profileDirectory.empty()) paths.packageProfiles = options.profileDirectory;
    if (!options.configDirectory.empty()) {
        paths.pamServices = options.configDirectory;
        paths.vendorPamServices.clear();
    }
    return paths;
}

bool publishAppliedActivationState(std::uint64_t activationIdentity,
                                   const std::filesystem::path &activationStateFile,
                                   const MfaAuthGraphPaths &graphPaths, std::int64_t graceMinutes,
                                   std::string &error) {
    if (activationStateFile.empty())
        return true;
    MfaActivationPaths paths = MfaActivationPaths::production();
    paths.file = activationStateFile;
    MfaActivationStore store(std::move(paths));
    // The fingerprint covers the ACTUAL auth resources this publication proved
    // (packaged profiles, live shared chain, outer services, private envelopes):
    // a later trusted reader re-reads the same files and detects any change.
    MfaAuthGraphSnapshot snapshot;
    std::string graphError;
    // The canonical producer must know the private envelopes too: their exact
    // bodies carry the root-only skip/receipt semantics, so a published
    // fingerprint may only be issued for bodies we approved.
    std::string envelopeError;
    std::string digest;
    if (!approvedUnlockEnvelopes(activationIdentity, graphPaths, envelopeError)) {
        graphError = envelopeError;
    } else if (readMfaAuthGraphSnapshot(graphPaths, snapshot, graphError)) {
        digest = mfaAuthGraphDigest(snapshot);
    }
    if (digest.empty()) {
        const auto released = store.publishReleased(activationIdentity);
        error =
            "PAM MFA effects are present, but approved graph publication failed: " + graphError +
            "; invalidation " +
            (released.authoritative ? std::string("published") : "failed: " + released.detail);
        Logger::log(error, logLevel::ERROR, "pam");
        return false;
    }
    const auto previous = store.read();
    if (previous.status == MfaActivationReadStatus::Valid && previous.state->applied &&
        previous.state->activationIdentity != activationIdentity) {
        const auto invalidated = store.publishReleased(activationIdentity);
        if (invalidated.outcome != MfaActivationWriteOutcome::Published) {
            error =
                "PAM MFA effects are present; cannot durably invalidate previous graph proof: " +
                invalidated.detail;
            return false;
        }
    }
    // One existing publication atomically binds the validated value to the
    // verified graph. For an unchanged activation/graph this only revises Grace,
    // preserving generation and every session's last-full-MFA timestamp.
    const bool unchangedGraph = previous.status == MfaActivationReadStatus::Valid &&
        previous.state->applied && previous.state->activationIdentity == activationIdentity &&
        previous.state->graphDigest == digest;
    const auto published = store.publishApplied(activationIdentity, digest, graceMinutes);
    if (!published.authoritative) {
        if (unchangedGraph) {
            error = "MFA topology remains applied, but desired Grace value was not published: " +
                    published.detail;
            return false;
        }
        const auto released = store.publishReleased(activationIdentity);
        error = "PAM MFA effects are present, but applied proof publication failed: " +
                published.detail + "; invalidation " +
                (released.authoritative ? std::string("published") : "failed: " + released.detail);
        Logger::log(error, logLevel::ERROR, "pam");
        return false;
    }
    if (published.outcome == MfaActivationWriteOutcome::InstalledNotDurable)
        Logger::log("MFA activation state: " + published.detail, logLevel::WARN, "pam");
    return true;
}

// Must complete durably BEFORE a new activation or release can change PAM.
// A failed invalidation forbids the physical mutation; logging after two failed
// writes is not a fence against an older valid record with identical graph bytes.
bool invalidateBeforeMutation(std::uint64_t id, const PamSystemMfaTransactionOptions &options,
                              std::string &error) {
    if (options.activationStateFile.empty())
        return true;
    auto paths = MfaActivationPaths::production();
    paths.file = options.activationStateFile;
    MfaActivationStore store(paths);
    const auto invalidated = store.publishReleased(id);
    if (invalidated.outcome == MfaActivationWriteOutcome::Published)
        return true;
    error =
        "PAM mutation was not started: previous applied proof could not be durably invalidated: " +
        invalidated.detail;
    return false;
}

void publishReleasedActivationState(std::uint64_t activationIdentity,
                                    const std::filesystem::path& activationStateFile) {
    if (activationStateFile.empty()) return;
    MfaActivationPaths paths = MfaActivationPaths::production();
    paths.file = activationStateFile;
    MfaActivationStore store(std::move(paths));
    const auto released = store.publishReleased(activationIdentity);
    if (!released.authoritative)
        Logger::log("MFA activation release state failed: " + released.detail +
                        "; the record is invalidated by the next activation",
                    logLevel::ERROR, "pam");
}

constexpr char kDefaultStateDirectory[] = "/var/lib/pam";
constexpr char kDefaultConfigDirectory[] = "/etc/pam.d";
constexpr char kDefaultProfileDirectory[] = "/usr/share/pam-configs";

const PolicyRef policy{"IDENTITY_ACCESS", "PAM", systemMfaPolicy};
const std::string resource = std::string("capability/") + systemMfaPolicy;

bool fail(std::string& error, const std::string& message) {
    error = message;
    return false;
}

std::string processFailure(const ProcessResult& result) {
    if (!result.error.empty()) return result.error;
    if (result.timedOut) return "pam-auth-update timed out";
    std::string detail = "pam-auth-update exited with code " +
                         std::to_string(result.exitCode);
    if (!result.standardError.empty()) detail += ": " + result.standardError;
    if (!result.standardOutput.empty()) detail += " [stdout: " + result.standardOutput + "]";
    return detail;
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

std::vector<fs::path> transactionPaths(const PamSystemMfaTransactionOptions& options) {
    const auto state = stateDirectory(options);
    const auto config = configDirectory(options);
    return {state / "auth", state / "account", state / "password", state / "session",
            state / "session-noninteractive", state / "seen", config / "common-auth",
            config / "common-account", config / "common-password", config / "common-session",
            config / "common-session-noninteractive"};
}

bool readSelection(const fs::path& state, std::set<std::string>& selection,
                   std::string& error) {
    selection.clear();
    std::string content;
    if (!readPlain(state / "auth", content))
        return fail(error, "pam-auth-update auth selection cannot be read");
    std::istringstream lines(content);
    for (std::string line; std::getline(lines, line);) {
        const std::string prefix = "Module: ";
        if (line.compare(0, prefix.size(), prefix) == 0) selection.insert(line.substr(prefix.size()));
    }
    error.clear();
    return true;
}

struct FileFingerprint {
    fs::path path;
    bool existed = false;
    AtomicTargetState state;
};

using Snapshot = std::vector<FileFingerprint>;

// Exact pre-transaction state. It is used for conflict detection and for
// proving that a semantic compensation really restored the original bytes and
// metadata. FIC never writes this snapshot back over an unknown state.
bool captureSnapshot(const PamSystemMfaTransactionOptions& options, Snapshot& snapshot,
                     std::string& error) {
    snapshot.clear();
    for (const auto& path : transactionPaths(options)) {
        std::error_code ec;
        const auto status = fs::symlink_status(path, ec);
        if (ec && ec != std::errc::no_such_file_or_directory)
            return fail(error, "cannot inspect PAM transaction path " + path.string());
        FileFingerprint fingerprint;
        fingerprint.path = path;
        if (!fs::exists(status)) {
            snapshot.push_back(std::move(fingerprint));
            continue;
        }
        if (!fs::is_regular_file(status))
            return fail(error, "PAM transaction path is not a regular file: " + path.string());
        std::string captureError;
        if (!AtomicFileWriter::captureTargetState(path.string(), fingerprint.state,
                                                  &captureError))
            return fail(error, "cannot capture PAM transaction state " + path.string() +
                                   ": " + captureError);
        if (fingerprint.state.owner != 0 || (fingerprint.state.mode & 0022) != 0)
            return fail(error, "PAM transaction file is not root-private: " + path.string());
        fingerprint.existed = true;
        snapshot.push_back(std::move(fingerprint));
    }
    error.clear();
    return true;
}

bool snapshotMatches(const Snapshot& snapshot, std::string& error) {
    for (const auto& entry : snapshot) {
        std::error_code ec;
        const auto status = fs::symlink_status(entry.path, ec);
        if (ec && ec != std::errc::no_such_file_or_directory)
            return fail(error, "cannot re-inspect " + entry.path.string());
        if (!entry.existed) {
            if (fs::exists(status))
                return fail(error, "unexpected object appeared at " + entry.path.string());
            continue;
        }
        if (!fs::exists(status))
            return fail(error, "transaction file disappeared: " + entry.path.string());
        AtomicTargetState current;
        std::string captureError;
        if (!AtomicFileWriter::captureTargetState(entry.path.string(), current, &captureError))
            return fail(error, "cannot re-capture " + entry.path.string() + ": " + captureError);
        if (current.content != entry.state.content || current.mode != entry.state.mode ||
            current.owner != entry.state.owner || current.group != entry.state.group)
            return fail(error, "transaction file changed after compensation: " +
                                   entry.path.string());
    }
    error.clear();
    return true;
}

bool runPamAuthUpdate(const fic::platform::PlatformExecutableResolver& executables,
                      PamSystemMfaTransactionOptions& options,
                      const std::vector<std::string>& arguments, std::string& error) {
    fs::path executable;
    if (!executables.resolve(fic::platform::ExecutableId::PamAuthUpdate, executable, error))
        return fail(error, "preflight: pam-auth-update executable unavailable: " + error);
    ProcessOptions processOptions;
    processOptions.timeout = std::chrono::seconds(60);
    processOptions.clearEnvironment = true;
    // pam-auth-update drives debconf during generation and may invoke system
    // helpers; the daemon runs with a cleared environment, so the
    // noninteractive frontend and a minimal PATH must be explicit.
    processOptions.environment = {{"DEBIAN_FRONTEND", "noninteractive"},
                                  {"PATH", "/usr/sbin:/usr/bin:/sbin:/bin"}};
    const ProcessResult result = options.runner(executable.string(), arguments, processOptions);
    if (!result.success()) return fail(error, "pam-auth-update: " + processFailure(result));
    error.clear();
    return true;
}

} // namespace

namespace {

std::set<std::string> mfaDomain(bool sssd) {
    std::set<std::string> domain{systemMfaBeforeProfile, systemMfaGuardProfile,
                                 systemMfaAfterProfile};
    if (sssd) domain.insert(systemMfaSssdProfile);
    return domain;
}

std::set<std::string> expectedSelectionAfterEnable(const std::set<std::string>& original,
                                                   bool sssd) {
    std::set<std::string> expected = original;
    expected.erase("sss");
    for (const auto& profile : mfaDomain(sssd)) expected.insert(profile);
    return expected;
}

bool recordMatchesDomain(const MutationRecord& record, bool sssd, std::string& error) {
    const auto* undo = std::get_if<UndoDisablePamCapability>(&record.undo.payload);
    std::vector<std::string> expected{systemMfaBeforeProfile, systemMfaGuardProfile,
                                      systemMfaAfterProfile};
    if (sssd) expected.push_back(systemMfaSssdProfile);
    if (record.id == 0 || record.undo.backend != MutationBackend::Pam ||
        record.resource != resource || undo == nullptr ||
        undo->capability != systemMfaPolicy ||
        undo->topology != PamTopologyKind::PamAuthUpdate ||
        undo->activationIdentifiers != expected)
        return fail(error, "system MFA journal provenance differs from the observed domain");
    error.clear();
    return true;
}

enum class CompensationResult { Restored, NotNeeded, Conflict, Failed };

// Semantic compensation: the selection is restored to the proven original,
// then the effective state must equal the pre-transaction snapshot. FIC never
// writes captured bytes over a state it cannot attribute to this transaction.
CompensationResult compensate(const fic::platform::PlatformProfile& platform,
                              const fic::platform::PlatformExecutableResolver& executables,
                              PamSystemMfaTransactionOptions& options,
                              const Snapshot& snapshot,
                              const std::set<std::string>& originalSelection,
                              const std::set<std::string>& newSelection,
                              std::string& failure) {
    std::set<std::string> current;
    std::string error;
    if (!readSelection(stateDirectory(options), current, error))
        return CompensationResult::Failed;
    if (current == originalSelection) {
        if (!snapshotMatches(snapshot, error))
            return CompensationResult::Conflict;
        failure = "no selection change was published; nothing to compensate";
        return CompensationResult::NotNeeded;
    }
    if (current != newSelection) {
        failure = "external selection change detected; automatic compensation refused";
        return CompensationResult::Conflict;
    }
    // Never force-overwrite: if pam-auth-update cannot restore the proven
    // original selection without --force, compensation must fail closed so a
    // third-party local modification is preserved. The postcondition below
    // re-proves the exact pre-transaction state.
    std::vector<std::string> arguments{"--disable"};
    for (const auto& profile : newSelection)
        if (originalSelection.count(profile) == 0) arguments.push_back(profile);
    arguments.push_back("--enable");
    for (const auto& profile : originalSelection) arguments.push_back(profile);
    if (!runPamAuthUpdate(executables, options, arguments, error)) {
        failure = "compensation " + error;
        return CompensationResult::Failed;
    }
    std::set<std::string> restored;
    if (!readSelection(stateDirectory(options), restored, error) ||
        restored != originalSelection) {
        failure = "compensation did not restore the original profile selection";
        return CompensationResult::Failed;
    }
    if (!verifyDebian13SystemMfaAbsent(platform, profileDirectory(options).string(),
                                       stateDirectory(options).string(), error)) {
        failure = "compensation postcondition failed: " + error;
        return CompensationResult::Failed;
    }
    if (!snapshotMatches(snapshot, error)) return CompensationResult::Conflict;
    failure.clear();
    return CompensationResult::Restored;
}

bool confirmPreparedOrApply(const MutationRecord& record, MutationJournal& journal,
                            std::string& error) {
    if (record.status == MutationStatus::Applied) return true;
    return journal.setStatus(record.id, MutationStatus::Applied, error);
}

} // namespace

std::vector<std::string> systemMfaEnableArguments(bool sssd) {
    std::vector<std::string> arguments;
    if (sssd) {
        arguments.push_back("--disable");
        arguments.push_back("sss");
    }
    arguments.push_back("--enable");
    for (const auto& profile : mfaDomain(sssd)) arguments.push_back(profile);
    return arguments;
}

std::vector<std::string> systemMfaDisableArguments(bool sssd) {
    std::vector<std::string> arguments{"--disable"};
    for (const auto& profile : mfaDomain(sssd)) arguments.push_back(profile);
    if (sssd) {
        arguments.push_back("--enable");
        arguments.push_back("sss");
    }
    return arguments;
}


bool preflightSystemMfaRelease(const fic::platform::PlatformProfile& platform,
    const MutationRecord& record, std::string& error) {
    const auto* undo = std::get_if<UndoDisablePamCapability>(&record.undo.payload);
    const bool sssd = undo && std::find(undo->activationIdentifiers.begin(),
        undo->activationIdentifiers.end(), systemMfaSssdProfile) != undo->activationIdentifiers.end();
    if (!recordMatchesDomain(record, sssd, error)) return false;
    const auto state = inspectSystemMfa(platform, kDefaultProfileDirectory, kDefaultStateDirectory);
    if (state.state == PamSystemMfaState::Present) return state.sssdDerivative == sssd ||
        fail(error, "system MFA journal domain differs from the active provider");
    if (verifyDebian13SystemMfa(platform, kDefaultProfileDirectory, kDefaultStateDirectory, error,
                                record.id))
        return true; // bounded own partial outer publication can be released
    if (sssd && state.mfaSelectionCount == 0 && !state.sssdDerivative &&
        state.state != PamSystemMfaState::Unprovable) return true;
    if (verifySystemMfaReleased(platform, kDefaultProfileDirectory, kDefaultStateDirectory,
                               undo->activationIdentifiers, error)) return true;
    return fail(error, "system MFA release is unprovable: " + state.detail + "; " + error);
}

bool proveSystemMfaFaillockCompatibility(const fic::platform::PlatformProfile& platform,
    const MutationRecord& record, std::optional<fic::platform::PamFaillockStrategy> requested,
    std::string& error) {
    if (!preflightSystemMfaRelease(platform,record,error)) return false;
    const auto state=inspectSystemMfa(platform,kDefaultProfileDirectory,kDefaultStateDirectory);
    if (state.state!=PamSystemMfaState::Present)
        return fail(error,"active System MFA topology is unproven: "+state.detail);
    PamConfiguration configuration(platform.pam);
    PamEffectiveStack stack;
    if (!configuration.buildEffectiveStack("common-auth",PamManagementGroup::Auth,stack,error)) return false;
    const auto hasFaillock=[](const auto& self,const auto& entries)->bool {
        for (const auto& entry:entries)
            if (entry.rule.module=="pam_faillock.so" || self(self,entry.substack)) return true;
        return false;
    };
    std::optional<fic::platform::PamFaillockStrategy> current;
    if (hasFaillock(hasFaillock,stack.entries)) {
        current=detectPamFaillockStrategy(stack,error);
        if (!current) return false;
    }
    return current==requested || fail(error,"requested faillock differs from proven active System MFA topology");
}

bool applySystemMfa(const fic::platform::PlatformProfile& platform,
                    const fic::platform::PlatformExecutableResolver& executables,
                    MutationJournal& journal, PamSystemMfaTransactionOptions options,
                    std::string& error) {
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return fail(error, "preflight: system MFA is only supported on Debian 13");
    if (options.unlockGraceMinutes < -1 || options.unlockGraceMinutes > 60)
        return fail(error, "preflight: invalid desired unlock Grace value");
    if (!options.runner) options.runner = VerifiedProcessExecutor::execute;
    PamProviderManagedLock::Handle lock;
    if (!PamProviderManagedLock::acquire(lock, error))
        return fail(error, "preflight: " + error);
    if (!journal.usable()) return fail(error, "journal: system MFA journal is not usable");

    const auto profiles = profileDirectory(options).string();
    const auto state = stateDirectory(options).string();
    const auto inspection = inspectSystemMfa(platform, profiles, state);
    if (inspection.state == PamSystemMfaState::Unprovable)
        return fail(error, "preflight: system MFA state is unprovable: " + inspection.detail);

    std::set<std::string> selection;
    if (!readSelection(stateDirectory(options), selection, error))
        return fail(error, "preflight: " + error);
    const bool stockSss = selection.count("sss") != 0;
    const bool derivative = selection.count(systemMfaSssdProfile) != 0;
    if (stockSss && derivative)
        return fail(error,
                    "preflight: both stock and FIC derivative SSSD profiles are selected");
    const bool sssd = stockSss || derivative;

    const auto records = journal.activeRecords(policy);
    if (records.size() > 1)
        return fail(error, "journal: ambiguous system MFA provenance");

    if (inspection.state == PamSystemMfaState::Present) {
        // Repeated apply: inspectSystemMfa already ran the full active
        // verifier (package profiles, selection, derivative, TOTP/NSS/SSSD
        // prerequisites, effective graph and faillock invariants).
        if (records.empty())
            return fail(error, "journal: system MFA is active without provenance");
        if (!recordMatchesDomain(records.front(), inspection.sssdDerivative, error)) return false;
        if (options.preflightOnly) return true;
        if (!confirmPreparedOrApply(records.front(), journal, error))
            return fail(error, "journal: " + error);
        if (options.publishUnlockTransactions) {
            bool changes = false;
            if (!preflightUnlockEnvelopePublication(records.front().id, authGraphPaths(options),
                                                    changes, error) ||
                !publishUnlockEnvelopes(records.front().id, authGraphPaths(options), error))
                return false;
        }
        return publishAppliedActivationState(records.front().id, options.activationStateFile,
                                             authGraphPaths(options), options.unlockGraceMinutes, error);
    }
    if (inspection.state == PamSystemMfaState::Partial)
        return fail(error, "preflight: system MFA state is partial or inconsistent: " +
                               inspection.detail);
    if (!records.empty())
        return fail(error,
                    "journal: system MFA provenance exists without active resources");

    if (!verifySystemMfaPackageProfiles(profiles, error))
        return fail(error, "preflight: " + error);
    if (!verifySystemMfaUnlockResources(platform, error))
        return fail(error, "preflight: " + error);
    if (sssd && !verifySystemMfaSssdProfile(profiles, state, false, error))
        return fail(error, "preflight: " + error);
    if (!proveDebian13MfaPrerequisites(platform, sssd, error))
        return fail(error, "preflight: " + error);

    Snapshot snapshot;
    if (!captureSnapshot(options, snapshot, error)) return fail(error, "preflight: " + error);

    if (options.preflightOnly) return true;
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
    if (!journal.prepareMutation(std::move(prepared), id, error))
        return fail(error, "journal: " + error);

    if (!invalidateBeforeMutation(id, options, error)) {
        std::string discardError;
        if (!journal.discard(id, discardError))
            error += "; Prepared record retained: " + discardError;
        return false;
    }
    std::string failure;
    if (runPamAuthUpdate(executables, options, systemMfaEnableArguments(sssd), failure) &&
        verifyDebian13SystemMfa(platform, profiles, state, failure)) {
        if (options.publishUnlockTransactions &&
            !publishUnlockEnvelopes(id, authGraphPaths(options), error)) {
            error = "System MFA profiles are applied; unlock projection publication failed; "
                    "Prepared owner retained: " +
                    error;
            return false;
        }
        if (journal.setStatus(id, MutationStatus::Applied, error)) {
            return publishAppliedActivationState(id, options.activationStateFile,
                                                 authGraphPaths(options), options.unlockGraceMinutes, error);
        }
        // The system mutation IS published. The existing recovery contract
        // keeps the Prepared record for later confirmation; never compensate
        // just because the journal could not be updated.
        error = "journal: system MFA was published but the Applied status could not be "
                "recorded; Prepared record retained for confirmation: " + error;
        return false;
    }
    if (failure.empty()) failure = "postcondition: publication was not proven";
    std::string compensation;
    const CompensationResult result =
        compensate(platform, executables, options, snapshot, selection,
                   expectedSelectionAfterEnable(selection, sssd), compensation);
    if (result == CompensationResult::Restored || result == CompensationResult::NotNeeded) {
        std::string discardError;
        if (!journal.discard(id, discardError))
            error = failure + "; compensation: " + compensation +
                    "; journal: prepared record retained: " + discardError;
        else
            error = failure + " (" + compensation + ")";
        return false;
    }
    error = failure + "; compensation: " + compensation +
            (result == CompensationResult::Conflict
                 ? "; prepared journal record retained for conflict resolution"
                 : "; prepared journal record retained");
    return false;
}


bool reviseSystemMfaUnlockGrace(const fic::platform::PlatformProfile& platform,
    MutationJournal& journal, std::int64_t graceMinutes, std::string& error) {
    error.clear();
    if (platform.id != "debian-13" || graceMinutes < -1 || graceMinutes > 60)
        return fail(error, "invalid platform or desired unlock Grace value");
    PamProviderManagedLock::Handle lock;
    if (!PamProviderManagedLock::acquire(lock, error)) return false;
    if (!journal.usable()) return fail(error, "System Grace requires a healthy journal");
    const auto records = journal.activeRecords(policy);
    if (records.size() != 1 || records.front().status != MutationStatus::Applied)
        return fail(error, "System Grace requires one completely applied System owner");
    const auto inspection = inspectSystemMfa(platform, kDefaultProfileDirectory, kDefaultStateDirectory);
    if (inspection.state != PamSystemMfaState::Present ||
        !recordMatchesDomain(records.front(), inspection.sssdDerivative, error))
        return fail(error, "System Grace requires the existing verified topology: " + inspection.detail + "; " + error);
    MfaActivationStore store(MfaActivationPaths::production());
    const auto before = store.read();
    if (before.status != MfaActivationReadStatus::Valid || !before.state->applied ||
        before.state->activationIdentity != records.front().id)
        return fail(error, "System Grace requires a proven applied activation");
    const auto paths = MfaAuthGraphPaths::production();
    MfaAuthGraphSnapshot graph;
    if (!approvedUnlockEnvelopes(records.front().id, paths, error) ||
        !readMfaAuthGraphSnapshot(paths, graph, error)) return false;
    if (mfaAuthGraphDigest(graph) != before.state->graphDigest)
        return fail(error, "System Grace cannot revise a changed graph; full MFA reconcile required");
    // Existing EX context lease/CAS; no topology publication or new graph proof.
    const auto published = store.noteGracePeriod(graceMinutes);
    if (!published.authoritative)
        return fail(error, "desired Grace value was not published: " + published.detail);
    if (published.outcome == MfaActivationWriteOutcome::InstalledNotDurable)
        Logger::log("MFA activation state: " + published.detail, logLevel::WARN, "pam");
    return true;
}

bool releaseSystemMfa(const fic::platform::PlatformProfile& platform,
                      const fic::platform::PlatformExecutableResolver& executables,
                      std::uint64_t mutationId,
                      const std::vector<std::string>& journalDomain,
                      PamSystemMfaTransactionOptions options, bool& changed,
                      std::string& error) {
    changed = false;
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return fail(error, "preflight: system MFA is only supported on Debian 13");
    if (!options.runner) options.runner = VerifiedProcessExecutor::execute;
    PamProviderManagedLock::Handle lock;
    if (!PamProviderManagedLock::acquire(lock, error))
        return fail(error, "preflight: " + error);
    if (mutationId == 0)
        return fail(error, "journal: system MFA release has no mutation id");
    const std::set<std::string> domain(journalDomain.begin(), journalDomain.end());
    const std::set<std::string> allowed{systemMfaBeforeProfile, systemMfaGuardProfile,
                                        systemMfaAfterProfile, systemMfaSssdProfile};
    if (domain.empty() ||
        !std::includes(allowed.begin(), allowed.end(), domain.begin(), domain.end()) ||
        domain.count(systemMfaBeforeProfile) == 0 ||
        domain.count(systemMfaGuardProfile) == 0 ||
        domain.count(systemMfaAfterProfile) == 0)
        return fail(error, "journal: unexpected system MFA activation domain");
    const bool derivativeDomain = domain.count(systemMfaSssdProfile) != 0;
    if (!invalidateBeforeMutation(mutationId, options, error))
        return false;

    const auto profiles = profileDirectory(options).string();
    const auto state = stateDirectory(options).string();
    std::set<std::string> selectionBefore;
    if (!readSelection(stateDirectory(options), selectionBefore, error))
        return fail(error, "release: " + error);

    const auto released = [&](std::string& reason) {
        return verifySystemMfaReleased(platform, profiles, state, journalDomain, reason);
    };
    const auto preserveSelection = [&](std::string& reason) {
        std::set<std::string> selectionAfter;
        if (!readSelection(stateDirectory(options), selectionAfter, reason)) return false;
        std::set<std::string> expected = selectionBefore;
        for (const auto& profile : domain) expected.erase(profile);
        if (derivativeDomain) expected.insert("sss");
        if (selectionAfter != expected) {
            reason = "third-party profile selection change during release";
            return false;
        }
        return true;
    };
    const auto restoreStockSssd = [&](std::string& reason) {
        if (!runPamAuthUpdate(executables, options, {"--enable", "sss"}, reason))
            return false;
        return released(reason) && preserveSelection(reason);
    };

    bool unlockChanged = false;
    if (!releaseUnlockEnvelopes(mutationId, authGraphPaths(options), unlockChanged, error))
        return fail(error, "release: unlock projection retained: " + error);
    changed = unlockChanged;
    const auto inspection = inspectSystemMfa(platform, profiles, state);
    if (inspection.state == PamSystemMfaState::Unprovable)
        return fail(error, "release: system MFA state is unprovable: " + inspection.detail);

    if (inspection.state == PamSystemMfaState::Absent) {
        std::string reason;
        if (released(reason)) {
            publishReleasedActivationState(mutationId, options.activationStateFile);
            return true;
        }
        if (derivativeDomain && inspection.mfaSelectionCount == 0 &&
            !inspection.sssdDerivative) {
            // Partial release already removed the MFA profiles but did not
            // restore the stock provider: complete it.
            if (restoreStockSssd(reason)) {
                changed = true;
                publishReleasedActivationState(mutationId, options.activationStateFile);
                return true;
            }
        }
        return fail(error, "release: absence is not a proven release for this domain: " +
                               reason);
    }
    if (inspection.state == PamSystemMfaState::Partial) {
        if (derivativeDomain && inspection.mfaSelectionCount == 0 &&
            !inspection.sssdDerivative) {
            std::string reason;
            if (restoreStockSssd(reason)) {
                changed = true;
                publishReleasedActivationState(mutationId, options.activationStateFile);
                return true;
            }
            return fail(error, "release: partial SSSD release could not be restored: " +
                                   reason);
        }
        return fail(error, "release: partial or inconsistent state; no destructive release: " +
                               inspection.detail);
    }
    if (inspection.sssdDerivative != derivativeDomain)
        return fail(error,
                    "release: observed SSSD domain differs from the journal activation domain");

    std::vector<std::string> arguments{"--disable"};
    for (const auto& profile : domain)
        if (selectionBefore.count(profile) != 0) arguments.push_back(profile);
    if (derivativeDomain && selectionBefore.count("sss") == 0) {
        arguments.push_back("--enable");
        arguments.push_back("sss");
    }
    std::string failure;
    if (runPamAuthUpdate(executables, options, arguments, failure)) {
        std::string reason;
        if (released(reason) && preserveSelection(reason)) {
            changed = true;
            publishReleasedActivationState(mutationId, options.activationStateFile);
            return true;
        }
        failure = reason;
    }
    // Post-error / partial-mutation reconciliation: the command may have
    // already removed the derivative without restoring the stock provider.
    if (derivativeDomain) {
        std::string reason;
        const auto after = inspectSystemMfa(platform, profiles, state);
        if (after.mfaSelectionCount == 0 && !after.sssdDerivative &&
            restoreStockSssd(reason)) {
            changed = true;
            publishReleasedActivationState(mutationId, options.activationStateFile);
            return true;
        }
    }
    const auto after = inspectSystemMfa(platform, profiles, state);
    return fail(error, "release: " + (failure.empty() ? std::string("not proven") : failure) +
                           "; state: " + after.detail +
                           "; journal provenance retained");
}

} // namespace fic::identity::pam
