// Authoritative applied MFA state: exact body, activation identity, generation
// and revision semantics, CAS/durability outcomes and fail-closed recovery.
//
// This record is a derived proof of a verified publication, never an
// authentication ticket: a missing or untrusted record only disables grace.
#include "modules/identity_access/pam/PamMfaActivationState.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/integrity/ContentDigest.h>

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace fic::identity::pam;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::string digestOf(const std::string& payload) {
    const auto digest = fic::core::ContentDigest::sha256Hex(payload);
    require(!digest.empty(), "digest helper failed");
    return digest;
}

MfaActivationPaths fixturePaths(const std::filesystem::path& directory) {
    MfaActivationPaths paths;
    paths.file = directory / "mfa-activation.state";
    paths.expectation.owner = ::geteuid();
    paths.expectation.group = ::getegid();
    paths.expectation.exactMode = 0600;
    paths.expectation.forbiddenMode = 0022;
    paths.expectation.maxSize = mfaActivationStateMaxBytes;
    paths.expectation.requireSingleLink = true;
    paths.expectation.parentOwner = ::geteuid();
    paths.expectation.parentGroup = ::getegid();
    paths.expectation.exactParentMode = 0700;
    paths.enforceRootControlledPath = false;
    return paths;
}

void writeRaw(const std::filesystem::path& path, const std::string& body) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << body;
    stream.close();
    require(::chmod(path.c_str(), 0600) == 0, "fixture chmod failed");
}

void testContextLease(const std::filesystem::path& root) {
    const auto directory=root/"context-lease";
    std::filesystem::create_directory(directory);::chmod(directory.c_str(),0700);
    const auto paths=fixturePaths(directory);
    MfaActivationStore store(paths);
    require(store.publishApplied(71,digestOf("context"),1).authoritative,"lease fixture apply");
    const auto before=store.read().state;
    std::string error;
    {
        MfaActivationContextLease first(paths,false,error);
        require(first.held(),error);
        MfaActivationContextLease second(paths,false,error);
        require(second.held(),"parallel shared completion leases conflict");
        require(!store.noteGracePeriod(2).authoritative,"publisher crossed a completion lease");
        const pid_t child=::fork();require(child>=0,"lease fork");
        if(child==0)::_exit(store.publishReleased(71).authoritative?1:0);
        int status=0;require(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,
                             "other process crossed a completion lease");
        require(store.read().state->revision==before->revision,"busy publisher changed state");
    }
    require(store.noteGracePeriod(2).authoritative,"publisher failed after completion released");
    const auto lock=paths.file.string()+".context-lock";
    ::chmod(lock.c_str(),0644);
    MfaActivationContextLease refused(paths,false,error);
    require(!refused.held(),"untrusted context lock adopted");
    struct stat info{};require(::stat(lock.c_str(),&info)==0&&(info.st_mode&07777)==0644,
                               "existing foreign metadata silently repaired");
}

void testBodyContract() {
    const std::string digest = digestOf("payload");
    MfaActivationState state;
    state.activationIdentity = 7;
    state.applied = true;
    state.generation = 1720000000000000000ULL;
    state.revision = 3;
    state.graceMinutes = -1;
    state.graphDigest = digest;
    const std::string body = serializeMfaActivationState(state);
    MfaActivationState parsed;
    std::string error;
    require(parseMfaActivationState(body, parsed, error), error);
    require(parsed.activationIdentity == 7 && parsed.applied &&
                parsed.generation == 1720000000000000000ULL &&
                parsed.revision == 3 && parsed.graceMinutes == -1 &&
                parsed.graphDigest == digest,
            "round trip changed the applied state");

    for (const char* rejected :
         {"",
          "schema=1\n",
          "schema=2\nactivation=1\napplied=1\ngeneration=1\nrevision=0\n"
          "grace=0\ngraph=\n",
          "schema=1\nactivation=0\napplied=0\ngeneration=1\nrevision=0\n"
          "grace=0\ngraph=\n",
          "schema=1\nactivation=1\napplied=2\ngeneration=1\nrevision=0\n"
          "grace=0\ngraph=\n",
          "schema=1\nactivation=1\napplied=0\ngeneration=0\nrevision=0\n"
          "grace=0\ngraph=\n",
          "schema=1\nactivation=1\napplied=0\ngeneration=1\nrevision=0\n"
          "grace=61\ngraph=\n",
          "schema=1\nactivation=1\napplied=0\ngeneration=1\nrevision=0\n"
          "grace=0\ngraph=zz\n",
          "schema=1\nactivation=1\napplied=1\ngeneration=1\nrevision=0\n"
          "grace=0\ngraph=\n"}) {
        MfaActivationState probe;
        std::string probeError;
        require(!parseMfaActivationState(rejected, probe, probeError),
                std::string("untrusted body was accepted: ") + rejected);
    }
    MfaActivationState released;
    require(parseMfaActivationState(
                "schema=1\nactivation=4\napplied=0\ngeneration=9\nrevision=2\n"
                "grace=5\ngraph=\n",
                released, error),
            error);
    require(!released.applied && released.activationIdentity == 4 &&
                released.generation == 9 && released.revision == 2,
            "released body was misparsed");
}

} // namespace

namespace {

// Identity-driven lifecycle: idempotent reapply, configuration-only change, new
// activation, and the audit scenarios (failed release publication, lost or
// corrupt record).
void testActivationLifecycle(const std::filesystem::path& root) {
    const auto directory = root / "lifecycle";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    MfaActivationStore store(fixturePaths(directory));
    const std::string digest = digestOf("profiles-v1");

    require(store.read().status == MfaActivationReadStatus::Missing,
            "an absent activation state must be Missing");

    // Fresh activation (identity 11).
    auto published = store.publishApplied(11, digest, std::nullopt);
    require(published.authoritative &&
                published.outcome == MfaActivationWriteOutcome::Published,
            published.detail);
    const auto first = store.read();
    require(first.status == MfaActivationReadStatus::Valid, first.detail);
    require(first.state->applied && first.state->activationIdentity == 11 &&
                first.state->revision == 0 && first.state->graceMinutes == 0,
            "a fresh activation did not publish the expected record");
    const std::uint64_t firstGeneration = first.state->generation;

    // Idempotent reapply of the SAME activation keeps generation and revision.
    published = store.publishApplied(11, digest, std::nullopt);
    require(published.authoritative, published.detail);
    auto current = store.read();
    require(current.state->generation == firstGeneration &&
                current.state->revision == 0,
            "an idempotent reapply changed generation/revision");

    // Configuration-only change: revision + 1, generation unchanged.
    published = store.publishApplied(11, digest, 5);
    require(published.authoritative, published.detail);
    current = store.read();
    require(current.state->graceMinutes == 5 &&
                current.state->revision == 1 &&
                current.state->generation == firstGeneration,
            "a grace change did not bump only the revision");
    // A reapply without a value keeps the applied setting.
    published = store.publishApplied(11, digestOf("profiles-v2"), std::nullopt);
    require(published.authoritative, published.detail);
    current = store.read();
    require(current.state->graceMinutes == 5 && current.state->revision == 1,
            "a plain reapply reset the applied grace value");
    require(current.state->graphDigest == digestOf("profiles-v2"),
            "a changed graph fingerprint was not recorded");

    // Explicit FULL replaces an old grace window without changing activation.
    published = store.noteGracePeriod(0);
    require(published.authoritative, published.detail);
    current = store.read();
    require(current.state->graceMinutes == 0 &&
                current.state->revision == 2 &&
                current.state->generation == firstGeneration,
            "FULL did not invalidate the previous grace window");

    // A NEW activation (different System MFA transaction identity) always
    // advances the generation, even if the previous record still says applied:
    // this is the failed-release-publication scenario.
    published = store.publishApplied(12, digest, std::nullopt);
    require(published.authoritative, published.detail);
    current = store.read();
    require(current.state->activationIdentity == 12 &&
                current.state->generation > firstGeneration,
            "a new activation reused the previous generation after a failed "
            "release publication");
    const std::uint64_t secondGeneration = current.state->generation;

    // Release keeps generation/revision/identity for the next comparison.
    published = store.publishReleased(12);
    require(published.authoritative, published.detail);
    current = store.read();
    require(!current.state->applied && current.state->graphDigest.empty() &&
                current.state->generation == secondGeneration &&
                current.state->revision == current.state->revision,
            "release did not preserve the activation history");

    // DISABLE -> ENABLE: a new activation with a strictly greater generation.
    published = store.publishApplied(13, digest, std::nullopt);
    require(published.authoritative, published.detail);
    require(store.read().state->generation > secondGeneration,
            "DISABLE -> ENABLE did not advance the generation");
}

} // namespace

namespace {

// A lost or corrupt record must never let a previously used generation come
// back: the fresh activation generation is derived from the boot clock, which
// is strictly larger than any generation this boot could already have used.
void testRecoveryFromLostOrCorruptState(const std::filesystem::path& root) {
    const auto directory = root / "recovery";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    MfaActivationPaths paths = fixturePaths(directory);
    MfaActivationStore store(paths);
    const std::string digest = digestOf("profiles");

    require(store.publishApplied(21, digest, 3).authoritative,
            "recovery fixture activation failed");
    const std::uint64_t previous = store.read().state->generation;

    // The record disappears (tmpfs loss, manual removal): the next activation
    // must not restart from a small counter value that a runtime trust record
    // of this boot could still reference.
    std::filesystem::remove(paths.file);
    auto published = store.publishApplied(22, digest, std::nullopt);
    require(published.authoritative, published.detail);
    const auto recovered = store.read();
    require(recovered.state->generation > previous,
            "a lost activation state reused an older generation");
    require(recovered.state->activationIdentity == 22,
            "the recovered record does not carry the new activation identity");

    // Same for a corrupt body.
    const std::uint64_t beforeCorruption = recovered.state->generation;
    writeRaw(paths.file, "garbage\n");
    require(store.read().status == MfaActivationReadStatus::Corrupt,
            "a corrupt body must be Corrupt");
    published = store.publishApplied(23, digest, std::nullopt);
    require(published.authoritative, published.detail);
    require(store.read().state->generation > beforeCorruption,
            "a corrupt activation state reused an older generation");

    // An unprovable object is never replaced.
    std::filesystem::remove(paths.file);
    require(::symlink("/etc/hostname", paths.file.c_str()) == 0,
            "symlink fixture");
    published = store.publishApplied(24, digest, std::nullopt);
    require(!published.authoritative &&
                published.outcome == MfaActivationWriteOutcome::NotInstalled,
            "a publication succeeded over an unprovable state");
    require(store.read().status == MfaActivationReadStatus::Unreadable,
            "a symlinked state must be Unreadable");
    std::filesystem::remove(paths.file);
}

// CAS and durability: the first creation is exclusive, a concurrent target is
// refused without touching it, and a post-rename directory fsync failure is a
// non-durable publication (visible, but not authoritative on crash).
void testCasAndDurability(const std::filesystem::path& root) {
    const auto directory = root / "cas";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    MfaActivationPaths paths = fixturePaths(directory);
    MfaActivationStore store(paths);
    const std::string digest = digestOf("profiles");

    // Conflict on the very first creation.
    AtomicFileWriter::setPreInstallHookForTests(
        [&paths](const std::string& target) {
            if (target != paths.file.string()) return;
            std::ofstream competitor(paths.file, std::ios::binary | std::ios::trunc);
            competitor << "competitor";
        });
    auto published = store.publishApplied(31, digest, std::nullopt);
    AtomicFileWriter::setPreInstallHookForTests({});
    require(!published.authoritative &&
                published.outcome == MfaActivationWriteOutcome::RefusedConflict,
            "an exclusive creation accepted a concurrent target: " + published.detail);
    require(std::filesystem::file_size(paths.file) == 10,
            "a refused creation replaced the concurrent target");

    // Conflict on replacement of a proven record.
    std::filesystem::remove(paths.file);
    require(store.publishApplied(32, digest, std::nullopt).authoritative,
            "cas fixture activation failed");
    const auto before = store.read();
    AtomicFileWriter::setPreInstallHookForTests(
        [&paths](const std::string& target) {
            if (target != paths.file.string()) return;
            std::ofstream competitor(paths.file, std::ios::binary | std::ios::trunc);
            competitor << "competitor";
        });
    published = store.publishApplied(33, digest, std::nullopt);
    AtomicFileWriter::setPreInstallHookForTests({});
    require(!published.authoritative &&
                published.outcome == MfaActivationWriteOutcome::RefusedConflict,
            "a replacement accepted a concurrent target");
    require(before.state.has_value(), "fixture read failed");

    // Post-rename durability failure: the record is visible and authoritative
    // for the running system, but explicitly non-durable.
    std::filesystem::remove(paths.file);
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [](const std::string&) { return false; });
    published = store.publishApplied(34, digest, std::nullopt);
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    require(published.authoritative &&
                published.outcome == MfaActivationWriteOutcome::InstalledNotDurable,
            "a post-rename fsync failure was not reported as non-durable");
    require(store.read().status == MfaActivationReadStatus::Valid,
            "a non-durable publication is not readable");
}

} // namespace

int main() {
    char pattern[] = "/tmp/fic-mfa-activation-state-XXXXXX";
    const char* created = ::mkdtemp(pattern);
    require(created != nullptr, "mkdtemp failed");
    const std::filesystem::path root(created);
    try {
        testBodyContract();
        testContextLease(root);
        testActivationLifecycle(root);
        testRecoveryFromLostOrCorruptState(root);
        testCasAndDurability(root);
    } catch (const std::exception& failure) {
        std::cerr << "PamMfaActivationStateTests failed: " << failure.what()
                  << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
    std::filesystem::remove_all(root);
    std::cout << "PamMfaActivationStateTests passed\n";
    return 0;
}
