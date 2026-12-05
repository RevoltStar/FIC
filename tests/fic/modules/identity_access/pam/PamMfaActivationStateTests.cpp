// Authoritative applied MFA state: exact body, durability, and the
// generation/revision rules the coordinator must provide.
//
// This record is a derived proof of a verified publication, never an
// authentication ticket: a missing or untrusted record only disables unlock
// grace.
#include "modules/identity_access/pam/PamMfaActivationState.h"

#include <fic/core/integrity/ContentDigest.h>

#include <sys/stat.h>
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

} // namespace

namespace {

void testBodyContract() {
    const std::string digest = digestOf("payload");
    MfaActivationState state;
    state.applied = true;
    state.generation = 7;
    state.revision = 3;
    state.graceMinutes = -1;
    state.graphDigest = digest;
    const std::string body = serializeMfaActivationState(state);
    MfaActivationState parsed;
    std::string error;
    require(parseMfaActivationState(body, parsed, error), error);
    require(parsed.applied && parsed.generation == 7 && parsed.revision == 3 &&
                parsed.graceMinutes == -1 && parsed.graphDigest == digest,
            "round trip changed the applied state");

    for (const char* rejected :
         {"", "schema=1\n", "schema=2\napplied=1\ngeneration=1\nrevision=0\n"
                            "grace=0\ngraph=\n",
          "schema=1\napplied=2\ngeneration=1\nrevision=0\ngrace=0\ngraph=\n",
          "schema=1\napplied=0\ngeneration=0\nrevision=0\ngrace=0\ngraph=\n",
          "schema=1\napplied=0\ngeneration=1\nrevision=0\ngrace=61\ngraph=\n",
          "schema=1\napplied=0\ngeneration=1\nrevision=0\ngrace=0\ngraph=zz\n",
          "schema=1\napplied=1\ngeneration=1\nrevision=0\ngrace=0\ngraph=\n",
          "schema=1\napplied=1\ngeneration=1\nrevision=0\ngrace=0\n"
          "graph=" /* applied without a digest */}) {
        MfaActivationState probe;
        std::string probeError;
        require(!parseMfaActivationState(rejected, probe, probeError),
                std::string("untrusted body was accepted: ") + rejected);
    }
    // A released body carries no digest and is valid.
    MfaActivationState released;
    require(parseMfaActivationState(
                "schema=1\napplied=0\ngeneration=4\nrevision=2\ngrace=5\n"
                "graph=\n",
                released, error),
            error);
    require(!released.applied && released.generation == 4 &&
                released.revision == 2 && released.graceMinutes == 5,
            "released body was misparsed");
}


void testStoreLifecycle(const std::filesystem::path& root) {
    const auto directory = root / "activation";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    MfaActivationStore store(fixturePaths(directory));
    const std::string digest = digestOf("profiles");

    auto read = store.read();
    require(read.status == MfaActivationReadStatus::Missing,
            "an absent activation state must be Missing");

    std::string error;
    require(store.publishApplied(digest, 0, error), error);
    read = store.read();
    require(read.status == MfaActivationReadStatus::Valid, read.detail);
    require(read.state->applied && read.state->generation == 1 &&
                read.state->revision == 0 && read.state->graceMinutes == 0 &&
                read.state->graphDigest == digest,
            "first publication did not start generation 1");

    // An idempotent reapply MUST keep the generation: otherwise every reapply
    // would silently invalidate a correct trust record.
    require(store.publishApplied(digest, 0, error), error);
    require(store.read().state->generation == 1,
            "an idempotent reapply changed the generation");

    // Changing the applied grace value bumps the configuration revision only.
    bool changed = false;
    require(store.noteGracePeriod(5, changed, error), error);
    require(changed, "a changed grace value did not bump the revision");
    read = store.read();
    require(read.state->graceMinutes == 5 && read.state->revision == 1 &&
                read.state->generation == 1,
            "the grace revision update changed the wrong fields");
    require(store.noteGracePeriod(5, changed, error), error);
    require(!changed && store.read().state->revision == 1,
            "an unchanged grace value bumped the revision");

    // Release keeps generation/revision and clears the approved graph.
    require(store.publishReleased(error), error);
    read = store.read();
    require(!read.state->applied && read.state->graphDigest.empty() &&
                read.state->generation == 1 && read.state->revision == 1,
            "release did not preserve the generation/revision");
    // Re-enable after a release starts a NEW generation.
    require(store.publishApplied(digest, 5, error), error);
    require(store.read().state->generation == 2,
            "DISABLE -> ENABLE did not start a new activation generation");
}

void testStoreRejectsUntrustedState(const std::filesystem::path& root) {
    const auto directory = root / "untrusted";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    MfaActivationPaths paths = fixturePaths(directory);
    MfaActivationStore store(paths);
    const std::string digest = digestOf("profiles");
    std::string error;

    // The digest must be a canonical sha256 fingerprint.
    require(!store.publishApplied("not-a-digest", 0, error),
            "a malformed graph digest was accepted");
    require(!store.publishApplied(digest, 61, error),
            "an out-of-range grace value was accepted");
    require(store.read().status == MfaActivationReadStatus::Missing,
            "a rejected publication created state");

    writeRaw(paths.file, "garbage\n");
    require(store.read().status == MfaActivationReadStatus::Corrupt,
            "a corrupt body must be Corrupt");
    // A release over a corrupt body is a proven reset, not grace.
    require(store.publishReleased(error), error);
    const auto released = store.read();
    require(released.status == MfaActivationReadStatus::Valid &&
                !released.state->applied,
            "a corrupt body was not replaced by a proven release");

    // An untrusted object (symlink) is Unreadable and never overwritten.
    std::filesystem::remove(paths.file);
    require(::symlink("/etc/hostname", paths.file.c_str()) == 0,
            "symlink fixture");
    require(store.read().status == MfaActivationReadStatus::Unreadable,
            "a symlinked state must be Unreadable");
    require(!store.publishApplied(digest, 0, error),
            "a publication succeeded over an unprovable state");
    std::filesystem::remove(paths.file);
}

} // namespace

int main() {
    char pattern[] = "/tmp/fic-mfa-activation-state-XXXXXX";
    const char* created = ::mkdtemp(pattern);
    require(created != nullptr, "mkdtemp failed");
    const std::filesystem::path root(created);
    try {
        testBodyContract();
        testStoreLifecycle(root);
        testStoreRejectsUntrustedState(root);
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
