#include "modules/identity_access/pam/PamMfaAuthGraph.h"

#include "modules/identity_access/pam/PamSystemMfaProfileNames.h"
#include "modules/identity_access/pam/PamTrustedFile.h"

#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>

#include <sys/stat.h>
#include <unistd.h>


namespace fic::identity::pam {
namespace {

::fic::core::SecureStateReadResult readResource(
    const std::filesystem::path& file, const MfaAuthGraphOptions& options,
    std::string& error) {
    if (options.enforceRootOwnership)
        return ::fic::identity::pam::readTrustedPamFile(
            file, 0644, mfaAuthGraphFileMaxBytes, error);
    ::fic::core::SecureStateFileExpectation expectation;
    expectation.owner = ::geteuid();
    expectation.group = ::getegid();
    expectation.exactMode = 0644;
    expectation.forbiddenMode = 0022;
    expectation.parentOwner = ::geteuid();
    expectation.requireSingleLink = true;
    const int directory =
        ::fic::core::openRootControlledDirectory(file.parent_path(), error);
    if (directory < 0) {
        // Fixture mode: the disposable directory belongs to the test user, so
        // only its own metadata is proven (private, no symlink).
        struct stat info {};
        if (::lstat(file.parent_path().c_str(), &info) != 0 ||
            !S_ISDIR(info.st_mode) || (info.st_mode & 07777) != 0700) {
            error = "fixture PAM directory is not a private directory";
            return {};
        }
    } else {
        ::close(directory);
    }
    return ::fic::core::readSecureFileBounded(file, expectation,
                                              mfaAuthGraphFileMaxBytes);
}

bool appendProfile(const std::filesystem::path& directory, const char* name,
                   std::string& output, std::string& error,
                   const MfaAuthGraphOptions& options) {
    const auto read = readResource(directory / name, options, error);
    if (read.status != ::fic::core::SecureStateReadStatus::Proven) {
        if (error.empty()) error = std::string(name) + " cannot be proven";
        else error = std::string(name) + ": " + error;
        return false;
    }
    output += std::string(name) + ':' + std::to_string(read.content.size()) + '\n';
    output += read.content;
    output += '\n';
    return true;
}

} // namespace

bool readMfaAuthGraphSnapshot(const std::filesystem::path& pamDirectory,
                              MfaAuthGraphSnapshot& snapshot, std::string& error,
                              const MfaAuthGraphOptions& options) {
    snapshot = MfaAuthGraphSnapshot{};
    if (pamDirectory.empty()) {
        error = "PAM directory is empty";
        return false;
    }
    for (const char* name :
         {systemMfaBeforeProfile, systemMfaGuardProfile, systemMfaAfterProfile}) {
        if (!appendProfile(pamDirectory, name, snapshot.profiles, error, options))
            return false;
    }
    const auto read = readResource(pamDirectory / "common-auth", options, error);
    if (read.status != ::fic::core::SecureStateReadStatus::Proven) {
        if (error.empty()) error = "common-auth cannot be proven";
        else error = "common-auth: " + error;
        return false;
    }
    snapshot.commonAuth = read.content;
    error.clear();
    return true;
}

std::string mfaAuthGraphDigest(const MfaAuthGraphSnapshot& snapshot) {
    if (snapshot.profiles.empty() || snapshot.commonAuth.empty()) return {};
    // Length-prefixed framing: two different snapshots can never produce the
    // same payload through concatenation.
    std::string payload = "fic-mfa-auth-graph\n";
    payload += "profiles=" + std::to_string(snapshot.profiles.size()) + '\n';
    payload += snapshot.profiles;
    payload += "common-auth=" + std::to_string(snapshot.commonAuth.size()) + '\n';
    payload += snapshot.commonAuth;
    return ::fic::core::ContentDigest::sha256Hex(payload);
}

} // namespace fic::identity::pam
