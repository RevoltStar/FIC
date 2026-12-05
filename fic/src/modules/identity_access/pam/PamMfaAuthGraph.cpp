#include "modules/identity_access/pam/PamMfaAuthGraph.h"

#include "modules/identity_access/pam/PamSystemMfaProfileNames.h"
#include "modules/identity_access/pam/PamTrustedFile.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"

#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/FicPathDefaults.h>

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
        // only its own metadata is proven (private directory, no symlink).
        struct stat info {};
        if (::lstat(file.parent_path().c_str(), &info) != 0 ||
            !S_ISDIR(info.st_mode) || (info.st_mode & 07777) != 0700) {
            error = "fixture auth directory is not a private directory";
            return {};
        }
    } else {
        ::close(directory);
    }
    return ::fic::core::readSecureFileBounded(file, expectation,
                                              mfaAuthGraphFileMaxBytes);
}

bool append(const std::filesystem::path& directory, const char* name,
            std::string& output, std::string& error,
            const MfaAuthGraphOptions& options) {
    const auto read = readResource(directory / name, options, error);
    if (read.status != ::fic::core::SecureStateReadStatus::Proven) {
        if (error.empty()) error = std::string(name) + " cannot be proven";
        else error = directory.string() + "/" + name + ": " + error;
        return false;
    }
    output += std::string(name) + ':' + std::to_string(read.content.size()) + '\n';
    output += read.content;
    output += '\n';
    return true;
}

} // namespace

MfaAuthGraphPaths MfaAuthGraphPaths::production() {
    MfaAuthGraphPaths paths;
    paths.packageProfiles = "/usr/share/pam-configs";
    paths.pamServices = "/etc/pam.d";
    paths.unlockEnvelopes = std::filesystem::path(::fic::core::path_defaults::SHARE_DIR) /
                            unlockEnvelopeDirectoryName;
    paths.unlockPasswordEnvelopes =
        std::filesystem::path(::fic::core::path_defaults::SHARE_DIR) /
        unlockEnvelopePasswordDirectoryName;
    return paths;
}

bool readMfaAuthGraphSnapshot(const MfaAuthGraphPaths& paths,
                              MfaAuthGraphSnapshot& snapshot, std::string& error,
                              const MfaAuthGraphOptions& options) {
    snapshot = MfaAuthGraphSnapshot{};
    if (paths.packageProfiles.empty() || paths.pamServices.empty() ||
        paths.unlockEnvelopes.empty() || paths.unlockPasswordEnvelopes.empty()) {
        error = "auth graph directories are not configured";
        return false;
    }
    // 1. The packaged System MFA profiles the verifier proved: they live in the
    //    pam-auth-update profile directory, NOT in /etc/pam.d.
    for (const char* name :
         {systemMfaBeforeProfile, systemMfaGuardProfile, systemMfaAfterProfile}) {
        if (!append(paths.packageProfiles, name, snapshot.resources, error, options))
            return false;
    }
    // 2. The live shared auth chain and the two outer display-manager envelopes
    //    (their bodies contain the FIC proxy once the envelopes are published).
    if (!append(paths.pamServices, "common-auth", snapshot.resources, error, options))
        return false;
    for (const char* name : {unlockEnvelopeKde, unlockEnvelopeXfce}) {
        if (!append(paths.pamServices, name, snapshot.resources, error, options))
            return false;
    }
    // 3. The fixed private envelopes the helper executes itself: full routes
    //    (receipt stage) and password-only routes (skip decision).
    for (const char* name : {unlockEnvelopeKde, unlockEnvelopeXfce})
        if (!append(paths.unlockEnvelopes, name, snapshot.resources, error, options))
            return false;
    for (const char* name : {unlockEnvelopeKde, unlockEnvelopeXfce})
        if (!append(paths.unlockPasswordEnvelopes, name, snapshot.resources, error,
                    options))
            return false;
    if (!append(paths.unlockEnvelopes, unlockEnvelopeOtpOnly, snapshot.resources, error,
                options))
        return false;
    error.clear();
    return true;
}

std::string mfaAuthGraphDigest(const MfaAuthGraphSnapshot& snapshot) {
    if (snapshot.resources.empty()) return {};
    std::string payload = "fic-mfa-auth-graph\n";
    payload += "resources=" + std::to_string(snapshot.resources.size()) + '\n';
    payload += snapshot.resources;
    return ::fic::core::ContentDigest::sha256Hex(payload);
}

} // namespace fic::identity::pam
