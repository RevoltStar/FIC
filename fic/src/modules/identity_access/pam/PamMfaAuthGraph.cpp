#include "modules/identity_access/pam/PamMfaAuthGraph.h"

#include "modules/identity_access/pam/PamSystemMfaProfileNames.h"
#include "modules/identity_access/pam/PamTrustedFile.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
#include "modules/identity_access/pam/PamRootDmCatalog.h"
#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "pam-modules/UnlockTotp.h"

#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/FicPathDefaults.h>

#include <charconv>
#include <string_view>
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

// The System MFA verifier admits both slot bodies. Its inline guard already
// enforces the same restriction on all applicable routes.
bool isCanonicalActiveEmptyPasswordSlot(std::string_view content) {
    constexpr std::string_view prefix = emptyPasswordActivePrefix;
    const auto lineEnd = content.find('\n');
    if (content.substr(0, prefix.size()) != prefix || lineEnd <= prefix.size() ||
        lineEnd == std::string_view::npos ||
        content.substr(lineEnd + 1) != emptyPasswordGuardRules)
        return false;
    const auto marker = content.substr(prefix.size(), lineEnd - prefix.size());
    std::uint64_t id = 0;
    const auto parsed = std::from_chars(marker.data(), marker.data() + marker.size(), id);
    return id != 0 && marker.front() != '0' && parsed.ec == std::errc{} &&
           parsed.ptr == marker.data() + marker.size();
}

bool append(const std::filesystem::path& directory, const char* name,
            std::string& output, std::string& error,
            const MfaAuthGraphOptions& options, bool emptyPasswordDependency = false) {
    const auto read = readResource(directory / name, options, error);
    if (read.status != ::fic::core::SecureStateReadStatus::Proven) {
        if (error.empty()) error = std::string(name) + " cannot be proven";
        else error = directory.string() + "/" + name + ": " + error;
        return false;
    }
    const std::string_view content = emptyPasswordDependency &&
            isCanonicalActiveEmptyPasswordSlot(read.content)
        ? std::string_view(emptyPasswordNeutral) : std::string_view(read.content);
    output += std::string(name) + ':' + std::to_string(content.size()) + '\n';
    output += content;
    output += '\n';
    return true;
}

} // namespace

MfaAuthGraphPaths MfaAuthGraphPaths::production() {
    MfaAuthGraphPaths paths;
    paths.packageProfiles = "/usr/share/pam-configs";
    paths.pamServices = "/etc/pam.d";
    paths.vendorPamServices = "/usr/lib/pam.d";
    paths.moduleDirectories = ::fic::platform::makeBuildPlatformProfile().pam.moduleDirectories;
    paths.unlockEnvelopes = std::filesystem::path(::fic::core::path_defaults::DATA_DIR) /
                            unlockEnvelopeDirectoryName;
    paths.unlockPasswordEnvelopes =
        std::filesystem::path(::fic::core::path_defaults::DATA_DIR) /
        unlockEnvelopePasswordDirectoryName;
    paths.otpEnvelopeDirectory = unlock::serviceDirectory();
    return paths;
}

fic::core::SecureStateReadResult readMfaVendorUnlockService(const MfaAuthGraphPaths &paths,
                                                            const std::string &service,
                                                            std::string &error,
                                                            const MfaAuthGraphOptions &options) {
    if (paths.vendorPamServices.empty()) {
        ::fic::core::SecureStateReadResult absent;
        absent.status = ::fic::core::SecureStateReadStatus::Missing;
        return absent;
    }
    struct stat directory{};
    if (::lstat(paths.vendorPamServices.c_str(), &directory) != 0 && errno == ENOENT) {
        // Missing optional vendor directory: prove its existing physical parent,
        // rather than conflating ENOENT with an untrusted/unreadable directory.
        if (options.enforceRootOwnership) {
            const int parent = ::fic::core::openRootControlledDirectory(
                paths.vendorPamServices.parent_path(), error);
            if (parent < 0)
                return {};
            ::close(parent);
        } else {
            struct stat parent{};
            if (::lstat(paths.vendorPamServices.parent_path().c_str(), &parent) ||
                !S_ISDIR(parent.st_mode) || parent.st_uid != ::geteuid() || (parent.st_mode & 0022))
                return {};
        }
        ::fic::core::SecureStateReadResult absent;
        absent.status = ::fic::core::SecureStateReadStatus::Missing;
        return absent;
    }
    return readResource(paths.vendorPamServices / service, options, error);
}

fic::core::SecureStateReadResult readMfaUnlockService(const MfaAuthGraphPaths &paths,
                                                      const std::string &service, bool &fromVendor,
                                                      std::string &error,
                                                      const MfaAuthGraphOptions &options) {
    fromVendor = false;
    auto route = readResource(paths.pamServices / service, options, error);
    if (route.status != ::fic::core::SecureStateReadStatus::Missing)
        return route;
    fromVendor = true;
    return readMfaVendorUnlockService(paths, service, error, options);
}

bool readMfaAuthGraphSnapshot(const MfaAuthGraphPaths& paths,
                              MfaAuthGraphSnapshot& snapshot, std::string& error,
                              const MfaAuthGraphOptions& options) {
    snapshot = MfaAuthGraphSnapshot{};
    if (paths.packageProfiles.empty() || paths.pamServices.empty() ||
        paths.unlockEnvelopes.empty() || paths.unlockPasswordEnvelopes.empty() || paths.otpEnvelopeDirectory.empty()) {
        error = "auth graph directories are not configured";
        return false;
    }
    // Metadata of security-critical installed modules is re-proved at runtime,
    // not only once at apply. Root-owned executable code remains the package
    // trust boundary; the configuration digest is not a binary attestation.
    for (const char *module :
         {unlock::module, unlockEnvelopeStageModule, "pam_google_authenticator.so"}) {
        if (paths.moduleDirectories.empty())
            break; // explicitly isolated unit fixture
        bool found = false;
        for (const auto &directory : paths.moduleDirectories) {
            std::error_code ec;
            const auto physical = std::filesystem::canonical(directory, ec);
            if (ec)
                continue;
            const auto file = physical / module;
            const auto status = std::filesystem::symlink_status(file, ec);
            if (ec == std::errc::no_such_file_or_directory ||
                (!ec && !std::filesystem::exists(status)))
                continue;
            if (ec || !unlock::trustedObject(file, 0, error))
                return false;
            snapshot.resources += "trusted-module:" + file.string() + '\n';
            found = true;
            break;
        }
        if (!found) {
            error = std::string("missing trusted unlock module: ") + module;
            return false;
        }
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
    // Hash transitive auth includes too (notably fic-empty-password). The
    // existing parser supplies bounded include/substack/cycle semantics; every
    // physical dependency still goes through the same secure resource reader.
    fic::platform::PamPlatformConfig platform;
    platform.configDirectories = {paths.pamServices.string()};
    if (!paths.vendorPamServices.empty())
        platform.configDirectories.push_back(paths.vendorPamServices.string());
    PamConfiguration configuration(platform);
    std::vector<PamRule> rules;
    std::set<std::filesystem::path> sources;
    if (!configuration.collectRules("common-auth", PamManagementGroup::Auth, rules, error,
                                    &sources))
        return false;
    if (sources.size() > 16) {
        error = "auth closure exceeds the bounded System graph";
        return false;
    }
    for (const auto &source : sources) {
        if (source == paths.pamServices / "common-auth")
            continue;
        if (source.parent_path() != paths.pamServices &&
            source.parent_path() != paths.vendorPamServices) {
            error = "auth dependency escapes the approved directory";
            return false;
        }
        snapshot.resources += "common-dependency:";
        if (!append(source.parent_path(), source.filename().c_str(), snapshot.resources, error,
                    options, source == paths.pamServices / emptyPasswordSlot))
            return false;
    }
    for (const char* name : {unlockEnvelopeKde, unlockEnvelopeXfce, "sddm", "lightdm", "gdm-password"}) {
        std::string readError;
        bool fromVendor = false;
        const auto route = readMfaUnlockService(paths, name, fromVendor, readError, options);
        snapshot.resources += std::string("route:") + name + '\n';
        const auto vendor = readMfaVendorUnlockService(paths, name, readError, options);
        if (vendor.status == ::fic::core::SecureStateReadStatus::Proven)
            snapshot.resources += "vendor-source:" + std::to_string(vendor.content.size()) + '\n' +
                                  vendor.content + '\n';
        else if (vendor.status == ::fic::core::SecureStateReadStatus::Missing)
            snapshot.resources += "vendor-source:absent\n";
        else {
            error = "vendor PAM route is untrusted: " + readError;
            return false;
        }
        if (route.status == ::fic::core::SecureStateReadStatus::Missing) {
            // Proven absence is part of the digest; installing/removing a DE
            // changes the closure and requires the ordinary apply/reapply.
            snapshot.resources += "absent\n";
            continue;
        }
        if (route.status != ::fic::core::SecureStateReadStatus::Proven) {
            error = std::string("untrusted installed route ") + name + ": " + readError;
            return false;
        }
        const bool managed=route.content.rfind("# FIC unlock system=", 0) == 0;
        if(managed)snapshot.transactionServices.push_back(name);
        const auto* rootRoute=rootDmRoute(name);
        if(rootRoute&&managed&&!paths.moduleDirectories.empty()) {
            bool installed=false;
            for(const auto& directory:paths.moduleDirectories) {
                std::error_code ec;
                const auto physical=std::filesystem::canonical(directory,ec);
                if(ec)continue;
                const auto module=physical/rootDmModule;
                if(!std::filesystem::exists(module,ec))continue;
                if(!unlock::trustedObject(module,0,error))return false;
                snapshot.resources+="trusted-module:"+module.string()+'\n';
                installed=true;break;
            }
            if(!installed) {error="root DM module is not installed/trusted";return false;}
            if(!unlock::trustedObject(rootRoute->worker,0755,error))return false;
            snapshot.resources+=std::string("trusted-root-worker:")+rootRoute->worker+'\n';
        }
        snapshot.resources += fromVendor ? "vendor:" : "local:";
        snapshot.resources +=
            "present:" + std::to_string(route.content.size()) + '\n' + route.content + '\n';
        std::vector<PamRule> routeRules;
        std::set<std::filesystem::path> routeSources;
        if (!configuration.collectRules(name, PamManagementGroup::Auth, routeRules, error,
                                        &routeSources))
            return false;
        if(rootRoute&&managed) {
            std::vector<PamRule> sessionRules;
            if(!configuration.collectRules(name,PamManagementGroup::Session,sessionRules,error,&routeSources))
                return false;
        }
        if (routeSources.size() > 16) {
            error = "unlock route closure exceeds bound";
            return false;
        }
        for (const auto &source : routeSources) {
            if (source == paths.pamServices / name || source == paths.vendorPamServices / name ||
                source == paths.pamServices / "common-auth")
                continue;
            if (source.parent_path() != paths.pamServices &&
                source.parent_path() != paths.vendorPamServices) {
                error = "unlock dependency escapes approved PAM directories";
                return false;
            }
            snapshot.resources += "route-dependency:" + source.parent_path().string() + ":";
            if (!append(source.parent_path(), source.filename().c_str(), snapshot.resources, error,
                        options, source == paths.pamServices / emptyPasswordSlot))
                return false;
        }
        if (!rootRoute && (!append(paths.unlockEnvelopes, name, snapshot.resources, error, options) ||
            !append(paths.unlockPasswordEnvelopes, name, snapshot.resources, error, options)))
            return false;
    }
    if (!append(paths.otpEnvelopeDirectory, unlockEnvelopeOtpOnly, snapshot.resources, error,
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
