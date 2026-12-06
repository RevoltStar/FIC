#ifndef FIC_PAM_MFA_AUTH_GRAPH_H
#define FIC_PAM_MFA_AUTH_GRAPH_H

#include <fic/core/fs/SecureStateFile.h>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace fic::identity::pam {

// Fingerprint of the ACTUAL auth resources an unlock runs through.
//
// Debian 13 keeps these resources in DIFFERENT directories, and the graph must
// be read from where they really live:
//
//   /usr/share/pam-configs/fic-mfa-before                (package profile)
//   /usr/share/pam-configs/fic-mfa-empty-password-guard  (package profile)
//   /usr/share/pam-configs/fic-mfa-after                 (package profile)
//   /etc/pam.d/common-auth and its transitive auth dependencies
//   optional local/vendor KDE/XFCE services and their dependencies
//   <share>/unlock-pam{,-password}/{kde,xfce4-screensaver}
//   <share>/unlock-pam/fic-unlock-totp
//
// Those are exactly the files the privileged unlock helper will execute, so the
// daemon publishes their fingerprint after its structural proof and any later
// trusted reader re-reads them and detects a change. A resource that cannot be
// proven means "no proof", never "MFA off".
struct MfaAuthGraphPaths {
    // Packaged pam-auth-update profiles.
    std::filesystem::path packageProfiles;
    // Live PAM services (common-auth and the outer display-manager envelopes).
    std::filesystem::path pamServices;
    std::filesystem::path vendorPamServices;
    std::vector<std::filesystem::path> moduleDirectories;
    // Root-owned private unlock envelopes (full routes).
    std::filesystem::path unlockEnvelopes;
    // Root-owned private unlock envelopes of the password-only routes.
    std::filesystem::path unlockPasswordEnvelopes;

    // Immutable package-owned legacy OTP conversation.
    std::filesystem::path otpEnvelopeDirectory;

    static MfaAuthGraphPaths production();
};

struct MfaAuthGraphSnapshot {
    // Canonical concatenation of every proven resource (name, size, body).
    std::string resources;
    std::vector<std::string> transactionServices;
};

// A PAM file larger than this is not a configuration resource we can trust.
inline constexpr std::uintmax_t mfaAuthGraphFileMaxBytes = 8192;

struct MfaAuthGraphOptions {
    // Production: every resource is root-owned, single-link and an exact mode
    // inside a root-controlled directory. Only a disposable fixture of the
    // contract tests relaxes exactly this; framing and content checks stay
    // identical.
    bool enforceRootOwnership = true;
};

// Effective service follows the existing /etc then vendor PAM search order.
// A genuine missing optional directory/file differs from an unsafe resource.
fic::core::SecureStateReadResult
readMfaVendorUnlockService(const MfaAuthGraphPaths &, const std::string &service,
                           std::string &error, const MfaAuthGraphOptions &options = {});
fic::core::SecureStateReadResult readMfaUnlockService(const MfaAuthGraphPaths &,
                                                      const std::string &service, bool &fromVendor,
                                                      std::string &error,
                                                      const MfaAuthGraphOptions &options = {});

bool readMfaAuthGraphSnapshot(const MfaAuthGraphPaths& paths,
                              MfaAuthGraphSnapshot& snapshot, std::string& error,
                              const MfaAuthGraphOptions& options = {});

// Canonical sha256 over the snapshot. Empty when the snapshot is unusable.
std::string mfaAuthGraphDigest(const MfaAuthGraphSnapshot& snapshot);

} // namespace fic::identity::pam

#endif // FIC_PAM_MFA_AUTH_GRAPH_H
