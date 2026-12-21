#pragma once

// The bridge has one operation, one UID-derived subject and one immutable PAM
// service set. No caller-supplied service, username or path. Credentials travel
// only over the bounded conversation transport.
#include "modules/identity_access/pam/PamTrustedFile.h"
#include <fic/core/runtime/FicPathDefaults.h>
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <optional>
#include <pwd.h>
#include <string>
#include <string_view>
#include <cstring>
#include <vector>

namespace fic::identity::pam::unlock {
inline constexpr char module[] = "pam_fic_unlock_totp.so";
inline constexpr char service[] = "fic-unlock-totp";
inline constexpr char serviceBody[] =
    "auth [success=ok default=die] pam_google_authenticator.so user=root "
    "secret=/etc/security/fic-mfa/totp-${USER} noskewadj\n";
inline constexpr unsigned timeoutSeconds = 10;
inline constexpr unsigned failureDelaySeconds = 3;
// The common-auth OTP gate and the outer full-transaction proxy have explicit,
// distinct roles. Publication must switch the envelope and role together.
inline std::filesystem::path runtimeDirectory() {
    return fic::core::path_defaults::UNLOCK_TOTP_RUNTIME_DIR;
}

inline bool controlsService(std::string_view value) {
    return value == "kde" || value == "xfce4-screensaver";
}
inline bool singleInputService(std::string_view value) { return value == "kde"; }
inline bool validOptions(int argc, const char** argv) {
    return argc == 0 ||
           (argc == 1 && argv && argv[0] &&
            (std::strcmp(argv[0], "forward_pass") == 0 ||
             std::strcmp(argv[0], "transaction") == 0)) ||
           (argc == 2 && argv && argv[0] && argv[1] && std::strcmp(argv[0], "transaction") == 0 &&
            std::strcmp(argv[1], "forward_pass") == 0);
}
inline bool validOtp(std::string_view value) {
    return value.size() == 6 && std::all_of(value.begin(), value.end(),
        [](char c) { return c >= '0' && c <= '9'; });
}
inline std::optional<std::string> callerName(uid_t uid) {
    if (uid == 0) return std::nullopt;
    std::vector<char> buffer(16384);
    for (;;) {
        passwd entry{};
        passwd* found = nullptr;
        const int status = ::getpwuid_r(uid, &entry, buffer.data(), buffer.size(), &found);
        if (status == ERANGE && buffer.size() < 4U * 1024U * 1024U) {
            buffer.resize(buffer.size() * 2U);
            continue;
        }
        if (status != 0 || !found || !entry.pw_name || entry.pw_uid != uid)
            return std::nullopt;
        std::string name(entry.pw_name);
        if (name.empty() || name.size() > 255 || name.find('/') != std::string::npos ||
            std::any_of(name.begin(), name.end(), [](unsigned char c) { return c <= 32 || c == 127; }))
            return std::nullopt;
        return name;
    }
}
inline std::filesystem::path v2HelperPath() {
#ifdef FIC_MFA_V2_BACKEND
    return std::filesystem::path(fic::core::path_defaults::UNLOCK_TOTP_BINDIR) / "fic-unlock-mfa-v2";
#else
    return "/usr/local/libexec/fic-unlock-mfa-v2";
#endif
}
inline std::filesystem::path helperPath() {
#ifdef FIC_UNLOCK_USES_MFA_V2
    return v2HelperPath();
#else
    return std::filesystem::path(fic::core::path_defaults::UNLOCK_TOTP_BINDIR) / service;
#endif
}
inline std::filesystem::path serviceDirectory() {
    return std::filesystem::path(fic::core::path_defaults::SHARE_DIR) / "unlock-pam";
}
inline bool trustedObject(const std::filesystem::path& path, mode_t mode,
                          std::string& error) {
    const int parent = fic::core::openRootControlledDirectory(path.parent_path(), error);
    if (parent < 0) return false;
    struct stat info{};
    const bool ok = ::fstatat(parent, path.filename().c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(info.st_mode) && info.st_uid == 0 && info.st_gid == 0 &&
        info.st_nlink == 1 && (info.st_mode & 0022) == 0 &&
        (mode == 0 || (info.st_mode & 07777) == mode);
    ::close(parent);
    if (!ok) error = "untrusted unlock resource: " + path.string();
    return ok;
}
inline bool proveService(std::string& error) {
    const auto content = readTrustedPamFile(serviceDirectory() / service, 0644, 4096, error);
    if (content.status != fic::core::SecureStateReadStatus::Proven ||
        content.content != serviceBody) {
        error = "unlock TOTP service is missing, untrusted or differs from its fixed body";
        return false;
    }
    return true;
}
inline bool proveHelper(std::string& error) {
    return trustedObject(helperPath(), 04755, error) && proveService(error);
}
} // namespace fic::identity::pam::unlock
