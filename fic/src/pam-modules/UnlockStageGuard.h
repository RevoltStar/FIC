#pragma once

// Who is allowed to set the transaction-local skip decision or the OTP receipt:
// only the FIC unlock helper itself, i.e. a process that
//   * runs with euid 0 but a non-root real UID (the SUID helper keeps the
//     caller's real UID for subject binding),
//   * executes the installed helper binary: /proc/self/exe is the same inode as
//     the verified root-owned 04755 helper file.
// Anything else fails closed; a marker can never be injected by a user process.
#include "pam-modules/UnlockTotp.h"

#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam::unlock {

inline bool trustedHelperProcess(std::string& error) {
    if (::geteuid() != 0 || ::getuid() == 0) {
        error = "not the privileged unlock helper process";
        return false;
    }
    struct stat self {};
    if (::stat("/proc/self/exe", &self) != 0) {
        error = "cannot identify the running executable";
        return false;
    }
    const auto path = helperPath();
    const int parent = fic::core::openRootControlledDirectory(path.parent_path(), error);
    if (parent < 0) return false;
    struct stat installed {};
    const bool ok = ::fstatat(parent, path.filename().c_str(), &installed,
                              AT_SYMLINK_NOFOLLOW) == 0;
    ::close(parent);
    if (!ok || !S_ISREG(installed.st_mode) || installed.st_uid != 0 ||
        installed.st_gid != 0 || installed.st_nlink != 1 ||
        (installed.st_mode & 07777) != 04755 ||
        self.st_dev != installed.st_dev || self.st_ino != installed.st_ino) {
        error = "the running executable is not the installed unlock helper";
        return false;
    }
    error.clear();
    return true;
}

} // namespace fic::identity::pam::unlock
