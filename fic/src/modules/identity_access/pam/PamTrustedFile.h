#ifndef FIC_PAM_TRUSTED_FILE_H
#define FIC_PAM_TRUSTED_FILE_H

// Shared root-trusted PAM/state read used by the Debian 13 MFA components.
// The parent directory must be root-controlled and the file must be a
// regular, single-link, root-owned file without group/other write bits.
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam {

inline fic::core::SecureStateReadResult readTrustedPamFile(
    const std::filesystem::path& file, mode_t exactMode,
    std::uintmax_t limit, std::string& error) {
    const int fd = fic::core::openRootControlledDirectory(file.parent_path(), error);
    if (fd < 0) return {};
    ::close(fd);
    fic::core::SecureStateFileExpectation expectation;
    expectation.owner = 0;
    expectation.forbiddenMode = 0022;
    expectation.parentOwner = 0;
    expectation.exactMode = exactMode;
    expectation.requireSingleLink = true;
    return fic::core::readSecureFileBounded(file, expectation, limit);
}

} // namespace fic::identity::pam

#endif // FIC_PAM_TRUSTED_FILE_H
