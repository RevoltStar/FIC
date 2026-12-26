#include "LoginEligibility.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <openssl/crypto.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {

bool eligibleLoginShadow(const spwd& entry, std::time_t now) {
    const char* hash = entry.sp_pwdp;
    if (!hash || !*hash || *hash == '!' || *hash == '*' || now < 0) return false;
    const auto today = now / 86400;
    if (entry.sp_expire < -1 || (entry.sp_expire != -1 && today >= entry.sp_expire)) return false;
    // Admit the normal unexpired subset of pam_unix's account phase.
    // An unset aging date disables aging. Zero requires a password change.
    if (entry.sp_lstchg == -1) return true;
    if (entry.sp_lstchg <= 0 || entry.sp_lstchg > today || entry.sp_max < -1) return false;
    return entry.sp_max == -1 || today - entry.sp_lstchg < entry.sp_max;
}

namespace {
bool localAccount(const Subject& subject, bool enrollment) {
    std::array<char, 4096> buffer{};
    const auto cleanse = [&buffer](void*) { OPENSSL_cleanse(buffer.data(), buffer.size()); };
    const std::unique_ptr<void, decltype(cleanse)> cleanup(buffer.data(), cleanse);
    passwd entry{};
    passwd* user = nullptr;
    if (getpwnam_r(subject.name.c_str(), &entry, buffer.data(), buffer.size(), &user) != 0 ||
        !user || user->pw_uid != subject.uid || !user->pw_name || subject.name != user->pw_name ||
        !user->pw_passwd || std::strcmp(user->pw_passwd, "x") != 0)
        return false;
    user = nullptr;
    if (getpwuid_r(subject.uid, &entry, buffer.data(), buffer.size(), &user) != 0 ||
        !user || user->pw_uid != subject.uid || !user->pw_name || subject.name != user->pw_name)
        return false;

    // A passwd hit alone cannot exclude a UserDB fallback on a shadow miss.
    // Require one local shadow row. Only enrollment pre-checks account aging.

    std::string detail;
    const int etc = fic::core::openRootControlledDirectory("/etc", detail);
    if (etc < 0) return false;
    const int fd = openat(etc, "shadow", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    close(etc);
    if (fd < 0) return false;
    struct stat metadata{};
    const bool trusted = fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        metadata.st_uid == 0 && metadata.st_nlink == 1 && !(metadata.st_mode & 0022);
    FILE* file = trusted ? fdopen(fd, "r") : nullptr;
    if (!file) {
        close(fd);
        return false;
    }
    const auto closeFile = [](FILE* input) { fclose(input); };
    std::unique_ptr<FILE, decltype(closeFile)> shadow(file, closeFile);
    bool found = false;
    int result;
    spwd record{};
    spwd* row = nullptr;
    while ((result = fgetspent_r(file, &record, buffer.data(), buffer.size(), &row)) == 0 && row) {
        if (subject.name != row->sp_namp) continue;
        if (found || (enrollment && !eligibleLoginShadow(*row, std::time(nullptr)))) return false;
        found = true;
    }
    return found && !ferror(file) && (result == ENOENT || (result == 0 && !row));
}
}

bool localPasswordAccount(const Subject& subject) {
    return localAccount(subject, false);
}

bool eligibleLoginAccount(const Subject& subject) {
    return localAccount(subject, true);
}

}
