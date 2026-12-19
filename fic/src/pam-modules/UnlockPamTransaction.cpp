#include "pam-modules/UnlockPamTransaction.h"

#include <cerrno>
#include <pwd.h>
#include <vector>

namespace fic::identity::pam::unlock {
namespace {
bool pamUserMatchesUid(pam_handle_t* handle, uid_t uid) {
    const void* user = nullptr;
    if (pam_get_item(handle, PAM_USER, &user) != PAM_SUCCESS || !user) return false;
    constexpr std::size_t maximum = 4U * 1024U * 1024U;
    std::vector<char> buffer(16384);
    passwd account{};
    passwd* found = nullptr;
    for (;;) {
        const int error = ::getpwnam_r(static_cast<const char*>(user), &account, buffer.data(),
                                      buffer.size(), &found);
        if (error != ERANGE || buffer.size() >= maximum)
            return error == 0 && found && found->pw_uid == uid;
        buffer.resize(buffer.size() * 2);
    }
}
}

int authenticateUnlockEnvelope(const std::string& directory, const std::string& service,
                               const std::string& user, uid_t subject, const pam_conv& conversation,
                               const std::function<bool(pam_handle_t*)>& completion) {
    pam_handle_t* handle = nullptr;
    int status = pam_start_confdir(service.c_str(), user.c_str(), &conversation, directory.c_str(), &handle);
    if (status != PAM_SUCCESS || !handle) return PAM_AUTH_ERR;
    status = pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
    if (status == PAM_SUCCESS) {
        try {
            if (!pamUserMatchesUid(handle, subject) || !completion(handle)) status = PAM_AUTH_ERR;
        } catch (...) {
            status = PAM_AUTH_ERR;
        }
    }
    const int end = pam_end(handle, status);
    return status == PAM_SUCCESS && end == PAM_SUCCESS ? PAM_SUCCESS : PAM_AUTH_ERR;
}

} // namespace fic::identity::pam::unlock
