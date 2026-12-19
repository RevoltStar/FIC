#pragma once

#include <functional>
#include <security/pam_appl.h>
#include <string>
#include <sys/types.h>

namespace fic::identity::pam::unlock {

// The privileged caller selects a proven private envelope and derives subject
// from its own session binding. The PAM conversation carries user input only.
// Completion can inspect the same live handle after successful PAM and UID
// checks. Publish trust only after this function returns PAM_SUCCESS.
int authenticateUnlockEnvelope(const std::string& directory, const std::string& service,
                               const std::string& user, uid_t subject, const pam_conv& conversation,
                               const std::function<bool(pam_handle_t*)>& completion);

} // namespace fic::identity::pam::unlock
