#pragma once

#include "modules/identity_access/pam/MfaSubjectStore.h"

#include <ctime>
#include <shadow.h>

namespace fic::identity::pam::mfa_v2 {

// After the files-based subject and the PAM route have been proven.
bool localPasswordAccount(const Subject&);
bool eligibleLoginAccount(const Subject&);
bool eligibleLoginShadow(const spwd&, std::time_t);

}
