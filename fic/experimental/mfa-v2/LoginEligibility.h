#pragma once

#include "modules/identity_access/pam/MfaSubjectStore.h"

#include <ctime>
#include <shadow.h>

namespace fic::identity::pam::mfa_v2 {

// Only called under a proven Debian files-only login/account topology.
bool eligibleLoginAccount(const Subject&);
bool eligibleLoginShadow(const spwd&, std::time_t);

}
