#pragma once

#ifdef FIC_MFA_V2_BACKEND
#include "Authority.h"

namespace fic::daemon {
identity::pam::mfa_v2::admin::Authority& mfaV2Authority();
}
#endif
