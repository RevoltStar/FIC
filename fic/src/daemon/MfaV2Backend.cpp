#include "daemon/MfaV2Backend.h"

#ifdef FIC_MFA_V2_BACKEND
namespace fic::daemon {
identity::pam::mfa_v2::admin::Authority& mfaV2Authority() {
    static identity::pam::mfa_v2::admin::Authority authority;
    return authority;
}
}
#endif
