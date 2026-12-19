#pragma once

#include "Authority.h"

#include <security/pam_appl.h>

namespace fic::identity::pam::mfa_v2 {

int enrollSystemLogin(pam_handle_t*, admin::Authority&, const admin::State&,
                      const MfaSubjectStore&, const Snapshot&, const PinVerification&,
                      const std::function<bool()>& liveLogin, Route route = Route::LoginPassword);

#ifdef FIC_MFA_SSH_TESTS
int enrollSsh(pam_handle_t*, admin::Authority&, const admin::State&, const MfaSubjectStore&,
              const Snapshot&, const PinVerification&, const std::function<bool()>& live,
              Route confirmedPrimary);
#endif

}
