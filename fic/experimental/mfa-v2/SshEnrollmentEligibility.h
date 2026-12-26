#pragma once

#include "modules/identity_access/pam/MfaSubjectStore.h"

namespace fic::identity::pam::mfa_v2 {

// Call only after proving the live joint authority, trusted SSH primary and
// unique files-only Subject. Repeat at enrollment boundaries. The normal
// OpenSSH pam_acct_mgmt and session processing must still run once, later.
// Production callers prove Incident Access Gate separately for the PAM handle.
bool eligibleSshEnrollment(const Subject&);

}
