#pragma once

#include "modules/identity_access/pam/PamUnlockGraceState.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"

namespace fic::identity::pam::mfa_v2 {

UnlockGraceStore experimentalUnlockGraceStore();
bool recordFullUnlock(const UnlockGraceRecord& record);
UnlockGraceFacts unlockGraceFacts(const UnlockGraceStore& store,
                                  const UnlockSessionIdentity& identity,
                                  const MfaActivationState& applied);

} // namespace fic::identity::pam::mfa_v2
