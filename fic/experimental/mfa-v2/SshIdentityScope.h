#pragma once
#include "modules/identity_access/pam/MfaSubjectStore.h"
namespace fic::identity::pam::mfa_v2 {
enum class SshIdentityScope { Unproven, Local, Domain };
struct SshScopeEvidence {
    SshIdentityScope scope = SshIdentityScope::Unproven;
    std::string witness;
};
SshScopeEvidence classifySshIdentity(const Subject&,const MfaSubjectStore&);
std::string proveSshMixedIdentityConfiguration();
std::string sshMixedIdentityProfile();
}
