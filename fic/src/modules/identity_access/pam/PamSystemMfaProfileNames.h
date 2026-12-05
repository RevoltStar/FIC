#ifndef FIC_PAM_SYSTEM_MFA_PROFILE_NAMES_H
#define FIC_PAM_SYSTEM_MFA_PROFILE_NAMES_H

// Names of the Debian 13 System MFA pam-auth-update profiles.
//
// Kept in their own header because both the daemon side (which renders and
// verifies the topology) and the privileged unlock helper (which re-reads the
// published auth resources) need exactly these names, and the helper must not
// pull the whole topology/analyzer include chain into a SUID binary.
namespace fic::identity::pam {

inline constexpr char systemMfaBeforeProfile[] = "fic-mfa-before";
inline constexpr char systemMfaGuardProfile[] = "fic-mfa-empty-password-guard";
inline constexpr char systemMfaAfterProfile[] = "fic-mfa-after";

} // namespace fic::identity::pam

#endif // FIC_PAM_SYSTEM_MFA_PROFILE_NAMES_H
