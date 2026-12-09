#ifndef FIC_PAM_UNLOCK_ENVELOPES_H
#define FIC_PAM_UNLOCK_ENVELOPES_H

#include <string>

// Immutable compiled templates for policy-owned active unlock envelopes. The bounded
// renderer adds each service's mandatory gates before publishing these bodies.
//
// They are NOT copies of a Primary: every envelope consumes the live
// `/etc/pam.d/common-auth` through an ABSOLUTE include (Debian Linux-PAM patch
// 031 resolves relative includes against /etc/pam.d even from a confdir, so a
// relative include is never used). The UNIX/SSSD provider, faillock, the
// empty-password guard and the mandatory OTP gate therefore stay the ones the
// daemon verified -- there is no private Primary clone.
//
// The System MFA profiles select their branch by SERVICE NAME
// (`pam_succeed_if service in <single-input selector>`), so the helper must run
// these envelopes under the real display-manager service name. Full and
// password-only attempts are distinguished by the CONFDIR instead:
//
//   <data>/unlock-pam/kde                 full, single-input route
//   <data>/unlock-pam/xfce4-screensaver   full, interactive route
//   <data>/unlock-pam-password/kde        password-only, single-input route
//   <data>/unlock-pam-password/xfce4-screensaver
//
// Full envelopes end with the root-only receipt stage: the receipt can only be
// produced by reaching the tail of this exact body, and the helper accepts it
// only together with a successful aggregate authentication of the same handle.
//
// Password-only envelopes set the root-only skip decision BEFORE the shared
// chain. The FIC gate inside common-auth uses `[success=1 ignore=ignore
// default=die]`, so returning success there skips the Google line: a skip
// decision costs the second factor but never the Primary.
namespace fic::identity::pam {

inline constexpr char unlockEnvelopeDirectoryName[] = "unlock-pam";
inline constexpr char unlockEnvelopePasswordDirectoryName[] = "unlock-pam-password";

// The two supported unlock routes; the names must match the System MFA catalog.
inline constexpr char unlockEnvelopeKde[] = "kde";
inline constexpr char unlockEnvelopeXfce[] = "xfce4-screensaver";
// OTP-only envelope of the established non-duplex conversation.
inline constexpr char unlockEnvelopeOtpOnly[] = "fic-unlock-totp";

inline std::string fullUnlockEnvelope(const std::string& mandatory) {
    return mandatory +
        "auth [success=ignore perm_denied=1 default=die] pam_localuser.so\n"
        "auth [success=done default=die] pam_fic_unlock_stage.so role=receipt\n"
        "auth required pam_fic_unlock_stage.so role=domain\n";
}

inline std::string passwordUnlockEnvelope(const std::string& mandatory) {
    return "auth required pam_fic_unlock_stage.so role=skip\n" + mandatory +
        "auth [success=1 perm_denied=ignore default=die] pam_localuser.so\n"
        "auth required pam_fic_unlock_stage.so role=domain\n";
}

inline const std::string unlockFullEnvelopeBody =
    fullUnlockEnvelope("@include /etc/pam.d/common-auth\n");
inline const std::string unlockPasswordEnvelopeBody =
    passwordUnlockEnvelope("@include /etc/pam.d/common-auth\n");

inline constexpr char unlockEnvelopeStageModule[] = "pam_fic_unlock_stage.so";

} // namespace fic::identity::pam

#endif // FIC_PAM_UNLOCK_ENVELOPES_H
