#pragma once
#include <string_view>

namespace fic::identity::pam::mfa_v2::admin {
// Translate legacy verifier diagnostics only at the boundary. Never relay
// arbitrary exception text or command output to administrative clients.
inline const char* mfaPreflightReason(std::string_view detail, const char* fallback) {
    const auto has = [&](std::string_view token) { return detail.find(token) != detail.npos; };
    if (has("SSH sessions or authentication children")) return "MfaSshSessions";
    if (has("SSH directive") || has("SSH MFA directive") || has("Match context") ||
        has("SSH quoting") || has("sshd_config")) return "MfaSshDirective";
    if (has("Include")) return "MfaSshInclude";
    if (has("RuntimeNotReady") || has("SSH listener")) return "MfaSshListener";
    if (has("SSH drop-in") || has("SSH v1 launch") || has("ExecStart") ||
        has("SSH EnvironmentFile")) return "MfaSshUnit";
    if (has("NSS passwd")) return "MfaPasswd";
    if (has("NSS shadow")) return "MfaShadow";
    if (has("NSS") || has("passwd and shadow sources")) return "MfaNss";
    if (has("authsucc")) return "MfaAuthsucc";
    if (has("faillock")) return "MfaFaillock";
    if (has("journal")) return "Journal";
    if (has("owner") || has("RecoveryRequired")) return "Ownership";
    if (has("mixed identity")) return "MfaMixed";
    if (has("module") || has("pam_fic_")) return "MfaComponent";
    if (has("PAM") || has("pam_")) return "MfaPam";
    return fallback;
}
}
