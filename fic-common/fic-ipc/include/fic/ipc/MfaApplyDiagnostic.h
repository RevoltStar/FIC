#pragma once
#include <set>
#include <string>

namespace fic::mfa {
// Stable key at the start of the existing policy diagnostic. The rest
// is localized by the daemon and is never interpreted by MFA clients.
inline bool applyDiagnostic(const std::string& code) {
    static const std::set<std::string> codes{
        "MfaSshDirective", "MfaSshInclude", "MfaSshListener", "MfaSshUnit",
        "MfaSshPolicy", "MfaAutologin", "MfaNopasswd", "Authority", "MfaSshSessions",
        "MfaSshPending", "MfaGraphicalPending", "MfaAuthPending",
        "MfaPasswd", "MfaShadow", "MfaNss", "MfaAuthsucc", "MfaFaillock",
        "MfaMixed", "MfaComponent", "MfaPam", "MfaDm", "MfaDmRunning", "MfaIncident", "MfaVnc",
        "MfaXrdp", "SshPreflight", "Journal", "Ownership", "BootstrapRequired", "RecoveryRequired",
        "SystemIntent", "Busy", "Store", "Partial", "ConfigInvalid", "DurabilityUnknown"};
    return codes.count(code) != 0;
}
}
