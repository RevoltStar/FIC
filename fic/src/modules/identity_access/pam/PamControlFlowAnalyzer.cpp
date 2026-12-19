#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include "modules/identity_access/pam/PamOptionFile.h"
#include "pam-modules/UnlockTotp.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <utility>

namespace fic::identity::pam {
namespace {

constexpr std::size_t kMaximumSymbolicStates = 8192;
constexpr std::size_t kMaximumSymbolicTransitions = 250000;
constexpr std::size_t kMaximumTraceSteps = 256;

enum class Impression {
    Undefined,
    Positive,
    Negative
};

enum class IdentitySubject {
    Unknown,
    Local,
    NonLocal
};

enum class ActionKind {
    Ignore,
    Bad,
    Die,
    Ok,
    Done,
    Reset,
    Jump
};

enum class PamModuleRole {
    CredentialAuthenticator,
    CredentialCollector,
    Auxiliary,
    Gate,
    Enforcement,
    TrustedAuthenticator,
    Unknown
};

struct ControlAction {
    ActionKind kind = ActionKind::Bad;
    std::size_t jump = 0;
};

struct ParsedControl {
    std::map<std::string, ControlAction> actions;
    ControlAction defaultAction;
};

struct TrustedAuthenticationBypassEvidence {
    std::string service;
    std::string module;
    fic::platform::PamTrustedAuthenticationBypassReason reason =
        fic::platform::PamTrustedAuthenticationBypassReason::
            AlreadyPrivilegedCaller;
    std::filesystem::path source;
    std::size_t line = 0;
};

struct TrustedAuthenticationExclusionEvidence {
    std::string service;
    std::string module;
    fic::platform::PamTrustedAuthenticationExclusionReason reason =
        fic::platform::PamTrustedAuthenticationExclusionReason::
            ExplicitSubjectExclusion;
    std::string excludedUser;
    std::filesystem::path source;
    std::size_t line = 0;
};

struct Evidence {
    bool unixSucceeded = false;
    bool mfaPrimaryVerified = false;
    bool mfaFactorAfterPrimary = false;
    bool mfaFactorBeforePrimary = false;
    bool mfaFactorVerified = false;
    bool mfaFactorReached = false;
    bool unixPrimaryTokenSourceReached = false;
    bool mfaForwardedToken = false;
    bool mfaSelectorReached = false;
    bool mfaSshPrimaryAdmission = false;
    bool mfaSshDomainAdmission = false;
    bool mfaPreauthFailed = false;
    bool providerReached = false;
    bool providerSucceeded = false;
    bool preauthSucceeded = false;
    bool preauthReached = false;
    bool preauthDenied = false;
    bool preauthFailedClosed = false;
    bool authfailReached = false;
    // Number of authfail executions on this path that observed a real
    // authentication failure. A duplicated authfail rule would account the
    // same failure more than once.
    unsigned authfailExecutions = 0;
    // The authfail rule observed a real failure but its control did not make
    // that failure terminal (ignore/ok/bad-to-continue): the attempt would not
    // be counted by pam_faillock.
    bool authfailIgnored = false;
    bool authsuccReached = false;
    bool authsuccSucceeded = false;
    bool authsuccDenied = false;
    bool scopedPreauthSkipped = false;
    bool scopedAuthfailSkipped = false;
    bool scopedAuthsuccSkipped = false;
    bool accountSucceeded = false;
    // Account-phase pam_faillock lockout rule (preauth strategies).
    bool accountLockoutReached = false;
    bool accountLockoutDenied = false;
    bool authenticationSuccessObserved = false;
    bool authenticationFailureObserved = false;
    // SystemTwoBranch only: factor failures (Google TOTP) and the auxiliary
    // empty-password token re-check must never be accounted as a wrong
    // primary password by pam_faillock.
    bool otpFactorFailureObserved = false;
    bool guardTokenFailureObserved = false;
    // SystemTwoBranch only: an authentication provider was unavailable (as
    // opposed to proving a wrong password). Such a path must not be counted
    // by authfail and must not be required to reach it.
    bool primaryProviderUnavailable = false;
    // Password-group token-state evidence (Rule G symbolic execution):
    // sticky per-path state carried by every symbolic state.
    bool passwordQualitySucceeded = false;
    bool passwordQualityReachedWithoutLocalSubject = false;
    bool passwordUnscopedQualitySucceeded = false;
    bool passwordHistoryReached = false;
    bool passwordHistorySucceeded = false;
    bool passwordInitialHistorySucceeded = false;
    bool passwordAnyHistoryReached = false;
    bool passwordHistoryReachedWithoutLocalSubject = false;
    bool passwordLocalOnlyQualityReached = false;
    bool passwordLocalOnlyQualitySucceeded = false;
    bool passwordLocalProviderSucceeded = false;
    bool passwordDomainProviderSucceeded = false;
    bool passwordConsumerWithoutToken = false;
    // Sticky: once a pam_pwquality.so success happened on the path, the
    // token is produced for the rest of the execution.
    bool passwordTokenProduced = false;
    // Sticky snapshot of the token state at the moment a history rule was
    // FIRST reached on the path: true only when the producer had already
    // succeeded strictly earlier on the same path. A producer success
    // after the history rule does not retroactively satisfy the invariant.
    bool passwordHistoryTokenAvailable = false;
    std::optional<TrustedAuthenticationBypassEvidence>
        trustedAuthenticationBypass;
    std::optional<TrustedAuthenticationExclusionEvidence>
        trustedAuthenticationExclusion;
};

struct ExecutionState {
    Impression impression = Impression::Undefined;
    std::string status = "perm_denied";
    IdentitySubject subject = IdentitySubject::Unknown;
    Evidence evidence;
    std::vector<PamFlowStep> trace;
    bool traceTruncated = false;
};

enum class SshMfaStage { None, Password, Totp, Invalid };

struct ExecutionBudget {
    bool localPasswordHistory = false;
    bool allFaillockInvocationsScoped = false;
    std::size_t transitions = 0;
    bool trackUnix = false;
    bool modelBlankPassword = false;
    const std::filesystem::path* mfaPrimarySource = nullptr;
    const std::filesystem::path* mfaFactorSource = nullptr;
    PamMfaForm mfaForm = PamMfaForm::InteractiveTwoPrompt;
    bool unlockPasswordOnly = false;
    bool systemMfaV2 = false;
    bool systemV2CombinedInput = false;
    SshMfaStage sshStage = SshMfaStage::None;
    SshPamFactor sshFactor = SshPamFactor::GoogleTotp;
    IdentitySubject sshIdentity = IdentitySubject::Unknown;
    bool sshMixed = false;
    // Debian 13 system-wide MFA: the selector outcome is a verified catalog
    // fact, not a client-controlled one.
    const std::string* mfaServiceSelector = nullptr;
    bool mfaSingleInputService = false;
};

std::string lowerCopy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) {
                       return static_cast<char>(std::tolower(c));
                   });
    return value;
}

std::string moduleBaseName(const PamRule& rule) {
    return std::filesystem::path(rule.module).filename().string();
}

std::string compactControl(std::string value) {
    value.erase(std::remove_if(value.begin(), value.end(),
                               [](unsigned char c) { return std::isspace(c); }),
                value.end());
    return value;
}

const fic::platform::PamTrustedAuthenticationExclusionRule*
matchingTrustedAuthenticationExclusion(
    const PamRule& rule,
    const std::string& service,
    const fic::platform::PamPlatformConfig& platformConfig) {
    const std::string module = moduleBaseName(rule);
    const auto matched = std::find_if(
        platformConfig.trustedAuthenticationExclusions.begin(),
        platformConfig.trustedAuthenticationExclusions.end(),
        [&](const auto& candidate) {
            const bool controlMatches =
                candidate.control == rule.control ||
                (!candidate.enforcedControl.empty() &&
                 candidate.enforcedControl == rule.control);
            return candidate.service == service &&
                candidate.module == module &&
                controlMatches &&
                candidate.arguments == rule.arguments &&
                (!candidate.source.has_value() ||
                 candidate.source->lexically_normal() ==
                     rule.source.lexically_normal());
        });
    return matched == platformConfig.trustedAuthenticationExclusions.end()
        ? nullptr
        : &*matched;
}

const std::vector<std::string>& allReturnCodes() {
    static const std::vector<std::string> values = {
        "success", "open_err", "symbol_err", "service_err",
        "system_err", "buf_err", "perm_denied", "auth_err",
        "cred_insufficient", "authinfo_unavail", "user_unknown",
        "maxtries", "new_authtok_reqd", "acct_expired", "session_err",
        "cred_unavail", "cred_expired", "cred_err", "no_module_data",
        "conv_err", "authtok_err", "authtok_recover_err",
        "authtok_lock_busy", "authtok_disable_aging", "try_again",
        "ignore", "abort", "authtok_expired", "module_unknown",
        "bad_item", "conv_again", "incomplete"
    };
    return values;
}

bool knownReturnCode(const std::string& value) {
    const auto& values = allReturnCodes();
    return std::find(values.begin(), values.end(), value) != values.end();
}

std::optional<ControlAction> parseAction(const std::string& token) {
    const std::string action = lowerCopy(token);
    if (action == "ignore") {
        return ControlAction{ActionKind::Ignore, 0};
    }
    if (action == "bad") {
        return ControlAction{ActionKind::Bad, 0};
    }
    if (action == "die") {
        return ControlAction{ActionKind::Die, 0};
    }
    if (action == "ok") {
        return ControlAction{ActionKind::Ok, 0};
    }
    if (action == "done") {
        return ControlAction{ActionKind::Done, 0};
    }
    if (action == "reset") {
        return ControlAction{ActionKind::Reset, 0};
    }
    if (action.empty() ||
        !std::all_of(action.begin(), action.end(), [](unsigned char c) {
            return std::isdigit(c) != 0;
        })) {
        return std::nullopt;
    }
    try {
        const unsigned long parsed = std::stoul(action);
        if (parsed == 0) {
            return ControlAction{ActionKind::Ignore, 0};
        }
        if (parsed > kMaximumSymbolicStates) {
            return std::nullopt;
        }
        return ControlAction{ActionKind::Jump,
                             static_cast<std::size_t>(parsed)};
    } catch (...) {
        return std::nullopt;
    }
}

bool parseControl(const PamRule& rule,
                  ParsedControl& parsed,
                  std::string& error) {
    parsed = ParsedControl{};
    const std::string control = lowerCopy(rule.control);
    const auto setSimple = [&](ActionKind success, ActionKind failure) {
        parsed.defaultAction = ControlAction{failure, 0};
        parsed.actions["success"] = ControlAction{success, 0};
        parsed.actions["new_authtok_reqd"] = ControlAction{success, 0};
    };
    if (control == "required") {
        setSimple(ActionKind::Ok, ActionKind::Bad);
        return true;
    }
    if (control == "requisite") {
        setSimple(ActionKind::Ok, ActionKind::Die);
        return true;
    }
    if (control == "sufficient") {
        setSimple(ActionKind::Done, ActionKind::Ignore);
        return true;
    }
    if (control == "optional") {
        setSimple(ActionKind::Ok, ActionKind::Ignore);
        return true;
    }
    if (control.size() < 2 || control.front() != '[' ||
        control.back() != ']') {
        error = rule.source.string() + ":" + std::to_string(rule.line) +
            ": unsupported PAM control: " + rule.control;
        return false;
    }

    parsed.defaultAction = ControlAction{ActionKind::Bad, 0};
    std::istringstream input(control.substr(1, control.size() - 2));
    std::string assignment;
    std::set<std::string> assigned;
    while (input >> assignment) {
        const auto equals = assignment.find('=');
        if (equals == std::string::npos || equals == 0 ||
            equals + 1 >= assignment.size()) {
            error = rule.source.string() + ":" + std::to_string(rule.line) +
                ": malformed extended PAM control: " + rule.control;
            return false;
        }
        const std::string result = assignment.substr(0, equals);
        const std::string actionText = assignment.substr(equals + 1);
        if ((result != "default" && !knownReturnCode(result)) ||
            !assigned.insert(result).second) {
            error = rule.source.string() + ":" + std::to_string(rule.line) +
                ": unsupported or duplicate PAM result in control: " + result;
            return false;
        }
        const auto action = parseAction(actionText);
        if (!action.has_value()) {
            error = rule.source.string() + ":" + std::to_string(rule.line) +
                ": unsupported PAM action in control: " + actionText;
            return false;
        }
        if (result == "default") {
            parsed.defaultAction = *action;
        } else {
            parsed.actions[result] = *action;
        }
    }
    if (assigned.empty()) {
        error = rule.source.string() + ":" + std::to_string(rule.line) +
            ": empty extended PAM control";
        return false;
    }
    return true;
}

std::vector<std::string> moduleOutcomes(
    const PamRule& rule,
    const std::string& service,
    const fic::platform::PamPlatformConfig& platformConfig) {
    const std::string module = moduleBaseName(rule);
    if (module == unlock::module && (rule.arguments.empty() ||
        rule.arguments == std::vector<std::string>{"forward_pass"})) {
        // Root takes IGNORE and reaches Google in-process. Non-root unlock
        // clients either prove the same TOTP through the helper or fail.
        return unlock::controlsService(service)
            ? std::vector<std::string>{"success", "auth_err", "ignore"}
            : std::vector<std::string>{"ignore"};
    }
    if (module == "pam_permit.so") {
        return {"success"};
    }
    if (module == "pam_deny.so") {
        if (rule.group == PamManagementGroup::Password) {
            return {"authtok_err"};
        }
        return {"auth_err"};
    }
    if (module == "pam_rootok.so") {
        return {"success", "auth_err"};
    }
    if (module == "pam_succeed_if.so") {
        // The exact platform contract makes this a typed two-way subject
        // predicate rather than an arbitrary gate.  Its arguments are known
        // to be syntactically valid and the display manager supplies PAM_USER,
        // so model the two semantic outcomes: admitted subject vs excluded
        // subject.  Unknown pam_succeed_if rules remain nondeterministic over
        // PAM_SERVICE_ERR as before.
        if (matchingTrustedAuthenticationExclusion(
                rule, service, platformConfig) != nullptr) {
            return {"success", "auth_err"};
        }
        return {"success", "auth_err", "service_err"};
    }
    if (module == "pam_localuser.so") {
        return {"success", "perm_denied", "user_unknown", "service_err",
                "system_err", "buf_err", "conv_err", "incomplete"};
    }
    if (module == "pam_faillock.so") {
        return {"success", "auth_err", "buf_err", "conv_err",
                "incomplete", "ignore"};
    }
    if (module == "pam_pwquality.so") {
        return {"success", "authtok_err", "authtok_recover_err",
                "authtok_lock_busy", "user_unknown", "maxtries",
                "try_again", "incomplete"};
    }
    if (module == "pam_passwdqc.so") {
        return {"success", "authtok_err", "authtok_recover_err",
                "authtok_lock_busy", "user_unknown", "maxtries"};
    }
    if (module == "pam_pwhistory.so") {
        return {"success", "system_err", "authtok_err",
                "authtok_recover_err", "authtok_lock_busy",
                "user_unknown", "maxtries", "try_again", "incomplete",
                "ignore"};
    }
    if (module == "pam_tcb.so") {
        // ALT p11 pam0_tcb-1.2-alt2, pam_tcb/pam_unix_auth.c: the auth
        // entry point obtains the user/token and calls _unix_verify_password.
        // PAM_NEW_AUTHTOK_REQD is returned only by pam_sm_acct_mgmt(), not by
        // pam_sm_authenticate(). Keep management-group contracts separate.
        if (rule.group == PamManagementGroup::Auth) {
            return {"success", "abort", "system_err", "buf_err",
                    "conv_err", "incomplete", "user_unknown", "auth_err",
                    "authtok_err", "authinfo_unavail"};
        }
        if (rule.group == PamManagementGroup::Account) {
            return {"success", "abort", "user_unknown", "authinfo_unavail",
                    "cred_insufficient", "acct_expired",
                    "new_authtok_reqd"};
        }
    }
    if (module == "pam_gnome_keyring.so" &&
        rule.group == PamManagementGroup::Auth) {
        // GNOME Keyring 48 gkr-pam-module.c consumes PAM_AUTHTOK to unlock the
        // login keyring; it does not authenticate the login password.
        return {"success", "service_err", "authtok_recover_err",
                "system_err", "buf_err", "bad_item"};
    }
    if (module == "pam_unix.so") {
        if (rule.group == PamManagementGroup::Password) {
            return {"success", "authtok_err", "authtok_recover_err",
                    "authtok_lock_busy", "authtok_disable_aging",
                    "user_unknown", "maxtries", "try_again",
                    "incomplete"};
        }
        return {"success", "auth_err", "user_unknown", "maxtries",
                "authinfo_unavail", "cred_insufficient", "incomplete"};
    }
    // Unknown modules are deliberately nondeterministic. This is what makes
    // an early sufficient/done/jump path fail closed instead of being assumed
    // harmless.
    return allReturnCodes();
}

bool hasArgument(const PamRule& rule, const std::string& argument) {
    return std::find(rule.arguments.begin(), rule.arguments.end(), argument) !=
        rule.arguments.end();
}

bool authenticationFailureResult(const std::string& result) {
    static const std::set<std::string> failures = {
        "auth_err", "cred_insufficient", "authinfo_unavail",
        "user_unknown", "maxtries"
    };
    return failures.find(result) != failures.end();
}

PamModuleRole moduleRole(const std::string& module) {
    static const std::set<std::string> credentialAuthenticators = {
        "pam_ccreds.so", "pam_krb5.so", "pam_ldap.so", "pam_pkcs11.so",
        "pam_sss.so", "pam_tcb.so", "pam_unix.so", "pam_winbind.so"
    };
    static const std::set<std::string> credentialCollectors = {
        // ALT pam_userpass obtains PAM_USER/PAM_AUTHTOK through the PAM
        // conversation. Its result still drives PAM control flow, but it does
        // not verify whether the collected credentials are correct.
        "pam_userpass.so"
    };
    static const std::set<std::string> gates = {
        "pam_access.so", "pam_deny.so", "pam_env.so", "pam_faildelay.so",
        "pam_localuser.so", "pam_nologin.so", "pam_securetty.so",
        "pam_sepermit.so", "pam_shells.so", "pam_succeed_if.so",
        "pam_time.so", "pam_wheel.so"
    };
    static const std::set<std::string> auxiliaries = {
        "pam_gnome_keyring.so"
    };
    if (credentialAuthenticators.find(module) !=
        credentialAuthenticators.end()) {
        return PamModuleRole::CredentialAuthenticator;
    }
    if (credentialCollectors.find(module) != credentialCollectors.end()) {
        return PamModuleRole::CredentialCollector;
    }
    if (gates.find(module) != gates.end()) {
        return PamModuleRole::Gate;
    }
    if (auxiliaries.find(module) != auxiliaries.end()) {
        return PamModuleRole::Auxiliary;
    }
    if (module == "pam_faillock.so") {
        return PamModuleRole::Enforcement;
    }
    if (module == "pam_rootok.so") {
        return PamModuleRole::TrustedAuthenticator;
    }
    return PamModuleRole::Unknown;
}

void recordEvidence(ExecutionState& state,
                    const PamRule& rule,
                    const std::string& result,
                    PamProviderKind provider, bool systemMfaForm,
                    bool localPasswordHistory, bool scopedFaillockSkip,
                    bool systemV2FactorOperation) {
    const std::string module = moduleBaseName(rule);
    const bool expectedProvider = module == pamProviderModuleName(provider);
    if (expectedProvider) {
        state.evidence.providerReached = true;
        if (result == "success") {
            state.evidence.providerSucceeded = true;
        }
    }

    // Password token-state tracking (Rule G): sticky per-path state for
    // the quality producer and the history consumer. The token-availability
    // snapshot is taken when the history rule is FIRST reached: a producer
    // success later on the path must not retroactively satisfy the
    // producer-before-history invariant.
    if (rule.group == PamManagementGroup::Password) {
        if (module == "pam_unix.so" || module == "pam_sss.so") {
            state.evidence.passwordConsumerWithoutToken |=
                hasArgument(rule, "use_authtok") && !state.evidence.passwordTokenProduced;
            state.evidence.passwordLocalProviderSucceeded |=
                module == "pam_unix.so" && result == "success";
            state.evidence.passwordDomainProviderSucceeded |=
                module == "pam_sss.so" && result == "success";
        }
        if (module == "pam_pwquality.so") {
            const bool localOnly = hasArgument(rule, "local_users_only");
            state.evidence.passwordQualityReachedWithoutLocalSubject |=
                state.subject != IdentitySubject::Local;
            state.evidence.passwordLocalOnlyQualityReached |= localOnly;
            state.evidence.passwordLocalOnlyQualitySucceeded |= localOnly && result == "success";
            state.evidence.passwordQualitySucceeded |= result == "success";
            state.evidence.passwordUnscopedQualitySucceeded |= !localOnly && result == "success";
            if (result == "success") {
                state.evidence.passwordTokenProduced = true;
            }
        }
        if (module == "pam_pwhistory.so") {
            state.evidence.passwordAnyHistoryReached = true;
            state.evidence.passwordHistoryReachedWithoutLocalSubject |=
                state.subject != IdentitySubject::Local;
            if (localPasswordHistory && !hasArgument(rule, "use_authtok") &&
                result == "success") {
                state.evidence.passwordInitialHistorySucceeded = true;
                state.evidence.passwordTokenProduced = true;
            }
        }
        if (module == "pam_pwhistory.so" && hasArgument(rule, "use_authtok")) {
            if (!state.evidence.passwordHistoryReached) {
                state.evidence.passwordHistoryTokenAvailable =
                    state.evidence.passwordTokenProduced;
            }
            state.evidence.passwordHistoryReached = true;
            state.evidence.passwordHistorySucceeded |= result == "success";
        }
    }

    if (provider == PamProviderKind::PamFaillock && expectedProvider) {
        if (scopedFaillockSkip) {
            state.evidence.scopedPreauthSkipped |= hasArgument(rule, "preauth");
            state.evidence.scopedAuthfailSkipped |= hasArgument(rule, "authfail");
            state.evidence.scopedAuthsuccSkipped |= hasArgument(rule, "authsucc");
            return;
        }
        if (rule.group == PamManagementGroup::Account) {
            if (result == "success") state.evidence.accountSucceeded = true;
            state.evidence.accountLockoutReached = true;
            state.evidence.accountLockoutDenied |= result == "auth_err";
        } else if (hasArgument(rule, "preauth")) {
            state.evidence.preauthReached = true;
            state.evidence.preauthSucceeded |= result == "success";
            state.evidence.preauthDenied |= result == "auth_err";
        } else if (hasArgument(rule, "authfail")) {
            state.evidence.authfailReached = true;
            // Every executable authfail instance processes the primary
            // failure once; a duplicate rule would process it twice.
            ++state.evidence.authfailExecutions;
        } else if (hasArgument(rule, "authsucc")) {
            state.evidence.authsuccReached = true;
            if (result == "success") {
                state.evidence.authsuccSucceeded = true;
            } else if (result != "ignore") {
                state.evidence.authsuccDenied = true;
            }
        }
        return;
    }

    const PamModuleRole role = moduleRole(module);
    if (rule.group == PamManagementGroup::Auth && !expectedProvider &&
        (role == PamModuleRole::CredentialAuthenticator ||
         role == PamModuleRole::Unknown)) {
        if (systemV2FactorOperation ||
            (systemMfaForm && (module == "pam_google_authenticator.so" || module == unlock::module))) {
            // Factor verification and combined input collection do not check
            // the primary password. Neither can justify faillock accounting.
            state.evidence.otpFactorFailureObserved |=
                (systemV2FactorOperation ? result != "success" : authenticationFailureResult(result));
            return;
        }
        if (systemMfaForm && module == "pam_unix.so" &&
            compactControl(rule.control) == "[success=okdefault=die]") {
            // The auxiliary empty-password guard re-checks the already proven
            // primary token with use_first_pass. A failure here denies the
            // empty token; it is not a new wrong-password attempt.
            state.evidence.guardTokenFailureObserved |=
                authenticationFailureResult(result);
            return;
        }
        if (systemMfaForm && module == "pam_sss.so" &&
            result != "success" && result != "auth_err" &&
            result != "user_unknown")
            state.evidence.primaryProviderUnavailable = true;
        state.evidence.authenticationSuccessObserved |= result == "success";
        state.evidence.authenticationFailureObserved |=
            authenticationFailureResult(result);
    } else if (rule.group == PamManagementGroup::Auth &&
               role == PamModuleRole::TrustedAuthenticator) {
        state.evidence.authenticationSuccessObserved |= result == "success";
    }
}

bool refineIdentitySubject(ExecutionState& state,
                           const PamRule& rule,
                           const std::string& result) {
    if (moduleBaseName(rule) != "pam_localuser.so" ||
        !rule.arguments.empty()) {
        return true;
    }
    // Only membership in the default passwd file is identity evidence.
    // Other statuses still affect the PAM control action.
    IdentitySubject observed = IdentitySubject::Unknown;
    if (result == "success") {
        observed = IdentitySubject::Local;
    } else if (result == "perm_denied") {
        observed = IdentitySubject::NonLocal;
    }
    if (observed == IdentitySubject::Unknown) {
        return true;
    }
    if (state.subject != IdentitySubject::Unknown &&
        state.subject != observed) {
        return false;
    }
    state.subject = observed;
    return true;
}

void recordProviderFailClosedEvidence(
    ExecutionState& state,
    const PamRule& rule,
    const std::string& result,
    const ControlAction& action,
    PamProviderKind provider) {
    if (provider != PamProviderKind::PamFaillock ||
        moduleBaseName(rule) != "pam_faillock.so" ||
        !hasArgument(rule, "preauth") || result == "success" ||
        result == "new_authtok_reqd" || result == "auth_err") {
        return;
    }
    state.evidence.preauthFailedClosed |=
        action.kind == ActionKind::Bad || action.kind == ActionKind::Die;
}

void recordTrustedAuthenticationBypass(
    ExecutionState& state,
    const PamRule& rule,
    const std::string& result,
    const ControlAction& action,
    const std::string& service,
    const fic::platform::PamPlatformConfig& platformConfig) {
    if (rule.group != PamManagementGroup::Auth || result != "success" ||
        action.kind != ActionKind::Done) {
        return;
    }
    const std::string module = moduleBaseName(rule);
    const auto matched = std::find_if(
        platformConfig.trustedAuthenticationBypasses.begin(),
        platformConfig.trustedAuthenticationBypasses.end(),
        [&](const auto& candidate) {
            return candidate.service == service &&
                candidate.module == module &&
                (candidate.control.empty() ||
                 candidate.control == rule.control) &&
                (candidate.arguments.empty() ||
                 candidate.arguments == rule.arguments) &&
                (!candidate.source.has_value() ||
                 candidate.source->lexically_normal() ==
                     rule.source.lexically_normal());
        });
    if (matched == platformConfig.trustedAuthenticationBypasses.end()) {
        return;
    }
    state.evidence.trustedAuthenticationBypass =
        TrustedAuthenticationBypassEvidence{
            service, module, matched->reason, rule.source, rule.line};
}

void recordTrustedAuthenticationExclusion(
    ExecutionState& state,
    const PamRule& rule,
    const std::string& result,
    const ControlAction& action,
    const std::string& service,
    const fic::platform::PamPlatformConfig& platformConfig) {
    if (rule.group != PamManagementGroup::Auth || result != "auth_err" ||
        (action.kind != ActionKind::Bad &&
         action.kind != ActionKind::Die)) {
        return;
    }
    const auto* matched = matchingTrustedAuthenticationExclusion(
        rule, service, platformConfig);
    if (matched == nullptr || matched->excludedUser.empty()) {
        return;
    }
    state.evidence.trustedAuthenticationExclusion =
        TrustedAuthenticationExclusionEvidence{
            service, moduleBaseName(rule), matched->reason,
            matched->excludedUser, rule.source, rule.line};
}

std::string actionName(const ControlAction& action) {
    switch (action.kind) {
    case ActionKind::Ignore:
        return "ignore";
    case ActionKind::Bad:
        return "bad";
    case ActionKind::Die:
        return "die";
    case ActionKind::Ok:
        return "ok";
    case ActionKind::Done:
        return "done";
    case ActionKind::Reset:
        return "reset";
    case ActionKind::Jump:
        return "jump " + std::to_string(action.jump);
    }
    return "unknown";
}

bool sameTrustedAuthenticationBypass(
    const std::optional<TrustedAuthenticationBypassEvidence>& left,
    const std::optional<TrustedAuthenticationBypassEvidence>& right) {
    if (left.has_value() != right.has_value()) {
        return false;
    }
    return !left.has_value() ||
        (left->service == right->service &&
         left->module == right->module &&
         left->reason == right->reason &&
         left->source == right->source &&
         left->line == right->line);
}

bool sameTrustedAuthenticationExclusion(
    const std::optional<TrustedAuthenticationExclusionEvidence>& left,
    const std::optional<TrustedAuthenticationExclusionEvidence>& right) {
    if (left.has_value() != right.has_value()) {
        return false;
    }
    return !left.has_value() ||
        (left->service == right->service &&
         left->module == right->module &&
         left->reason == right->reason &&
         left->excludedUser == right->excludedUser &&
         left->source == right->source &&
         left->line == right->line);
}

bool sameState(const ExecutionState& left, const ExecutionState& right) {
    const auto& a = left.evidence;
    const auto& b = right.evidence;
    return left.impression == right.impression && left.status == right.status &&
        left.subject == right.subject &&
        a.unixSucceeded == b.unixSucceeded &&
        a.mfaPrimaryVerified == b.mfaPrimaryVerified &&
        a.mfaFactorAfterPrimary == b.mfaFactorAfterPrimary &&
        a.mfaFactorBeforePrimary == b.mfaFactorBeforePrimary &&
        a.mfaFactorVerified == b.mfaFactorVerified &&
        a.mfaFactorReached == b.mfaFactorReached &&
        a.unixPrimaryTokenSourceReached == b.unixPrimaryTokenSourceReached &&
        a.mfaForwardedToken == b.mfaForwardedToken &&
        a.mfaSelectorReached == b.mfaSelectorReached &&
        a.mfaSshPrimaryAdmission == b.mfaSshPrimaryAdmission &&
        a.mfaSshDomainAdmission == b.mfaSshDomainAdmission &&
        a.providerReached == b.providerReached &&
        a.providerSucceeded == b.providerSucceeded &&
        a.mfaPreauthFailed == b.mfaPreauthFailed &&
        a.preauthSucceeded == b.preauthSucceeded &&
        a.preauthReached == b.preauthReached &&
        a.preauthDenied == b.preauthDenied &&
        a.preauthFailedClosed == b.preauthFailedClosed &&
        a.authfailReached == b.authfailReached &&
        a.authfailExecutions == b.authfailExecutions &&
        a.authfailIgnored == b.authfailIgnored &&
        a.authsuccReached == b.authsuccReached &&
        a.authsuccSucceeded == b.authsuccSucceeded &&
        a.authsuccDenied == b.authsuccDenied &&
        a.scopedPreauthSkipped == b.scopedPreauthSkipped &&
        a.scopedAuthfailSkipped == b.scopedAuthfailSkipped &&
        a.scopedAuthsuccSkipped == b.scopedAuthsuccSkipped &&
        a.accountSucceeded == b.accountSucceeded &&
        a.accountLockoutReached == b.accountLockoutReached &&
        a.accountLockoutDenied == b.accountLockoutDenied &&
        a.authenticationSuccessObserved == b.authenticationSuccessObserved &&
        a.authenticationFailureObserved == b.authenticationFailureObserved &&
        a.otpFactorFailureObserved == b.otpFactorFailureObserved &&
        a.guardTokenFailureObserved == b.guardTokenFailureObserved &&
        a.primaryProviderUnavailable == b.primaryProviderUnavailable &&
        a.passwordQualitySucceeded == b.passwordQualitySucceeded &&
        a.passwordQualityReachedWithoutLocalSubject == b.passwordQualityReachedWithoutLocalSubject &&
        a.passwordUnscopedQualitySucceeded == b.passwordUnscopedQualitySucceeded &&
        a.passwordHistoryReached == b.passwordHistoryReached &&
        a.passwordHistorySucceeded == b.passwordHistorySucceeded &&
        a.passwordInitialHistorySucceeded == b.passwordInitialHistorySucceeded &&
        a.passwordAnyHistoryReached == b.passwordAnyHistoryReached &&
        a.passwordHistoryReachedWithoutLocalSubject == b.passwordHistoryReachedWithoutLocalSubject &&
        a.passwordLocalOnlyQualityReached == b.passwordLocalOnlyQualityReached &&
        a.passwordLocalOnlyQualitySucceeded == b.passwordLocalOnlyQualitySucceeded &&
        a.passwordLocalProviderSucceeded == b.passwordLocalProviderSucceeded &&
        a.passwordDomainProviderSucceeded == b.passwordDomainProviderSucceeded &&
        a.passwordConsumerWithoutToken == b.passwordConsumerWithoutToken &&
        a.passwordTokenProduced == b.passwordTokenProduced &&
        a.passwordHistoryTokenAvailable == b.passwordHistoryTokenAvailable &&
        sameTrustedAuthenticationBypass(
            a.trustedAuthenticationBypass,
            b.trustedAuthenticationBypass) &&
        sameTrustedAuthenticationExclusion(
            a.trustedAuthenticationExclusion,
            b.trustedAuthenticationExclusion);
}

bool addUnique(std::vector<ExecutionState>& states,
               ExecutionState state,
               std::string& error) {
    if (std::any_of(states.begin(), states.end(), [&](const auto& existing) {
            return sameState(existing, state);
        })) {
        return true;
    }
    if (states.size() >= kMaximumSymbolicStates) {
        error = "PAM symbolic state limit exceeded";
        return false;
    }
    states.push_back(std::move(state));
    return true;
}

bool stackSucceeded(const ExecutionState& state) {
    return state.impression == Impression::Positive &&
        state.status == "success";
}

bool subjectIsRelevant(
    const ExecutionState& state,
    const fic::platform::PamPlatformConfig& platformConfig,
    PamCapability capability) {
    const auto configured = std::find_if(
        platformConfig.capabilities.begin(),
        platformConfig.capabilities.end(),
        [capability](const auto& candidate) {
            return candidate.capability == capability;
        });
    return configured == platformConfig.capabilities.end() ||
        configured->subjectScope !=
            fic::platform::PamIdentitySubjectScope::LocalUsersOnly ||
        state.subject != IdentitySubject::NonLocal;
}

bool executeStack(const std::vector<PamStackEntry>& entries,
                  const ExecutionState& initial,
                  PamProviderKind provider,
                  const std::string& service,
                  const fic::platform::PamPlatformConfig& platformConfig,
                  std::vector<ExecutionState>& completed,
                  std::string& error,
                  ExecutionBudget& budget,
                  std::size_t depth = 0) {
    if (depth > 32) {
        error = "PAM substack depth limit exceeded";
        return false;
    }
    std::vector<std::vector<ExecutionState>> pending(entries.size() + 1);
    pending.front().push_back(initial);

    for (std::size_t index = 0; index < entries.size(); ++index) {
        for (const auto& incoming : pending[index]) {
            const auto& entry = entries[index];
            if (entry.isSubstack()) {
                ExecutionState nestedInitial = incoming;
                PamFlowStep boundary;
                boundary.source = entry.rule.source;
                boundary.line = entry.rule.line;
                boundary.module = "substack " + entry.rule.includeTarget;
                boundary.control = "substack";
                boundary.action = "enter";
                if (nestedInitial.trace.size() < kMaximumTraceSteps) {
                    nestedInitial.trace.push_back(std::move(boundary));
                } else {
                    nestedInitial.traceTruncated = true;
                }
                std::vector<ExecutionState> nestedCompleted;
                if (!executeStack(
                        entry.substack,
                        nestedInitial,
                        provider,
                        service,
                        platformConfig,
                        nestedCompleted,
                        error,
                        budget,
                        depth + 1)) {
                    return false;
                }
                for (auto& state : nestedCompleted) {
                    if (!addUnique(pending[index + 1], std::move(state), error)) {
                        return false;
                    }
                }
                continue;
            }

            ParsedControl control;
            if (!parseControl(entry.rule, control, error)) {
                return false;
            }
            if (budget.mfaPrimarySource &&
                (entry.rule.control == "required" || entry.rule.control == "requisite")) {
                // Linux-PAM's simple controls both map PAM_IGNORE to ignore.
                control.actions["ignore"] = {ActionKind::Ignore, 0};
            }
            const auto& rule = entry.rule;
            const bool selector = budget.sshStage != SshMfaStage::None &&
                rule.source == *budget.mfaFactorSource && rule.module ==
                    (budget.sshFactor == SshPamFactor::ExperimentalV2
                         ? "pam_fic_ssh_stage_v2.so" : "pam_fic_ssh_stage.so");
            const bool primary = budget.mfaPrimarySource &&
                (rule.module == "pam_unix.so" || rule.module == "pam_sss.so");
            const auto module = moduleBaseName(rule);
            const bool collectCombined = budget.systemV2CombinedInput &&
                module == "pam_fic_factor.so" &&
                rule.arguments == std::vector<std::string>{"collect-combined"};
            if (collectCombined &&
                (rule.source != *budget.mfaPrimarySource ||
                 compactControl(rule.control) != "[success=okdefault=die]" ||
                 incoming.subject != IdentitySubject::Local || incoming.evidence.mfaPrimaryVerified ||
                 incoming.evidence.mfaForwardedToken || incoming.impression == Impression::Negative ||
                 incoming.evidence.mfaFactorReached ||
                 (incoming.evidence.preauthReached && !incoming.evidence.preauthSucceeded))) {
                error = "combined System MFA v2 collection is outside the local pre-primary path";
                return false;
            }
            const bool systemV2Factor = budget.systemMfaV2 && module == "pam_fic_factor.so" && !collectCombined;
            if (budget.systemMfaV2 &&
                (module == "pam_google_authenticator.so" || module == unlock::module ||
                 module == "pam_fic_ssh_stage.so")) {
                error = "legacy or SSH factor is outside the System MFA v2 graph";
                return false;
            }
            if (systemV2Factor &&
                (rule.source != *budget.mfaFactorSource || !rule.arguments.empty() ||
                 compactControl(rule.control) != "[success=okdefault=die]" ||
                 incoming.subject != IdentitySubject::Local || !incoming.evidence.mfaPrimaryVerified ||
                 incoming.evidence.mfaFactorReached || incoming.impression == Impression::Negative ||
                 incoming.evidence.authfailReached || incoming.evidence.authsuccReached ||
                 (incoming.evidence.preauthReached && !incoming.evidence.preauthSucceeded) ||
                 incoming.evidence.preauthDenied || incoming.evidence.preauthFailedClosed ||
                 (budget.systemV2CombinedInput && !incoming.evidence.mfaForwardedToken) ||
                 budget.modelBlankPassword)) {
                error = "System MFA v2 factor reachable without admitted local primary evidence";
                return false;
            }
            const bool sshV2Factor = budget.sshFactor == SshPamFactor::ExperimentalV2 &&
                budget.sshStage != SshMfaStage::None && rule.source == *budget.mfaFactorSource &&
                rule.module == "pam_fic_factor.so" &&
                rule.arguments == std::vector<std::string>{"ssh"};
            const bool sshV2Primary = budget.sshFactor == SshPamFactor::ExperimentalV2 &&
                budget.sshStage != SshMfaStage::None && rule.source == *budget.mfaFactorSource &&
                rule.module == "pam_fic_factor.so" &&
                rule.arguments == std::vector<std::string>{budget.sshMixed ? "ssh-primary-mixed" : "ssh-primary"};
            const bool sshV2Domain = budget.sshFactor == SshPamFactor::ExperimentalV2 &&
                budget.sshMixed && budget.sshStage != SshMfaStage::None &&
                rule.source == *budget.mfaFactorSource && rule.module == "pam_fic_factor.so" &&
                rule.arguments == std::vector<std::string>{"ssh-domain"};
            if (budget.sshMixed && budget.sshStage == SshMfaStage::Password && primary &&
                (!incoming.evidence.mfaSshPrimaryAdmission ||
                 (module == "pam_unix.so" && budget.sshIdentity != IdentitySubject::Local) ||
                 (module == "pam_sss.so" && budget.sshIdentity != IdentitySubject::NonLocal))) {
                error = "SSH mixed primary can reach the wrong provider";
                return false;
            }
            if (sshV2Primary && budget.sshStage != SshMfaStage::Password) {
                error = "SSH primary admission is outside the password stage";
                return false;
            }
            const bool factor = systemV2Factor || sshV2Factor ||
                (!budget.systemMfaV2 && budget.mfaFactorSource && rule.source == *budget.mfaFactorSource &&
                 ((rule.module == "pam_google_authenticator.so" &&
                   budget.sshFactor == SshPamFactor::GoogleTotp) ||
                  (budget.mfaForm == PamMfaForm::SystemTwoBranch &&
                   rule.module == unlock::module && !budget.unlockPasswordOnly)));
            const bool mfaPreauth = budget.sshStage != SshMfaStage::None &&
                rule.module == "pam_faillock.so" && hasArgument(rule, "preauth");
            const bool authfail = rule.module == "pam_faillock.so" && hasArgument(rule, "authfail");
            if ((budget.sshStage == SshMfaStage::Password && (factor || sshV2Domain)) ||
                (budget.sshStage == SshMfaStage::Totp && (primary || authfail))) {
                error = "incorrect module reached for the declared SSH PAM stage";
                return false;
            }
            auto results = selector
                ? std::vector<std::string>{budget.sshStage == SshMfaStage::Password ? "success" :
                    budget.sshStage == SshMfaStage::Totp ? "auth_err" : "service_err"}
                : (sshV2Factor || sshV2Primary || sshV2Domain)
                    ? std::vector<std::string>{"auth_err", "conv_err", "service_err"}
                    : moduleOutcomes(rule, service, platformConfig);
            if (sshV2Primary && budget.sshMixed && budget.sshIdentity == IdentitySubject::NonLocal)
                results.push_back("ignore");
            if ((sshV2Primary && (!budget.sshMixed || budget.sshIdentity == IdentitySubject::Local)) ||
                (sshV2Factor && (!budget.sshMixed || budget.sshIdentity == IdentitySubject::Local)) ||
                (sshV2Domain && budget.sshIdentity == IdentitySubject::NonLocal))
                results.push_back("success");
            if (budget.sshMixed && budget.sshIdentity != IdentitySubject::Local &&
                budget.sshStage == SshMfaStage::Password && (mfaPreauth || authfail)) {
                error = "SSH mixed nonlocal subject can reach local password accounting";
                return false;
            }
            if (budget.mfaForm == PamMfaForm::SystemTwoBranch &&
                budget.mfaServiceSelector != nullptr && !budget.systemMfaV2 &&
                moduleBaseName(rule) == "pam_succeed_if.so" &&
                hasArgument(rule, "in") &&
                hasArgument(rule, *budget.mfaServiceSelector)) {
                // The single-input selector is a compiled-in catalog fact for
                // this service; do not model the branch the client cannot use.
                results = {budget.mfaSingleInputService ? "success" : "auth_err"};
            }
            if (budget.unlockPasswordOnly && moduleBaseName(rule) == unlock::module)
                results = {"success"}; // proven same-handle private skip, not factor evidence
            if (mfaPreauth) results.push_back("system_err");
            const bool scopedFaillockSkip = incoming.subject == IdentitySubject::NonLocal &&
                moduleBaseName(rule) == "pam_faillock.so" &&
                (budget.allFaillockInvocationsScoped || hasArgument(rule, "local_users_only"));
            if (scopedFaillockSkip) {
                // Linux-PAM returns success before reading or writing the
                // tally of a known NSS user absent from the local passwd file.
                results = {"success"};
            }
            if (moduleBaseName(rule) == "pam_faillock.so" &&
                hasArgument(rule, "authsucc") &&
                incoming.subject == IdentitySubject::Local) {
                // pam_faillock(8): PAM_IGNORE is documented only for users
                // absent from the passwd database. A local subject is present,
                // so an ignore outcome cannot be used to skip the mandatory
                // reset/lockout decision.
                results.erase(std::remove(results.begin(), results.end(), "ignore"),
                              results.end());
            }
            for (const auto& result : results) {
                if (++budget.transitions > kMaximumSymbolicTransitions) {
                    error = "PAM symbolic transition limit exceeded";
                    return false;
                }
                ExecutionState state = incoming;
                if (!refineIdentitySubject(state, entry.rule, result)) {
                    continue;
                }
                // In the supported files/SSSD password graph pam_unix
                // updates local shadow and pam_sss updates the directory.
                if (budget.localPasswordHistory && result == "success" &&
                    ((state.subject == IdentitySubject::NonLocal &&
                      moduleBaseName(rule) == "pam_unix.so") ||
                     (state.subject == IdentitySubject::Local &&
                      moduleBaseName(rule) == "pam_sss.so")))
                    continue;
                if (budget.trackUnix && result == "success" &&
                    moduleBaseName(entry.rule) == "pam_unix.so") {
                    // Debian pam_unix does not accept an empty token without
                    // a null option. Treat all three null options as capable
                    // of success, even when runtime conditions would deny.
                    if (budget.modelBlankPassword &&
                        !hasArgument(entry.rule, "nullok") &&
                        !hasArgument(entry.rule, "nullok_secure") &&
                        !hasArgument(entry.rule, "nullresetok")) {
                        continue;
                    }
                    state.evidence.unixSucceeded = true;
                }
                if (budget.mfaForm == PamMfaForm::SystemTwoBranch &&
                    budget.mfaPrimarySource && rule.source == *budget.mfaPrimarySource &&
                    rule.module == "pam_unix.so" &&
                    hasArgument(rule, "try_first_pass") && !hasArgument(rule, "use_first_pass")) {
                    state.evidence.unixPrimaryTokenSourceReached = true;
                }
                state.evidence.mfaFactorReached |= factor;
                if (selector) state.evidence.mfaSelectorReached = true;
                if (sshV2Primary && (result == "success" ||
                    (budget.sshMixed && result == "ignore"))) state.evidence.mfaSshPrimaryAdmission = true;
                if (sshV2Domain && result == "success") state.evidence.mfaSshDomainAdmission = true;
                if (collectCombined && result == "success") state.evidence.mfaForwardedToken = true;
                if (mfaPreauth && result != "success") state.evidence.mfaPreauthFailed = true;
                if (budget.mfaPrimarySource && result == "success") {
                    if (rule.module == "pam_unix.so" &&
                        ((!budget.systemMfaV2 && state.subject == IdentitySubject::NonLocal) ||
                         (budget.modelBlankPassword &&
                          !hasArgument(rule, "nullok") &&
                          !hasArgument(rule, "nullok_secure") &&
                          !hasArgument(rule, "nullresetok")))) continue;
                    if (!budget.systemMfaV2 && rule.module == "pam_sss.so" &&
                        state.subject == IdentitySubject::Local)
                        continue;
                    if (primary && rule.source == *budget.mfaPrimarySource) {
                        const bool directSssd = budget.systemMfaV2 && rule.module == "pam_sss.so" &&
                            hasArgument(rule, "forward_pass");
                        const bool tokenAccepted = directSssd ||
                            (budget.mfaForm == PamMfaForm::SystemTwoBranch
                                ? (state.subject == IdentitySubject::NonLocal
                                    ? (rule.module == "pam_sss.so" &&
                                       state.evidence.unixPrimaryTokenSourceReached &&
                                       hasArgument(rule, "use_first_pass"))
                                    : (budget.unlockPasswordOnly || !budget.mfaSingleInputService ||
                                       (state.evidence.mfaForwardedToken &&
                                        (hasArgument(rule, "use_first_pass") ||
                                         hasArgument(rule, "try_first_pass")))))
                                : (budget.mfaForm != PamMfaForm::SingleInputForwardPass ||
                                   (state.evidence.mfaForwardedToken &&
                                    hasArgument(rule, "use_first_pass"))));
                        // For v2 the backend must match the identity evidence in
                        // force at the successful rule. A later pam_localuser
                        // verdict cannot reinterpret an earlier primary success.
                        const bool matchingProvider = !budget.systemMfaV2 ||
                            (rule.module == "pam_unix.so" && state.subject == IdentitySubject::Local) ||
                            (rule.module == "pam_sss.so" && state.subject == IdentitySubject::NonLocal);
                        const bool combinedToken = !budget.systemV2CombinedInput || rule.module != "pam_unix.so" ||
                            (state.evidence.mfaForwardedToken && hasArgument(rule,"use_first_pass"));
                        if (tokenAccepted && matchingProvider && combinedToken)
                            state.evidence.mfaPrimaryVerified = true;
                    } else if (factor) {
                        state.evidence.mfaFactorVerified = true;
                        state.evidence.mfaFactorBeforePrimary =
                            !state.evidence.mfaPrimaryVerified;
                        state.evidence.mfaFactorAfterPrimary = state.evidence.mfaPrimaryVerified;
                        state.evidence.mfaForwardedToken = hasArgument(rule, "forward_pass");
                    }
                }
                recordEvidence(state, entry.rule, result, provider,
                               budget.mfaForm == PamMfaForm::SystemTwoBranch ||
                               budget.sshStage != SshMfaStage::None,
                               budget.localPasswordHistory, scopedFaillockSkip, systemV2Factor || collectCombined);
                if ((budget.systemMfaV2 || budget.sshFactor == SshPamFactor::ExperimentalV2) &&
                    module == "pam_unix.so" && result != "auth_err" && result != "success")
                    state.evidence.primaryProviderUnavailable = true;
                const auto found = control.actions.find(result);
                const ControlAction action = found == control.actions.end()
                    ? control.defaultAction
                    : found->second;
                if (provider == PamProviderKind::PamFaillock &&
                    moduleBaseName(entry.rule) == "pam_faillock.so" &&
                    hasArgument(entry.rule, "authfail") &&
                    authenticationFailureResult(result) &&
                    action.kind != ActionKind::Bad &&
                    action.kind != ActionKind::Die) {
                    // The wrong password reached authfail but the control does
                    // not terminate the failure: pam_faillock would still
                    // record it, yet the stack could continue to a later
                    // success. This is not a reliable accounting barrier.
                    state.evidence.authfailIgnored = true;
                }
                if (budget.mfaPrimarySource && action.kind == ActionKind::Reset) {
                    error = "reset is outside the supported MFA authentication contract";
                    return false;
                }
                recordProviderFailClosedEvidence(
                    state, entry.rule, result, action, provider);
                recordTrustedAuthenticationExclusion(
                    state, entry.rule, result, action, service,
                    platformConfig);
                if (state.trace.size() < kMaximumTraceSteps) {
                    state.trace.push_back({
                        entry.rule.source,
                        entry.rule.line,
                        entry.rule.module,
                        result,
                        entry.rule.control,
                        actionName(action)
                    });
                } else {
                    state.traceTruncated = true;
                }

                bool terminate = false;
                switch (action.kind) {
                case ActionKind::Reset:
                    state.impression = initial.impression;
                    state.status = initial.status;
                    break;
                case ActionKind::Ok:
                case ActionKind::Done:
                    if (state.impression == Impression::Undefined ||
                        (state.impression == Impression::Positive &&
                         state.status == "success")) {
                        if (result != "ignore") {
                            state.impression = Impression::Positive;
                            state.status = result;
                        }
                    }
                    terminate = action.kind == ActionKind::Done &&
                        state.impression == Impression::Positive;
                    break;
                case ActionKind::Bad:
                case ActionKind::Die:
                    if (state.impression != Impression::Negative) {
                        state.impression = Impression::Negative;
                        state.status = result == "ignore"
                            ? "perm_denied"
                            : result;
                    }
                    terminate = action.kind == ActionKind::Die;
                    break;
                case ActionKind::Ignore:
                    break;
                case ActionKind::Jump: {
                    const std::size_t next = index + 1 + action.jump;
                    if (next > entries.size()) {
                        state.impression = Impression::Negative;
                        state.status = "perm_denied";
                        terminate = true;
                    } else if (!addUnique(
                                   pending[next], std::move(state), error)) {
                        return false;
                    }
                    if (!terminate) {
                        continue;
                    }
                    break;
                }
                }

                if (terminate &&
                    state.impression == Impression::Positive &&
                    (state.status == "success" ||
                     state.status == "new_authtok_reqd")) {
                    recordTrustedAuthenticationBypass(
                        state,
                        entry.rule,
                        result,
                        action,
                        service,
                        platformConfig);
                }
                if (terminate) {
                    if (!addUnique(completed, std::move(state), error)) {
                        return false;
                    }
                } else if (!addUnique(
                               pending[index + 1], std::move(state), error)) {
                    return false;
                }
            }
        }
    }

    for (auto& state : pending.back()) {
        if (!addUnique(completed, std::move(state), error)) {
            return false;
        }
    }
    return true;
}

bool stackHasFaillockRole(const std::vector<PamStackEntry>& entries,
                          const std::string& role,
                          PamManagementGroup group) {
    for (const auto& entry : entries) {
        if (entry.isSubstack()) {
            if (stackHasFaillockRole(entry.substack, role, group)) {
                return true;
            }
            continue;
        }
        if (entry.rule.group != group ||
            moduleBaseName(entry.rule) != "pam_faillock.so") {
            continue;
        }
        if (group == PamManagementGroup::Account ||
            hasArgument(entry.rule, role)) {
            return true;
        }
    }
    return false;
}

PamFlowViolation violationForState(PamFlowViolationKind kind,
                                   const PamEffectiveStack& stack,
                                   const std::string& message,
                                   const ExecutionState& state) {
    return {kind,
            stack.service,
            stack.group,
            message,
            state.trace,
            state.traceTruncated};
}

void addFirstViolation(PamControlFlowAnalysis& analysis,
                       PamFlowViolation violation) {
    const bool duplicate = std::any_of(
        analysis.violations.begin(), analysis.violations.end(),
        [&](const PamFlowViolation& existing) {
            return existing.kind == violation.kind &&
                existing.service == violation.service &&
                existing.group == violation.group;
        });
    if (!duplicate) {
        analysis.violations.push_back(std::move(violation));
    }
}

void addAcceptedTrustedAuthenticationBypass(
    PamControlFlowAnalysis& analysis,
    const ExecutionState& state) {
    if (!state.evidence.trustedAuthenticationBypass.has_value()) {
        return;
    }
    const auto& evidence = *state.evidence.trustedAuthenticationBypass;
    const bool duplicate = std::any_of(
        analysis.acceptedTrustedAuthenticationBypasses.begin(),
        analysis.acceptedTrustedAuthenticationBypasses.end(),
        [&](const auto& existing) {
            return existing.service == evidence.service &&
                existing.module == evidence.module &&
                existing.reason == evidence.reason &&
                existing.source == evidence.source &&
                existing.line == evidence.line;
        });
    if (!duplicate) {
        analysis.acceptedTrustedAuthenticationBypasses.push_back({
            evidence.service,
            evidence.module,
            evidence.reason,
            evidence.source,
            evidence.line,
            state.trace,
            state.traceTruncated
        });
    }
}

void addAcceptedTrustedAuthenticationExclusion(
    PamControlFlowAnalysis& analysis,
    const ExecutionState& state) {
    if (!state.evidence.trustedAuthenticationExclusion.has_value()) {
        return;
    }
    const auto& evidence = *state.evidence.trustedAuthenticationExclusion;
    const bool duplicate = std::any_of(
        analysis.acceptedTrustedAuthenticationExclusions.begin(),
        analysis.acceptedTrustedAuthenticationExclusions.end(),
        [&](const auto& existing) {
            return existing.service == evidence.service &&
                existing.module == evidence.module &&
                existing.reason == evidence.reason &&
                existing.excludedUser == evidence.excludedUser &&
                existing.source == evidence.source &&
                existing.line == evidence.line;
        });
    if (!duplicate) {
        analysis.acceptedTrustedAuthenticationExclusions.push_back({
            evidence.service,
            evidence.module,
            evidence.reason,
            evidence.excludedUser,
            evidence.source,
            evidence.line,
            state.trace,
            state.traceTruncated
        });
    }
}

bool pamFaillockRootLockoutEnabled(
    const fic::platform::PamPlatformConfig& platformConfig,
    bool& enabled,
    std::string& error) {
    const auto capability = std::find_if(
        platformConfig.capabilities.begin(),
        platformConfig.capabilities.end(),
        [](const auto& candidate) {
            return candidate.capability ==
                       fic::platform::PamCapability::AuthenticationLockout &&
                candidate.provider == fic::platform::PamProviderKind::PamFaillock;
        });
    if (capability == platformConfig.capabilities.end() ||
        capability->configPath.empty()) {
        error = "pam_faillock root-lockout state cannot be determined: "
                "the platform has no canonical faillock configuration path";
        return false;
    }

    std::string enabledError;
    if (PamOptionFile::hasFlag(
            capability->configPath, "even_deny_root", true, enabledError)) {
        enabled = true;
        error.clear();
        return true;
    }
    std::string disabledError;
    if (PamOptionFile::hasFlag(
            capability->configPath, "even_deny_root", false, disabledError)) {
        enabled = false;
        error.clear();
        return true;
    }
    error = "could not determine pam_faillock even_deny_root state: " +
        (disabledError.empty() ? enabledError : disabledError);
    return false;
}

bool analyzePasswordStack(const PamEffectiveStack& stack,
                          PamCapability capability,
                          PamProviderKind provider,
                          const fic::platform::PamPlatformConfig& platformConfig,
                          PamControlFlowAnalysis& analysis,
                          std::string& error) {
    std::vector<ExecutionState> states;
    ExecutionBudget budget;
    if (!executeStack(
            stack.entries,
            ExecutionState{},
            provider,
            stack.service,
            platformConfig,
            states,
            error,
            budget)) {
        return false;
    }
    const auto successful = std::find_if(
        states.begin(), states.end(), [&](const ExecutionState& state) {
            return subjectIsRelevant(
                       state, platformConfig, capability) &&
                stackSucceeded(state);
        });
    if (successful == states.end()) {
        addFirstViolation(analysis, violationForState(
            PamFlowViolationKind::UnsupportedControlFlow,
            stack,
            "no successful password-change path can be proven",
            states.empty() ? ExecutionState{} : states.front()));
        return true;
    }
    for (const auto& state : states) {
        if (!subjectIsRelevant(
                state, platformConfig, capability)) {
            continue;
        }
        if (stackSucceeded(state) && !state.evidence.providerSucceeded) {
            addFirstViolation(analysis, violationForState(
                PamFlowViolationKind::PasswordEnforcementBypass,
                stack,
                "successful password-change path bypasses " +
                    pamProviderName(provider),
                state));
        }
    }
    return true;
}

enum class PasswordFlowResult {
    Analyzed,
    Error
};

PasswordFlowResult analyzePasswordFlowInternal(
    const PamEffectiveStack& stack,
    const fic::platform::PamPlatformConfig& platformConfig,
    const PamPasswordFlowRequirements& requirements,
    PamPasswordFlowAnalysis& analysis,
    std::string& error) {
    analysis = PamPasswordFlowAnalysis{};

    // Symbolic execution with the SAME interpreter semantics as every
    // other group analysis (jumps, substack scoping, unknown modules
    // nondeterministic, budget limits fail closed). pam_pwquality.so is
    // the quality/token producer and pam_pwhistory.so the history
    // consumer; their behavior is tracked through the per-path sticky
    // token-state evidence.
    std::vector<ExecutionState> states;
    ExecutionBudget budget;
    budget.localPasswordHistory = requirements.localHistory || requirements.requireLocalQualityReach;
    if (!executeStack(
            stack.entries,
            ExecutionState{},
            PamProviderKind::PamPwquality,
            stack.service,
            platformConfig,
            states,
            error,
            budget)) {
        return PasswordFlowResult::Error;
    }
    // No successful path provable at all: the flow cannot be used as a
    // security proof (fail closed, UnsupportedControlFlow).
    const auto successfulFirst = std::find_if(
        states.begin(), states.end(), [&](const ExecutionState& state) {
            return stackSucceeded(state);
        });
    if (successfulFirst == states.end()) {
        PamFlowViolation violation;
        violation.kind = PamFlowViolationKind::UnsupportedControlFlow;
        violation.service = stack.service;
        violation.group = PamManagementGroup::Password;
        violation.message =
            "no successful password-change path can be proven (fail "
            "closed)";
        analysis.violations.push_back(std::move(violation));
        return PasswordFlowResult::Analyzed;
    }

    const bool requireClassifiedProviders =
        requirements.localHistory || requirements.requireLocalQualityReach;
    bool hasSssd = false;
    if (requireClassifiedProviders) {
        std::vector<const PamStackEntry*> pending;
        for (const auto& entry : stack.entries) pending.push_back(&entry);
        while (!pending.empty()) {
            const auto* entry = pending.back();
            pending.pop_back();
            hasSssd |= moduleBaseName(entry->rule) == "pam_sss.so";
            for (const auto& child : entry->substack) pending.push_back(&child);
        }
    }

    bool localSuccess = false;
    bool domainSuccess = false;
    analysis.qualityNonBypassable = true;
    analysis.historyNonBypassable = true;
    analysis.historyAlwaysHasTokenProducer = true;
    for (const auto& state : states) {
        if (((requirements.requireLocalHistoryReach &&
              state.evidence.passwordHistoryReachedWithoutLocalSubject) ||
             (requirements.requireLocalQualityReach &&
              state.evidence.passwordQualityReachedWithoutLocalSubject)) &&
            analysis.violations.empty()) {
            analysis.violations.push_back(violationForState(
                PamFlowViolationKind::PasswordEnforcementBypass, stack,
                "password enforcement is reachable without a proven local subject", state));
        }
        if (!stackSucceeded(state)) {
            continue;
        }
        const auto& evidence = state.evidence;
        const bool nonLocal = state.subject == IdentitySubject::NonLocal;
        if (requireClassifiedProviders) {
            localSuccess |= state.subject == IdentitySubject::Local &&
                evidence.passwordLocalProviderSucceeded;
            domainSuccess |= nonLocal && evidence.passwordDomainProviderSucceeded;
            if (analysis.violations.empty() &&
                (state.subject == IdentitySubject::Unknown ||
                 (requirements.localHistory && nonLocal && evidence.passwordAnyHistoryReached) ||
                 (requirements.historyInitial && !nonLocal &&
                  evidence.passwordLocalOnlyQualityReached) ||
                 (requirements.historyInitial && nonLocal &&
                  !evidence.passwordLocalOnlyQualitySucceeded) ||
                 evidence.passwordConsumerWithoutToken ||
                 (nonLocal ? !evidence.passwordDomainProviderSucceeded
                           : !evidence.passwordLocalProviderSucceeded))) {
                PamFlowViolation violation;
                violation.kind = PamFlowViolationKind::PasswordEnforcementBypass;
                violation.service = stack.service;
                violation.group = PamManagementGroup::Password;
                violation.message =
                    "successful password path lacks the required classified provider, "
                    "branch isolation or prior token";
                violation.path = state.trace;
                violation.pathTruncated = state.traceTruncated;
                analysis.violations.push_back(std::move(violation));
            }
        }
        // Quality may succeed before the first classifier in Consumer mode.
        const bool qualityOnPath = evidence.passwordUnscopedQualitySucceeded ||
            ((!requirements.localHistory || state.subject == IdentitySubject::Local) &&
             evidence.passwordQualitySucceeded);
        const bool qualityRequired = requirements.requireQuality &&
            !((requirements.localHistory || requirements.requireLocalQualityReach) && nonLocal);
        const bool historyOnPath = requirements.historyInitial
            ? evidence.passwordInitialHistorySucceeded
            : evidence.passwordHistoryReached && evidence.passwordHistorySucceeded;
        // Token-state invariant: a history rule on the path requires the
        // token to have been produced BEFORE the history rule ran on that
        // same path. The sticky passwordTokenProduced flag alone would
        // also accept a producer that ran AFTER the history rule, so the
        // path ordering is enforced by the evidence combination: when the
        // history rule was reached, the token must already have existed
        // (producer success strictly earlier than the history success on
        // the path). The symbolic execution explores paths in control-flow
        // order, so a state that reached history without a prior producer
        // success keeps passwordTokenProduced == false at the history
        // step; we capture that with a dedicated sticky flag set in
        // recordEvidence when the history rule runs.
        const bool producerBeforeHistory =
            state.evidence.passwordHistoryReached
                ? state.evidence.passwordHistoryTokenAvailable
                : (requirements.historyInitial ? historyOnPath : qualityOnPath);
        const bool historyRequired = requirements.requireHistory &&
            !(requirements.localHistory && nonLocal);
        if (!qualityOnPath && !(requirements.localHistory && nonLocal)) {
            analysis.qualityNonBypassable = false;
        }
        if (!historyOnPath && !(requirements.localHistory && nonLocal)) {
            analysis.historyNonBypassable = false;
        }
        if (state.evidence.passwordHistoryReached &&
            !producerBeforeHistory) {
            analysis.historyAlwaysHasTokenProducer = false;
        }
        if (analysis.violations.empty() &&
            ((qualityRequired && !qualityOnPath) ||
             (historyRequired && (!historyOnPath || !producerBeforeHistory)))) {
            PamFlowViolation violation;
            violation.kind =
                PamFlowViolationKind::PasswordEnforcementBypass;
            violation.service = stack.service;
            violation.group = PamManagementGroup::Password;
            violation.message =
                qualityRequired && !qualityOnPath
                ? "successful password-change path bypasses pam_pwquality.so"
                : !historyOnPath
                ? "successful password-change path bypasses "
                  "pam_pwhistory.so use_authtok"
                : "successful password-change path reaches "
                  "pam_pwhistory.so without a proven token producer "
                  "(PasswordTokenProducerBypass)";
            violation.path = state.trace;
            violation.pathTruncated = state.traceTruncated;
            analysis.violations.push_back(std::move(violation));
        }
    }
    if (requireClassifiedProviders && analysis.violations.empty() &&
        (!localSuccess || (hasSssd && !domainSuccess))) {
        PamFlowViolation violation;
        violation.kind = PamFlowViolationKind::UnsupportedControlFlow;
        violation.service = stack.service;
        violation.group = PamManagementGroup::Password;
        violation.message = "no successful path for a supported password subject";
        analysis.violations.push_back(std::move(violation));
    }
    return PasswordFlowResult::Analyzed;
}

bool analyzeFaillockStack(PamConfiguration& configuration,
                          const fic::platform::PamPlatformConfig& platformConfig,
                          const std::string& service,
                          PamControlFlowAnalysis& analysis,
                          std::string& error,
                          bool allFaillockInvocationsScoped) {
    PamEffectiveStack authStack;
    if (!configuration.buildEffectiveStack(
            service, PamManagementGroup::Auth, authStack, error)) {
        return false;
    }
    std::vector<ExecutionState> authStates;
    ExecutionBudget authBudget;
    authBudget.allFaillockInvocationsScoped = allFaillockInvocationsScoped;
    if (!executeStack(
            authStack.entries,
            ExecutionState{},
            PamProviderKind::PamFaillock,
            service,
            platformConfig,
            authStates,
            error,
            authBudget)) {
        return false;
    }
    const bool authsuccTopology = stackHasFaillockRole(
        authStack.entries, "authsucc", PamManagementGroup::Auth);
    const bool accountTopology = !authsuccTopology;
    // Invariant: pam_faillock authfail accounting must run only after
    // authentication failure can no longer be recovered by another
    // credential provider. A credential authenticator placed after the
    // authfail rule can never run: an earlier provider's success jumps
    // past the remainder of the primary block, and a failure reaches the
    // authfail rule first, which terminates the stack.
    const auto authfailIndex = std::find_if(
        authStack.entries.begin(), authStack.entries.end(),
        [](const PamStackEntry& entry) {
            const PamRule& rule = entry.rule;
            return rule.group == PamManagementGroup::Auth &&
                moduleBaseName(rule) == "pam_faillock.so" &&
                hasArgument(rule, "authfail");
        });
    if (authfailIndex != authStack.entries.end()) {
        const auto lateProvider = std::find_if(
            std::next(authfailIndex), authStack.entries.end(),
            [](const PamStackEntry& entry) {
                return entry.rule.group == PamManagementGroup::Auth &&
                    moduleRole(moduleBaseName(entry.rule)) ==
                    PamModuleRole::CredentialAuthenticator;
            });
        if (lateProvider != authStack.entries.end()) {
            PamFlowViolation violation;
            violation.kind = PamFlowViolationKind::ProviderUnreachable;
            violation.service = service;
            violation.group = PamManagementGroup::Auth;
            violation.message =
                "credential provider " +
                moduleBaseName(lateProvider->rule) +
                " follows the pam_faillock authfail accounting rule and can "
                "never be reached; authentication failure would be accounted "
                "even though it is still recoverable by this provider";
            violation.path.push_back({
                lateProvider->rule.source,
                lateProvider->rule.line,
                lateProvider->rule.module,
                "unreachable",
                lateProvider->rule.control,
                "unreachable"
            });
            addFirstViolation(analysis, std::move(violation));
        }
    }
    // A positive termination with PAM_NEW_AUTHTOK_REQD is a successful
    // authentication outcome (the stack asks for a token update), not a
    // failed one; unknown Additional modules may legitimately end such a
    // path, so the faillock classification must not treat it as a failure.
    const auto terminatedPositively = [](const ExecutionState& state) {
        return state.impression == Impression::Positive &&
            (state.status == "success" ||
             state.status == "new_authtok_reqd");
    };
    const auto successful = std::find_if(
        authStates.begin(), authStates.end(), [&](const ExecutionState& state) {
            return subjectIsRelevant(
                       state, platformConfig,
                       PamCapability::AuthenticationLockout) &&
                terminatedPositively(state);
        });
    if (successful == authStates.end()) {
        addFirstViolation(analysis, violationForState(
            PamFlowViolationKind::UnsupportedControlFlow,
            authStack,
            "no successful authentication path can be proven",
            authStates.empty() ? ExecutionState{} : authStates.front()));
    }

    for (const auto& state : authStates) {
        if (!subjectIsRelevant(
                state, platformConfig,
                PamCapability::AuthenticationLockout)) {
            if (allFaillockInvocationsScoped && terminatedPositively(state) &&
                !state.evidence.authenticationSuccessObserved &&
                !state.evidence.trustedAuthenticationBypass.has_value()) {
                addFirstViolation(analysis, violationForState(
                    PamFlowViolationKind::AuthenticationBypass, authStack,
                    "successful nonlocal path has no credential-provider success", state));
            }
            continue;
        }
        if (terminatedPositively(state)) {
            if (state.evidence.trustedAuthenticationBypass.has_value()) {
                addAcceptedTrustedAuthenticationBypass(analysis, state);
                continue;
            }
            if (authsuccTopology &&
                state.evidence.authenticationFailureObserved &&
                state.evidence.authfailReached) {
                addFirstViolation(analysis, violationForState(
                    PamFlowViolationKind::RecoverableFailureAccounting,
                    authStack,
                    "authentication failure was accounted by pam_faillock "
                    "authfail but the stack still terminated successfully",
                    state));
                continue;
            }
            if (authsuccTopology && state.evidence.authsuccDenied) {
                addFirstViolation(analysis, violationForState(
                    PamFlowViolationKind::AuthenticationBypass,
                    authStack,
                    "successful authentication path bypasses the pam_faillock "
                    "authsucc lockout denial",
                    state));
                continue;
            }
            if ((state.evidence.authenticationFailureObserved &&
                 !state.evidence.authenticationSuccessObserved) ||
                !state.evidence.providerReached ||
                // preauth_required topologies deliberately let a locked
                // user finish the authentication phase (preauth denied,
                // stack continues); the denial is enforced by the
                // separately verified account phase, so an auth-phase
                // success after a preauth denial is not a bypass.
                (accountTopology && !state.evidence.preauthSucceeded &&
                 !state.evidence.preauthDenied)) {
                addFirstViolation(analysis, violationForState(
                    PamFlowViolationKind::AuthenticationBypass,
                    authStack,
                    "successful authentication path bypasses the pam_faillock "
                    "lockout check",
                    state));
            } else if (authsuccTopology &&
                       !state.evidence.authsuccSucceeded) {
                addFirstViolation(analysis, violationForState(
                    PamFlowViolationKind::SuccessAccountingBypass,
                    authStack,
                    "successful authentication path bypasses pam_faillock "
                    "authsucc accounting",
                    state));
            }
        } else if (authsuccTopology && state.evidence.authsuccSucceeded &&
                   state.impression == Impression::Negative) {
            const auto& exclusion =
                state.evidence.trustedAuthenticationExclusion;
            if (exclusion.has_value() && exclusion->excludedUser == "root") {
                bool rootLockoutEnabled = false;
                if (!pamFaillockRootLockoutEnabled(
                        platformConfig, rootLockoutEnabled, error)) {
                    return false;
                }
                if (!rootLockoutEnabled) {
                    addAcceptedTrustedAuthenticationExclusion(analysis, state);
                    continue;
                }
                addFirstViolation(analysis, violationForState(
                    PamFlowViolationKind::PrematureSuccessAccounting,
                    authStack,
                    "pam_faillock authsucc reset the root tally on a path "
                    "that the PAM service explicitly excludes from "
                    "successful authentication while even_deny_root is "
                    "enabled",
                    state));
                continue;
            }
            addFirstViolation(analysis, violationForState(
                PamFlowViolationKind::PrematureSuccessAccounting,
                authStack,
                "pam_faillock authsucc success accounting happened on a "
                "path that finally failed authentication",
                state));
        } else if (state.evidence.authenticationFailureObserved &&
                   !state.evidence.authenticationSuccessObserved &&
                   !state.evidence.authfailReached &&
                   !state.evidence.preauthDenied &&
                   !state.evidence.preauthFailedClosed) {
            addFirstViolation(analysis, violationForState(
                PamFlowViolationKind::FailureAccountingBypass,
                authStack,
                "failed authentication path bypasses pam_faillock authfail "
                "accounting",
                state));
        }
    }

    if (!accountTopology) {
        return true;
    }

    PamEffectiveStack accountStack;
    if (!configuration.buildEffectiveStack(
            service, PamManagementGroup::Account, accountStack, error)) {
        return false;
    }
    std::vector<ExecutionState> accountStates;
    ExecutionBudget accountBudget;
    accountBudget.allFaillockInvocationsScoped = allFaillockInvocationsScoped;
    if (!executeStack(
            accountStack.entries,
            ExecutionState{},
            PamProviderKind::PamFaillock,
            service,
            platformConfig,
            accountStates,
            error,
            accountBudget)) {
        return false;
    }
    const auto accountSuccess = std::find_if(
        accountStates.begin(), accountStates.end(),
        [&](const ExecutionState& state) {
            return subjectIsRelevant(
                       state, platformConfig,
                       PamCapability::AuthenticationLockout) &&
                stackSucceeded(state);
        });
    if (accountSuccess == accountStates.end()) {
        addFirstViolation(analysis, violationForState(
            PamFlowViolationKind::UnsupportedControlFlow,
            accountStack,
            "no successful account-management path can be proven",
            accountStates.empty() ? ExecutionState{} : accountStates.front()));
        return true;
    }
    for (const auto& state : accountStates) {
        if (!subjectIsRelevant(
                state, platformConfig,
                PamCapability::AuthenticationLockout)) {
            continue;
        }
        if (stackSucceeded(state) && !state.evidence.accountSucceeded) {
            addFirstViolation(analysis, violationForState(
                PamFlowViolationKind::SuccessAccountingBypass,
                accountStack,
                "successful account path bypasses pam_faillock success "
                "accounting",
                state));
        }
    }
    return true;
}

bool sameExecutableRule(const PamRule& left, const PamRule& right) {
    return left.source == right.source && left.group == right.group &&
        left.control == right.control && left.module == right.module &&
        left.arguments == right.arguments && left.includeKind == right.includeKind &&
        left.includeTarget == right.includeTarget;
}

bool proveSuppressedScope(const std::vector<PamStackEntry>& original,
                          const std::vector<PamStackEntry>& suppressed,
                          const PamRule& target, std::size_t& removed,
                          std::string& error) {
    std::size_t next = 0;
    std::optional<std::size_t> removedPosition;
    for (std::size_t index = 0; index < original.size(); ++index) {
        const auto& entry = original[index];
        if (entry.rule.source == target.source && entry.rule.line == target.line &&
            sameExecutableRule(entry.rule, target)) {
            if (entry.isSubstack() || !entry.substack.empty() || index + 1 == original.size()) {
                error = "suppression requires a following authentication path";
                return false;
            }
            ++removed;
            removedPosition = index;
            continue;
        }
        if (next == suppressed.size() ||
            !sameExecutableRule(entry.rule, suppressed[next].rule)) {
            error = "suppression changes another executable PAM rule";
            return false;
        }
        if (!proveSuppressedScope(entry.substack, suppressed[next].substack,
                                   target, removed, error)) return false;
        ++next;
    }
    if (next != suppressed.size()) {
        error = "suppression introduces executable PAM rules";
        return false;
    }
    if (removedPosition) {
        for (std::size_t index = 0; index < *removedPosition; ++index) {
            const auto& entry = original[index];
            if (entry.isSubstack()) continue;
            ParsedControl control;
            if (!parseControl(entry.rule, control, error)) return false;
            const auto crossesSuppression = [&](const ControlAction& action) {
                return action.kind == ActionKind::Jump &&
                    action.jump >= *removedPosition - index - 1;
            };
            if (crossesSuppression(control.defaultAction) ||
                std::any_of(control.actions.begin(), control.actions.end(),
                    [&](const auto& action) { return crossesSuppression(action.second); })) {
                error = "numeric PAM jump changes target across the suppressed rule";
                return false;
            }
        }
    }
    return true;
}

} // namespace

bool analyzePasswordFlow(
    const PamEffectiveStack& stack,
    const fic::platform::PamPlatformConfig& platformConfig,
    const PamPasswordFlowRequirements& requirements,
    PamPasswordFlowAnalysis& analysis,
    std::string& error) {
    // The internal analysis reports a bypass by leaving the violated
    // property false AND pushing a violation; an execution error (budget,
    // substack depth, parse-adjacent failures) is the only Error case.
    return analyzePasswordFlowInternal(
               stack, platformConfig, requirements, analysis, error) ==
        PasswordFlowResult::Analyzed;
}

std::optional<fic::platform::PamFaillockStrategy>
detectPamFaillockStrategy(const PamEffectiveStack& authStack,
                          std::string& error) {
    std::vector<const PamRule*> faillockRules;
    std::vector<const PamStackEntry*> pending;
    for (const auto& entry : authStack.entries) {
        pending.push_back(&entry);
    }
    while (!pending.empty()) {
        const PamStackEntry* entry = pending.back();
        pending.pop_back();
        if (entry->isSubstack()) {
            for (const auto& child : entry->substack) {
                pending.push_back(&child);
            }
            continue;
        }
        const PamRule& rule = entry->rule;
        if (rule.includeKind != PamIncludeKind::None ||
            moduleBaseName(rule) != "pam_faillock.so" ||
            rule.group != PamManagementGroup::Auth) {
            continue;
        }
        faillockRules.push_back(&rule);
    }

    std::vector<const PamRule*> preauthRules;
    std::vector<const PamRule*> authfailRules;
    std::vector<const PamRule*> authsuccRules;
    for (const PamRule* rule : faillockRules) {
        if (hasArgument(*rule, "preauth")) {
            preauthRules.push_back(rule);
        } else if (hasArgument(*rule, "authfail")) {
            authfailRules.push_back(rule);
        } else if (hasArgument(*rule, "authsucc")) {
            authsuccRules.push_back(rule);
        } else {
            error = "unrecognized pam_faillock authentication rule without "
                "preauth/authfail/authsucc role";
            return std::nullopt;
        }
    }

    if (authfailRules.empty()) {
        error = "pam_faillock topology has no authfail accounting rule";
        return std::nullopt;
    }

    if (authfailRules.size() > 1) {
        error = "ambiguous pam_faillock topology with duplicated authfail "
            "accounting rules";
        return std::nullopt;
    }

    if (preauthRules.size() > 1 || authsuccRules.size() > 1) {
        error = "ambiguous pam_faillock topology with duplicated "
            "preauth or authsucc rules";
        return std::nullopt;
    }

    if (!preauthRules.empty()) {
        if (!authsuccRules.empty()) {
            error = "ambiguous pam_faillock topology combines preauth and "
                "authsucc strategies";
            return std::nullopt;
        }
        const std::string& control = preauthRules.front()->control;
        if (control == "requisite") {
            error.clear();
            return fic::platform::PamFaillockStrategy::PreauthRequisite;
        }
        if (control == "required") {
            error.clear();
            return fic::platform::PamFaillockStrategy::PreauthRequired;
        }
        error = "unsupported pam_faillock preauth control: " + control;
        return std::nullopt;
    }

    if (!authsuccRules.empty()) {
        error.clear();
        return fic::platform::PamFaillockStrategy::Authsucc;
    }

    error = "pam_faillock topology has neither preauth nor authsucc rules";
    return std::nullopt;
}

bool PamControlFlowAnalyzer::analyze(
    PamConfiguration& configuration,
    const fic::platform::PamPlatformConfig& platformConfig,
    const std::string& service,
    PamCapability capability,
    PamProviderKind provider,
    PamControlFlowAnalysis& analysis,
    std::string& error,
    bool allFaillockInvocationsScoped) {
    analysis = PamControlFlowAnalysis{};
    bool analyzed = false;
    if (capability == PamCapability::AuthenticationLockout) {
        analyzed = analyzeFaillockStack(
            configuration, platformConfig, service, analysis, error,
            allFaillockInvocationsScoped);
    } else {
        PamEffectiveStack stack;
        if (!configuration.buildEffectiveStack(
                service, PamManagementGroup::Password, stack, error)) {
            return false;
        }
        analyzed = analyzePasswordStack(
            stack, capability, provider, platformConfig, analysis, error);
    }
    if (!analyzed) {
        PamFlowViolation violation;
        violation.kind = PamFlowViolationKind::UnsupportedControlFlow;
        violation.service = service;
        violation.group = capability == PamCapability::AuthenticationLockout
            ? PamManagementGroup::Auth
            : PamManagementGroup::Password;
        violation.message = error;
        analysis.violations.push_back(std::move(violation));
        analysis.effective = false;
        return true;
    }
    analysis.effective = analysis.violations.empty();
    error.clear();
    return true;
}

std::string pamFlowViolationKindName(PamFlowViolationKind kind) {
    switch (kind) {
    case PamFlowViolationKind::ProviderUnreachable:
        return "provider_unreachable";
    case PamFlowViolationKind::AuthenticationBypass:
        return "authentication_bypass";
    case PamFlowViolationKind::PasswordEnforcementBypass:
        return "password_enforcement_bypass";
    case PamFlowViolationKind::FailureAccountingBypass:
        return "failure_accounting_bypass";
    case PamFlowViolationKind::RecoverableFailureAccounting:
        return "recoverable_failure_accounting";
    case PamFlowViolationKind::SuccessAccountingBypass:
        return "success_accounting_bypass";
    case PamFlowViolationKind::PrematureSuccessAccounting:
        return "premature_success_accounting";
    case PamFlowViolationKind::UnsupportedControlFlow:
        return "unsupported_control_flow";
    }
    return "unknown";
}

std::string formatPamFlowViolation(const PamFlowViolation& violation) {
    std::string formatted = pamFlowViolationKindName(violation.kind) +
        " for PAM service " + violation.service + " (" +
        pamManagementGroupName(violation.group) + "): " + violation.message;
    for (const auto& step : violation.path) {
        formatted += "\n  " + step.source.string() + ":" +
            std::to_string(step.line) + " " + step.module;
        if (!step.result.empty()) {
            formatted += " -> PAM_";
            std::string upper = step.result;
            std::transform(upper.begin(), upper.end(), upper.begin(),
                           [](unsigned char c) {
                               return static_cast<char>(std::toupper(c));
                           });
            formatted += upper;
        }
        if (!step.control.empty()) {
            formatted += " control=" + step.control;
        }
        if (!step.action.empty()) {
            formatted += " action=" + step.action;
        }
    }
    if (violation.pathTruncated) {
        formatted += "\n  ... PAM flow trace truncated ...";
    }
    return formatted;
}

bool proveNoEmptyUnixPasswordPath(
    const PamEffectiveStack& stack,
    const fic::platform::PamPlatformConfig& platformConfig,
    bool& safe, std::string& error) {
    ExecutionState initial;
    initial.subject = IdentitySubject::Local;
    ExecutionBudget budget;
    budget.trackUnix = true;
    budget.modelBlankPassword = true;
    std::vector<ExecutionState> states;
    safe = false;
    if (!executeStack(stack.entries, initial, PamProviderKind::PamFaillock,
                      stack.service, platformConfig, states, error, budget)) {
        return false;
    }
    const auto unixSuccess = [](const auto& state) {
        return state.evidence.unixSucceeded && stackSucceeded(state);
    };
    if (std::any_of(states.begin(), states.end(), unixSuccess)) return true;

    // A graph which denies every local password must not pass vacuously.
    budget = {};
    budget.trackUnix = true;
    states.clear();
    if (!executeStack(stack.entries, initial, PamProviderKind::PamFaillock,
                      stack.service, platformConfig, states, error, budget)) {
        return false;
    }
    safe = std::any_of(states.begin(), states.end(), unixSuccess);
    if (!safe) error = "no usable local password-authentication path in " + stack.service;
    return safe;
}

bool proveMfaAuthenticationPaths(
    const PamEffectiveStack& stack,
    const fic::platform::PamPlatformConfig& platformConfig,
    const std::filesystem::path& primarySource,
    const std::filesystem::path& factorSource,
    bool hasSssdPasswordRoute, std::string& error, PamMfaForm form,
    bool requireSshPreauth, SshPamFactor sshFactor) {
    if (sshFactor == SshPamFactor::ExperimentalV2 &&
        form != PamMfaForm::SshStagedAuthentication) {
        error = "experimental SSH MFA v2 requires the staged graph";
        return false;
    }
    const auto proveSubject = [&](IdentitySubject subject, bool blank, SshMfaStage stage) {
        ExecutionState initial;
        initial.subject = subject;
        ExecutionBudget budget;
        budget.modelBlankPassword = blank;
        budget.mfaPrimarySource = &primarySource;
        budget.mfaFactorSource = &factorSource;
        budget.mfaForm = form;
        budget.sshStage = stage;
        budget.sshFactor = sshFactor;
        budget.sshMixed = sshFactor == SshPamFactor::ExperimentalV2 && hasSssdPasswordRoute;
        budget.sshIdentity = subject;
        std::vector<ExecutionState> states;
        if (!executeStack(stack.entries, initial, PamProviderKind::PamFaillock,
                          stack.service, platformConfig, states, error, budget)) return false;
        bool successfulPath = false;
        for (const auto& state : states) {
            if (stage == SshMfaStage::Password && state.evidence.primaryProviderUnavailable &&
                state.evidence.authfailExecutions) {
                error="SSH provider outage reaches wrong-password accounting"; return false;
            }
            if (!stackSucceeded(state)) continue;
            const auto& e = state.evidence;
            bool verified = false;
            const bool domainContinuation = stage == SshMfaStage::Totp &&
                hasSssdPasswordRoute && state.subject == IdentitySubject::NonLocal;
            switch (stage) {
            case SshMfaStage::None:
                verified = e.mfaPrimaryVerified &&
                    (form == PamMfaForm::SingleInputForwardPass ? e.mfaForwardedToken
                                                               : e.mfaFactorAfterPrimary);
                break;
            case SshMfaStage::Password:
                verified = e.mfaSelectorReached && e.mfaPrimaryVerified &&
                    (sshFactor != SshPamFactor::ExperimentalV2 || e.mfaSshPrimaryAdmission);
                break;
            case SshMfaStage::Totp:
                verified = e.mfaSelectorReached &&
                    (domainContinuation ? (!e.mfaFactorReached &&
                       (!budget.sshMixed || e.mfaSshDomainAdmission)) : e.mfaFactorVerified);
                break;
            case SshMfaStage::Invalid:
                break;
            }
            if (requireSshPreauth && !domainContinuation &&
                !(budget.sshMixed && subject == IdentitySubject::NonLocal) &&
                ((!e.preauthSucceeded && !e.scopedPreauthSkipped) || e.mfaPreauthFailed)) {
                error = "SSH MFA success without successful faillock preauth";
                return false;
            }
            if (blank || !verified) {
                error = blank ? "empty local password can reach authentication success"
                              : "authentication success bypasses the required PAM evidence";
                return false;
            }
            successfulPath = true;
        }
        if (!blank && stage != SshMfaStage::Invalid && !successfulPath &&
            !(budget.sshMixed && subject == IdentitySubject::Unknown)) {
            error = "no successful path for the declared MFA PAM route";
            return false;
        }
        return true;
    };
    const auto primaryStage = form == PamMfaForm::SshStagedAuthentication
        ? SshMfaStage::Password : SshMfaStage::None;
    return proveSubject(IdentitySubject::Local, false, primaryStage) &&
           proveSubject(IdentitySubject::Local, true, primaryStage) &&
           (!hasSssdPasswordRoute || proveSubject(IdentitySubject::NonLocal, false, primaryStage)) &&
           (sshFactor != SshPamFactor::ExperimentalV2 || !hasSssdPasswordRoute ||
            proveSubject(IdentitySubject::Unknown, false, primaryStage)) &&
           (form != PamMfaForm::SshStagedAuthentication ||
            (proveSubject(IdentitySubject::Local, false, SshMfaStage::Totp) &&
             (!hasSssdPasswordRoute ||
              proveSubject(IdentitySubject::NonLocal, false, SshMfaStage::Totp)) &&
             proveSubject(IdentitySubject::Unknown, false, SshMfaStage::Totp) &&
             proveSubject(IdentitySubject::Unknown, false, SshMfaStage::Invalid)));
}

static bool proveSystemMfaPaths(const PamEffectiveStack &stack,
                                       const fic::platform::PamPlatformConfig &platformConfig,
                                       const std::filesystem::path &primarySource,
                                       const std::string &serviceSelector, bool singleInputService,
                                       bool hasSssdPasswordRoute, std::string &error,
                                       std::optional<fic::platform::PamFaillockStrategy> faillock,
                                       bool unlockPasswordOnly, bool systemMfaV2, bool combinedInput = false) {
    error.clear();
    const auto proveSubject = [&](IdentitySubject subject, bool blank) {
        ExecutionState initial;
        initial.subject = subject;
        ExecutionBudget budget;
        budget.trackUnix = true;
        budget.systemMfaV2 = systemMfaV2;
        budget.systemV2CombinedInput = combinedInput;
        budget.unlockPasswordOnly = unlockPasswordOnly;
        budget.modelBlankPassword = blank;
        budget.mfaPrimarySource = &primarySource;
        budget.mfaFactorSource = &primarySource;
        budget.mfaForm = PamMfaForm::SystemTwoBranch;
        budget.mfaServiceSelector = &serviceSelector;
        budget.mfaSingleInputService = singleInputService;
        std::vector<ExecutionState> states;
        if (!executeStack(stack.entries, initial, PamProviderKind::PamFaillock,
                          stack.service, platformConfig, states, error, budget)) {
            return false;
        }
        bool mfaSuccess = false;
        for (const auto& state : states) {
            const auto& e = state.evidence;
            // PAM_NEW_AUTHTOK_REQD with a positive impression is a successful
            // authentication outcome (the token must be updated later).
            const bool positive =
                stackSucceeded(state) ||
                (state.impression == Impression::Positive &&
                 state.status == "new_authtok_reqd");
            // A verified privileged-caller exemption (pam_rootok for su/su-l)
            // is not an MFA path and is not subject to the MFA/faillock gates.
            const bool trustedBypass = e.trustedAuthenticationBypass.has_value();
            // Joint MFA/faillock invariants over the same symbolic engine.
            if (!trustedBypass && e.authfailReached &&
                (e.otpFactorFailureObserved || e.guardTokenFailureObserved)) {
                error = "pam_faillock authfail is reached after an auxiliary "
                        "TOTP/guard failure; a second factor must not increase "
                        "the password counter";
                return false;
            }
            if (!trustedBypass && e.authsuccSucceeded &&
                (e.otpFactorFailureObserved || e.guardTokenFailureObserved)) {
                error = "pam_faillock authsucc success accounting happens on a "
                        "path with an auxiliary TOTP/guard failure";
                return false;
            }
            if (!trustedBypass) {
                if (systemMfaV2 && state.subject == IdentitySubject::NonLocal) {
                    if (e.authfailReached || e.authsuccReached || e.preauthReached) {
                        error = "System MFA v2 domain authentication reaches local faillock";
                        return false;
                    }
                } else if (faillock.has_value()) {
                    // A wrong primary password that cannot be recovered by
                    // another provider (and is not an account/preauth denial)
                    // must reach and be counted by pam_faillock authfail. This
                    // applies to both strategies.
                    if (e.authenticationFailureObserved &&
                        !e.authenticationSuccessObserved &&
                        (e.authfailExecutions != 1 || e.authfailIgnored) &&
                        !e.scopedAuthfailSkipped &&
                        !e.primaryProviderUnavailable && !e.preauthDenied &&
                        !e.preauthFailedClosed) {
                        error = "wrong primary password is not accounted exactly once "
                                "by pam_faillock authfail";
                        return false;
                    }
                    if (*faillock == fic::platform::PamFaillockStrategy::Authsucc) {
                        if (!positive && e.authsuccSucceeded) {
                            error = "pam_faillock authsucc resets the tally on a "
                                    "path that finally fails authentication";
                            return false;
                        }
                        if (positive && !e.authsuccReached && !e.scopedAuthsuccSkipped) {
                            error = "successful MFA path bypasses pam_faillock "
                                    "authsucc (early success)";
                            return false;
                        }
                        if (positive && e.authsuccDenied) {
                            error = "pam_faillock authsucc denial is ignored by a "
                                    "successful MFA path";
                            return false;
                        }
                        // PAM_IGNORE is documented for users absent from the
                        // passwd database. A local account is always present, so
                        // an ignore outcome cannot prove the mandatory reset
                        // there. Non-local (SSSD) lockout semantics are outside
                        // the proven local-account contract.
                        if (positive && e.authsuccReached && !e.authsuccSucceeded &&
                            !e.authsuccDenied && subject == IdentitySubject::Local) {
                            error = "local successful MFA path does not prove a "
                                    "successful pam_faillock authsucc";
                            return false;
                        }
                    } else {
                        if (positive && !e.preauthReached && !e.scopedPreauthSkipped) {
                            // Both preauth strategies are backed by the verified
                            // REQUIRED account lockout rule; the preauth rule must
                            // still be executed on every successful path (a PAM
                            // IGNORE outcome is acceptable only with that account
                            // barrier, which the caller verifies separately).
                            error = "successful MFA path bypasses pam_faillock preauth";
                            return false;
                        }
                    }
                }
            }
            if (!positive) continue;
            // The verified pam_rootok path of su/su-l is a privileged-caller
            // exemption, not an MFA success.
            if (e.trustedAuthenticationBypass) continue;
            const auto identity = systemMfaV2 ? state.subject : subject;
            const bool verified = e.mfaPrimaryVerified &&
                (identity == IdentitySubject::NonLocal ? !e.mfaFactorReached
                 : unlockPasswordOnly ? !e.mfaFactorVerified
                 : singleInputService ? e.mfaFactorBeforePrimary && e.mfaForwardedToken
                                      : e.mfaFactorAfterPrimary);
            const bool v2IdentityProven = identity == IdentitySubject::Local ||
                (identity == IdentitySubject::NonLocal && hasSssdPasswordRoute);
            if (blank || !verified || (systemMfaV2 && !v2IdentityProven)) {
                error = blank
                    ? "empty primary password reaches a successful MFA path"
                    : "authentication success lacks the required subject-specific MFA evidence";
                return false;
            }
            mfaSuccess = true;
        }
        // The unknown-input pass checks unsafe paths beginning before any
        // localuser verdict. Success is required only for configured subjects.
        if (blank || (systemMfaV2 && subject == IdentitySubject::Unknown)) return true;
        if (!mfaSuccess) {
            error = "no successful path for the declared System MFA subject";
            return false;
        }
        return true;
    };
    return proveSubject(IdentitySubject::Local, false) &&
           proveSubject(IdentitySubject::Local, true) &&
           (!hasSssdPasswordRoute ||
            proveSubject(IdentitySubject::NonLocal, false)) &&
           (!systemMfaV2 || proveSubject(IdentitySubject::Unknown, false));
}

bool proveSystemMfaAuthenticationPaths(const PamEffectiveStack& stack,
                                       const fic::platform::PamPlatformConfig& platform,
                                       const std::filesystem::path& primarySource,
                                       const std::string& serviceSelector, bool singleInputService,
                                       bool hasSssd, std::string& error,
                                       std::optional<fic::platform::PamFaillockStrategy> faillock,
                                       bool unlockPasswordOnly) {
    return proveSystemMfaPaths(stack, platform, primarySource, serviceSelector, singleInputService,
                               hasSssd, error, faillock, unlockPasswordOnly, false);
}

bool proveSystemMfaV2AuthenticationPaths(const PamEffectiveStack& stack,
                                         const fic::platform::PamPlatformConfig& platform,
                                         const std::filesystem::path& primarySource,
                                         bool hasSssd, std::string& error,
                                         std::optional<fic::platform::PamFaillockStrategy> faillock,
                                         bool combinedInput) {
    if (stack.group != PamManagementGroup::Auth || primarySource.empty()) {
        error = "System MFA v2 proof requires an effective auth stack and its primary source";
        return false;
    }
    return proveSystemMfaPaths(stack, platform, primarySource, "", false,
                               hasSssd, error, faillock, false, true, combinedInput);
}

bool proveAccountLockoutReachability(const PamEffectiveStack& account,
                                     const fic::platform::PamPlatformConfig& platformConfig,
                                     std::string& error) {
    error.clear();
    if (account.group != PamManagementGroup::Account) {
        error = "account lockout proof requires an account stack";
        return false;
    }
    std::vector<ExecutionState> states;
    ExecutionBudget budget;
    if (!executeStack(account.entries, ExecutionState{}, PamProviderKind::PamFaillock,
                      account.service, platformConfig, states, error, budget)) {
        return false;
    }
    bool success = false;
    for (const auto& state : states) {
        const bool positive =
            stackSucceeded(state) ||
            (state.impression == Impression::Positive &&
             state.status == "new_authtok_reqd");
        if (!positive) continue;
        success = true;
        if (!state.evidence.accountLockoutReached) {
            error = "successful account path bypasses the pam_faillock account rule";
            return false;
        }
        if (state.evidence.accountLockoutDenied) {
            error = "pam_faillock account denial is ignored by a successful "
                    "account path";
            return false;
        }
    }
    if (!success) {
        error = "no successful account path can be proven";
        return false;
    }
    return true;
}

bool provePamRuleSuppression(const PamEffectiveStack& original,
                             const PamEffectiveStack& suppressed,
                             const PamRule& target,
                             std::string& error) {
    error.clear();
    if (original.service != suppressed.service ||
        original.group != PamManagementGroup::Auth ||
        suppressed.group != PamManagementGroup::Auth ||
        target.group != PamManagementGroup::Auth || target.control != "sufficient" ||
        target.includeKind != PamIncludeKind::None || target.line == 0) {
        error = "invalid PAM suppression graph contract";
        return false;
    }
    std::size_t removed = 0;
    if (!proveSuppressedScope(original.entries, suppressed.entries, target, removed, error)) {
        return false;
    }
    if (removed != 1) {
        error = "suppression target must occur exactly once in the effective stack";
        return false;
    }
    return true;
}

} // namespace fic::identity::pam
