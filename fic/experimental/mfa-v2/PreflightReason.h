#pragma once
#include <initializer_list>
#include <string>
#include <string_view>
#include <syslog.h>

namespace fic::identity::pam::mfa_v2::admin {
struct PreflightFailure {
    const char* code;
    std::string_view cause;
};

// Only fixed verifier messages may cross into the journal. In particular,
// never echo arguments, paths, command output or arbitrary exception text.
inline PreflightFailure classifyPreflight(std::string_view detail, const char* fallback,
                                          const char* unknown) {
    const auto oneOf = [&](std::initializer_list<std::string_view> messages) {
        for (auto message : messages) if (detail == message) return true;
        return false;
    };
    const auto prefix = [&](std::string_view text) {
        return detail.substr(0, text.size()) == text;
    };
    if (oneOf({"untrusted SSH reference source","untrusted SSH reference input",
               "cannot inspect implicit SSH HostKey","no usable SSH HostKey candidates"}))
        return {"MfaSshResource",detail};
    if (oneOf({"experimental SSH MFA owner unavailable",
               "experimental SSH MFA owner does not match the System generation",
               "durable experimental SSH main receipt is missing",
               "experimental SSH main changed outside the owned publication",
               "experimental SSH MFA receipt is not a successful activation",
               "experimental SSH MFA launch changed; verified reapply required",
               "experimental SSH MFA inputs or listener changed; verified reapply required",
               "experimental SSH MFA runtime changed during proof",
               "mixed NSS identity profile is unproven"})) return {"SshProof",detail};
    if (detail == "SSH sessions or authentication children are still present")
        return {"MfaSshSessions", detail};
    if (oneOf({"unsupported SSH directive or Match context", "invalid SSH directive",
               "missing explicit global SSH MFA directive", "unsupported SSH quoting/escape/character syntax",
               "unterminated quoted SSH directive", "empty SSH directive"}))
        return {"MfaSshDirective", detail};
    for (std::string_view start : {"conditional SSH MFA directive: ", "conflicting SSH MFA directive: "}) {
        if (!prefix(start)) continue;
        const auto key = detail.substr(start.size());
        for (auto name : {"usepam","passwordauthentication","pubkeyauthentication","kbdinteractiveauthentication",
                          "permitemptypasswords","pamservicename","authenticationmethods"})
            if (key == name) return {"MfaSshDirective", detail};
        return {fallback, start.substr(0, start.size()-2)};
    }
    if (oneOf({"Include path outside literal absolute grammar", "Include glob requires exact protected directory root",
               "Include outside supported platform SSH configuration boundary",
               "absent literal Include requires protected exact parent", "SSH Include recursion/depth/visit bound exceeded"}))
        return {"MfaSshInclude", detail};
    if (oneOf({"SSH RuntimeNotReady: service must be persistently enabled",
               "SSH RuntimeNotReady: inactive/failed/unsupported runtime; no configuration mutation",
               "SSH listener identity unavailable", "MFA plan requires an active SSH service",
               "experimental SSH MFA listener set is empty"}))
        return {"MfaSshListener", detail};
    if (oneOf({"SSH MFA requires KillMode=process", "SSH v1 launch environment/drop-ins unsupported", "exactly one ExecStart is required",
               "SSH v1 requires stock platform ExecStart/Pre and no extra execution hooks",
               "unsupported SSH EnvironmentFile", "untrusted SSH EnvironmentFile", "unsupported SSH drop-in list",
               "unsupported SSH drop-in path", "unsupported SSH drop-in size/content",
               "SSH drop-in outside tested Description/CPUWeight allowlist"}))
        return {"MfaSshUnit", detail};
    if (oneOf({"unsupported NSS passwd route for MFA",
               "unsupported NSS passwd route for MFA: systemd can overlap the SSSD namespace"}))
        return {"MfaPasswd", detail};
    if (detail == "unsupported NSS shadow route for MFA") return {"MfaShadow", detail};
    if (oneOf({"ambiguous NSS configuration for MFA", "untrusted NSS configuration",
               "MFA NSS configuration cannot be proven"})) return {"MfaNss", detail};
    if (oneOf({"SSH MFA is incompatible with authsucc",
               "SSH MFA is incompatible with authsucc; select preauth_required or preauth_requisite before enabling MFA; strategy was not changed"}))
        return {"MfaAuthsucc", detail};
    if (oneOf({"unproven managed faillock slots", "untrusted faillock configuration",
               "unsupported SSH MFA faillock strategy", "incompatible SSH MFA faillock preauth slot",
               "SSH MFA faillock reference disagrees with the existing sshd authentication stack",
               "SSH MFA and existing sshd require the same faillock strategy",
               "SSH MFA lacks the required faillock account rule"}))
        return {"MfaFaillock", detail};
    if (prefix("SSH MFA faillock strategy unproven: ")) return {"MfaFaillock", "SSH MFA faillock strategy unproven"};
    if (prefix("SSH MFA journal is unproven: ")) return {"Journal", "SSH MFA journal is unproven"};
    if (oneOf({"journal changed", "DM journal unavailable"})) return {"Journal", detail};
    if (oneOf({"SSH MFA journal ownership unproven", "unproven owner",
               "generation-free preflight cannot adopt an existing owner","ambiguous experimental SSH owner",
               "RecoveryRequired: unfinished or ambiguous SSH MFA ownership"}))
        return {"Ownership", detail};
    if (oneOf({"experimental mixed identity admission unavailable",
               "experimental SSH MFA v2: mixed identity admission failed",
               "experimental mixed identity profile changed or is unproven; release required",
               "local account overlaps the qualified SSSD namespace"})) return {"MfaMixed", detail};
    if (prefix("missing or untrusted PAM module: ")) {
        const auto module = detail.substr(sizeof("missing or untrusted PAM module: ")-1);
        for (auto name : {"pam_fic_factor.so","pam_fic_ssh_stage.so","pam_fic_access.so","pam_localuser.so",
                          "pam_unix.so","pam_sss.so","pam_faillock.so","pam_deny.so","pam_permit.so"})
            if (module == name) return {"MfaComponent", detail};
        return {"MfaComponent", "missing or untrusted PAM module"};
    }
    if (oneOf({"unable to resolve Debian 13 PAM module directory", "Debian 13 PAM module directory unavailable",
               "unprovable PAM module directory", "untrusted PAM module", "MFA slot is absent or untrusted"}))
        return {"MfaComponent", detail};
    if (oneOf({"installed sshd PAM service untrusted","duplicate sshd PAM common-auth attachment",
               "unsupported sshd PAM common-auth attachment","dedicated SSH MFA changes a non-auth PAM stack",
               "unexpected MFA PAM include directive","PAM service does not use the expected authentication include",
               "dedicated MFA service must have one exact auth substack",
               "dedicated MFA service does not reach the expected rules"})) return {"MfaPam", detail};

    // Retain the verifier's fixed reason, never a dynamic seat, source path or PAM argument.
    for (std::string_view reason : {"LightDM native autologin remains enabled for ",
            "unsupported LightDM authentication route for ", "unproven LightDM native source route: ",
            "unsupported or uncovered display manager: ", "unexpected MFA PAM include source: ",
            "PAM include cycle detected at service: ", "PAM include depth limit exceeded at service: ",
            "PAM rule count limit exceeded at service: ", "PAM service was not found: ",
            "PAM service is a symbolic link: ", "PAM service is not a regular file: ",
            "untrusted MFA PAM source: ", "invalid MFA PAM source: ", "unsupported MFA authentication rule: ",
            "PAM proof file metadata is unprovable: ", "untrusted PAM file: ", "untrusted PAM file directory: ",
            "SSH MFA policy configuration or journal changed: "})
        if (prefix(reason)) return {fallback, reason.substr(0, reason.find_last_not_of(": ") + 1)};
    for (auto reason : {": unsupported or malformed PAM rule", ": invalid PAM include target",
                        ": invalid @include directive", ": unterminated escape, quote or bracket expression",
                        ": unexpected closing bracket"}) {
        const auto pos = detail.rfind(reason);
        if (prefix("/etc/pam.d/") && pos != detail.npos && detail.substr(pos) == reason)
            return {fallback, reason + 2};
    }
    // Specific evidence that does not justify a more specific client code.
    if (oneOf({"SSH main configuration unavailable", "uncovered SSH configuration input",
               "SSH executable mappings are restricted to canonical PAM module directories",
               "first SSH MFA reference has an existing PAM target", "SSH MFA requires a closed SSSD drop-in directory",
               "first SSH MFA activation requires a closed PAM configuration directory",
               "PAM candidate differs from canonical SSH MFA rendering", "local account namespace cannot be proven",
               "SSH drop-in changed during classification", "SSH drop-in source differs",
               "RecoveryRequired: another SSH transaction is pending", "dedicated SSH MFA PAM file already exists",
               "unsupported System PAM service", "untrusted shared PAM input", "unproven privilege auth baseline",
               "unsupported System PAM service template", "unproven su-l service or pam_rootok module",
               "untrusted pam_rootok module", "unsupported effective System PAM auth stack",
               "unsupported System login platform", "untrusted PAM source", "unproven independent empty-password guard",
               "unproven managed password policies", "unsupported login include domain", "unproven shared auth source",
               "unsupported shared auth baseline", "unsupported effective login auth stack",
               "unsupported effective login account stack", "unsupported effective login session stack",
               "unsupported effective login password stack", "cannot fingerprint PAM input", "cannot fingerprint login graph",
               "unsupported private locker envelope or alternative provider", "locker resources unavailable",
               "managed TigerVNC requires proved TLSPlain loopback configuration and files-only primary",
               "XRDP requires the managed internal Xorg backend and credential-based login",
               "running display manager", "unproven active or selected display manager",
               "GDM password-only greeter and locker settings are unproven",
               "LIGHTDM package and PAM scope disagree", "GDM package and PAM scope disagree",
               "SDDM package and PAM scope disagree", "LightDM guest or remote seats are not proven disabled",
               "LightDM native source inventory failed", "LightDM native source list is missing or empty",
               "SDDM effective Autologin/User is not empty", "GDM persistent configuration enables an alternative route",
               "GDM runtime/primary enabling flag defeats autologin prohibition", "DM config lock unavailable",
               "DM suppression ownership unproven", "unsafe DM config directory", "DM source membership changed",
               "ambiguous or non-required incident gate in login", "incident account gate is absent in login",
               "account control may bypass incident gate in login", "account control may erase incident denial in login",
               "cannot identify incident PAM module","different incident PAM modules exist in loader directories",
               "pam_fic_access.so is absent from trusted module directories","incident PAM module cannot be loaded",
               "incident PAM module has no account entry point","installed incident PAM module does not control login",
               "required incident PAM service is absent: login"})) return {fallback, detail};
    return {fallback, unknown};
}

inline std::string preflightMessage(const char* component, const char* stage, const std::string& service,
                                    PreflightFailure failure) {
    return std::string("FIC MFA v2 preflight component=") + component + " stage=" + stage +
           " service=" + service + " code=" + failure.code + " cause=" + std::string(failure.cause);
}

inline const char* logPreflight(const char* component, const char* stage, const std::string& service,
                                PreflightFailure failure) {
    syslog(LOG_NOTICE, "%s", preflightMessage(component, stage, service, failure).c_str());
    return failure.code;
}
}
