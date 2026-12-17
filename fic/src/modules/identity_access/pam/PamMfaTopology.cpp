#include "modules/identity_access/pam/PamMfaTopology.h"
#include "modules/identity_access/pam/PamMfaCredential.h"

#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include "modules/identity_access/sssd/SssdConfiguration.h"
#include "incident/PamIncidentAccessGateVerifier.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam {
namespace {

namespace fs = std::filesystem;
using fic::core::SecureStateReadStatus;
constexpr char store[] = "/etc/security/fic-mfa";
constexpr char google[] = "pam_google_authenticator.so";

bool reject(std::string& error, const std::string& reason) {
    error = reason;
    return false;
}

fic::core::SecureStateReadResult readTrusted(const fs::path& file, mode_t mode,
                                             std::uintmax_t limit, std::string& error) {
    const int fd = fic::core::openRootControlledDirectory(file.parent_path(), error);
    if (fd < 0) return {};
    ::close(fd);
    fic::core::SecureStateFileExpectation expectation;
    expectation.owner = 0;
    expectation.forbiddenMode = 0022;
    expectation.parentOwner = 0;
    expectation.exactMode = mode;
    expectation.requireSingleLink = true;
    return fic::core::readSecureFileBounded(file, expectation, limit);
}

bool trustedModule(const fic::platform::PamPlatformConfig& pam,
                   const std::string& module, std::string& error, fs::path* resolved = nullptr) {
    for (const auto& directory : pam.moduleDirectories) {
        std::error_code ec;
        const auto real = fs::canonical(directory, ec);
        if (ec) continue;
        const int fd = fic::core::openRootControlledDirectory(real, error);
        if (fd < 0) return false;
        struct stat info {};
        const int rc = ::fstatat(fd, module.c_str(), &info, AT_SYMLINK_NOFOLLOW);
        const int saved = errno;
        ::close(fd);
        if (rc == 0 && S_ISREG(info.st_mode) && info.st_uid == 0 &&
            (info.st_mode & 0022) == 0) {
            if (resolved) *resolved = real / module;
            return true;
        }
        if (rc == 0 || saved != ENOENT) break;
    }
    return reject(error, "missing or untrusted PAM module: " + module);
}

bool proveTotpStore(std::string& error) {
    const int fd = fic::core::openRootControlledDirectory(store, error);
    if (fd < 0) return false;
    struct stat info {};
    const bool privateStore = ::fstat(fd, &info) == 0 && (info.st_mode & 07777) == 0700;
    ::close(fd);
    if (!privateStore) return reject(error, "Google TOTP directory must be root-private");
    std::error_code ec;
    fs::directory_iterator it(store, ec), end;
    unsigned files = 0;
    for (; !ec && it != end; it.increment(ec)) {
        if (++files > 4096) return reject(error, "Google TOTP inventory limit exceeded");
        const auto name = it->path().filename().string();
        if (name.rfind("totp-", 0) != 0 || name.size() == 5)
            return reject(error, "unexpected file in Google TOTP directory");
        const auto credential = readTrusted(it->path(), 0600, 1024, error);
        if (credential.status != SecureStateReadStatus::Proven)
            return reject(error, "Google TOTP credential metadata is unproven");
        if (!validGoogleTotpCredential(credential.content))
            return reject(error, "unsupported Google credential format (TOTP-only required)");
    }
    return !ec || reject(error, "Google TOTP directory inventory is unproven");
}

bool proveSssdPasswordConfiguration(std::string& error) {
    using namespace fic::identity::sssd;
    auto options = SssdConfigurationOptions::production();
    // Debian 13's sssd.service adds group read permission at startup.
    // Both owner and group still have to be root.
    options.mainFile.exactMode = std::nullopt;
    options.mainFile.forbiddenMode = 07137;
    SssdConfiguration configuration(std::move(options));
    SssdConfiguration::EffectiveValues values;
    if (!configuration.readEffectiveValues(values,error)) return false;
    const auto read = [&](const std::string& section,const char* key) -> std::optional<std::string> {
        const auto found = values.find({section,key});
        if (found == values.end()) return {};
        return found->second;
    };
    const auto domain = read("sssd","domains");
    if (!domain || domain->empty() ||
        domain->find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") !=
            std::string::npos)
        return reject(error, "MFA requires one explicitly configured SSSD LDAP domain");
    const std::string section = "domain/" + *domain;
    const auto equals = [&](const std::string& group, const char* key, const char* expected) {
        return read(group,key).value_or("") == expected ||
               reject(error, "SSSD password route requires " + group + "/" + key + "=" + expected);
    };
    const auto hasLockedNssPassword = [&](const std::string& group) {
        const auto value = read(group,"pwfield");
        // The remote LDAP default is "*". pam_unix must not consume a hash
        // from the SSSD passwd record or follow its field into shadow.
        return !value || *value == "*" ||
               reject(error, "SSSD password route requires " + group + "/pwfield=*");
    };
    return equals("sssd", "default_domain_suffix", "") &&
           equals("sssd", "full_name_format", "") &&
           equals("sssd", "re_expression", "") &&
           equals("pam", "pam_app_services", "") &&
           equals("pam", "pam_cert_auth", "false") &&
           equals("pam", "pam_passkey_auth", "false") &&
           equals(section, "id_provider", "ldap") &&
           equals(section, "auth_provider", "ldap") &&
           equals(section, "subdomains_provider", "none") &&
           equals(section, "use_fully_qualified_names", "true") &&
           hasLockedNssPassword("nss") &&
           hasLockedNssPassword(section) &&
           equals(section, "full_name_format", "") &&
           equals(section, "re_expression", "") &&
           equals(section, "cache_credentials", "false") &&
           equals(section, "cached_auth_timeout", "0") &&
           equals(section, "ldap_id_use_start_tls", "true") &&
           equals(section, "ldap_tls_reqcert", "demand") &&
           equals(section, "ldap_auth_disable_tls_never_use_in_production", "");
}

bool proveIdentitySources(bool sssd, bool requireFiles, std::string& error) {
    const auto nss = readTrusted("/etc/nsswitch.conf", 0, 16384, error);
    if (nss.status != SecureStateReadStatus::Proven)
        return reject(error, "MFA NSS configuration cannot be proven");
    std::istringstream lines(nss.content);
    std::string line;
    unsigned passwdRules = 0, shadowRules = 0;
    while (std::getline(lines, line)) {
        line.resize(std::min(line.size(), line.find('#')));
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::istringstream left(line.substr(0, colon));
        std::string key, extra;
        if (!(left >> key) || (left >> extra) || (key != "passwd" && key != "shadow")) continue;
        std::istringstream right(line.substr(colon + 1));
        std::vector<std::string> services;
        for (std::string value; right >> value;) services.push_back(std::move(value));
        if (key == "passwd") {
            ++passwdRules;
            // NSS systemd can return UserDB identities with qualified names,
            // including on fallback after a miss from sss.
            if (sssd && std::find(services.begin(), services.end(), "systemd") != services.end())
                return reject(error, "unsupported NSS passwd route for MFA: systemd can overlap the SSSD namespace");
            if ((!sssd && services != std::vector<std::string>{"files"} &&
                 (requireFiles || services != std::vector<std::string>{"files", "systemd"})) ||
                (sssd && services != std::vector<std::string>{"files", "sss"}))
                return reject(error, "unsupported NSS passwd route for MFA");
        } else {
            ++shadowRules;
            // Keep the mixed-route Unix credential source restricted to files.
            if (services != std::vector<std::string>{"files"} &&
                (sssd || requireFiles || services != std::vector<std::string>{"files", "systemd"}))
                return reject(error, "unsupported NSS shadow route for MFA");
        }
    }
    return (passwdRules == 1 && shadowRules == 1) ||
           reject(error, "ambiguous NSS configuration for MFA");
}

bool supportedUnix(const PamRule& rule) {
    return std::all_of(rule.arguments.begin(), rule.arguments.end(), [](const auto& option) {
        return option == "nullok" || option == "nullok_secure" || option == "nullresetok" ||
               option == "try_first_pass" || option == "use_first_pass";
    });
}

bool matchesScope(const fic::platform::PamPlatformConfig& pam, const std::string& service) {
    return std::any_of(pam.scopes.begin(), pam.scopes.end(), [&](const auto& scope) {
        return scope.scope == fic::platform::PamScope::EffectiveAuthenticationStack &&
               std::find(scope.services.begin(), scope.services.end(), service) != scope.services.end();
    });
}

bool proveSources(const PamEffectiveStack& stack, const fs::path& pamDir,
                  const fs::path& service, std::string& error,
                  const std::string& dedicatedSlot = {}, bool sshFaillock = false,
                  const PamSshMfaCandidate* candidate = nullptr) {
    const std::set<std::string> inertSources{"common-account", "common-password", "common-session"};
    bool commonIncluded = false;
    for (const auto& file : stack.sourceFiles) {
        const auto name = file.filename().string();
        const bool authSource = dedicatedSlot.empty()
            ? (name == "common-auth" || name == mfaSlotName || name == "fic-empty-password" ||
               name == "fic-faillock-preauth" || name == "fic-faillock-authfail" ||
               name == "fic-faillock-authsucc")
            : name == dedicatedSlot || (sshFaillock && name == "fic-faillock-authfail");
        if (file.parent_path() != pamDir ||
            (file != service && !authSource && inertSources.count(name) == 0))
            return reject(error, "unexpected MFA PAM include source: " + file.string());
        const std::string* projected = nullptr;
        if (candidate && file == service) projected = &candidate->service;
        if (candidate && name == dedicatedSlot) projected = &candidate->authSlot;
        fic::core::SecureStateReadResult source;
        if (!projected) {
            source = readTrusted(file, 0, 1024 * 1024, error);
            if (source.status != SecureStateReadStatus::Proven)
                return reject(error, "untrusted MFA PAM source: " + file.string());
        }
        std::vector<PamRule> rules;
        if (!PamConfiguration::parseRulesContent(
                file, projected ? *projected : source.content, rules, error))
            return reject(error, "invalid MFA PAM source: " + file.string());
        for (const auto& rule : rules) {
            if (inertSources.count(name) &&
                (rule.group == PamManagementGroup::Auth ||
                 rule.includeKind == PamIncludeKind::IncludeAll))
                return reject(error, "unexpected auth rule in non-auth PAM source");
            if (file == service && rule.includeKind == PamIncludeKind::IncludeAll &&
                inertSources.count(rule.includeTarget)) continue;
            if (rule.includeKind == PamIncludeKind::None ||
                (rule.group != PamManagementGroup::Auth &&
                 rule.includeKind != PamIncludeKind::IncludeAll)) continue;
            if (file == service && !commonIncluded &&
                (dedicatedSlot.empty()
                    ? rule.includeTarget == "common-auth" && rule.includeKind != PamIncludeKind::Substack
                    : rule.includeTarget == dedicatedSlot && rule.includeKind == PamIncludeKind::Substack)) {
                commonIncluded = true;
                continue;
            }
            if (dedicatedSlot.empty() && name == "common-auth" &&
                ((rule.includeKind == PamIncludeKind::Substack &&
                  (rule.includeTarget == mfaSlotName || rule.includeTarget == "fic-empty-password")) ||
                 (rule.includeKind == PamIncludeKind::Include &&
                  (rule.includeTarget == "fic-faillock-preauth" ||
                   rule.includeTarget == "fic-faillock-authfail" ||
                   rule.includeTarget == "fic-faillock-authsucc")))) continue;
            if (sshFaillock && name == dedicatedSlot && rule.includeKind == PamIncludeKind::Include &&
                rule.includeTarget == "fic-faillock-authfail") continue;
            return reject(error, "unexpected MFA PAM include directive");
        }
    }
    return commonIncluded || reject(error, "PAM service does not use the expected authentication include");
}

bool checkRule(const PamRule& rule, const fs::path& primary, const fs::path& service,
               unsigned& unixCount, unsigned& sssCount) {
    const auto source = rule.source.filename().string();
    if (rule.module == "pam_unix.so" && rule.source == primary) {
        ++unixCount;
        return supportedUnix(rule);
    }
    if (rule.module == "pam_sss.so" && rule.source == primary) {
        ++sssCount;
        return rule.arguments == std::vector<std::string>{"use_first_pass"};
    }
    if (rule.module == "pam_deny.so" && rule.arguments.empty()) return true;
    if (rule.source == primary)
        return rule.module == "pam_permit.so" && rule.arguments.empty();
    if (source == "fic-empty-password")
        return (rule.module == "pam_localuser.so" && rule.arguments.empty()) ||
               (rule.module == "pam_unix.so" &&
                rule.arguments == std::vector<std::string>{"use_first_pass"});
    if (rule.module == "pam_faillock.so")
        return (source == "fic-faillock-preauth" && rule.arguments == std::vector<std::string>{"preauth", "local_users_only"}) ||
               (source == "fic-faillock-authfail" && rule.arguments == std::vector<std::string>{"authfail", "local_users_only"}) ||
               (source == "fic-faillock-authsucc" && rule.arguments == std::vector<std::string>{"authsucc", "local_users_only"});
    if (rule.source == service && service.filename() == "lightdm" &&
        rule.module == "pam_gnome_keyring.so")
        return rule.control == "optional" && rule.arguments.empty();
    return rule.source == service &&
           (rule.module == "pam_faildelay.so" || rule.module == "pam_nologin.so" ||
            rule.module == "pam_group.so" || rule.module == "pam_env.so" ||
            rule.module == "pam_rootok.so");
}

bool provePasswordIdentities(bool sssd, std::string& error, bool requireFiles = false) {
    if (!proveIdentitySources(sssd, requireFiles, error) ||
        (sssd && !proveSssdPasswordConfiguration(error))) return false;
    const auto passwd = readTrusted("/etc/passwd", 0, 1024 * 1024, error);
    if (passwd.status != SecureStateReadStatus::Proven)
        return reject(error, "local account namespace cannot be proven");
    if (sssd) {
        std::istringstream accounts(passwd.content);
        std::string line;
        while (std::getline(accounts, line)) {
            const auto end = line.find(':');
            if (end == std::string::npos || line.substr(0, end).find('@') != std::string::npos)
                return reject(error, "local account overlaps the qualified SSSD namespace");
        }
    }
    return true;
}

bool sameEffectiveRules(const std::vector<PamStackEntry>& entries, const std::vector<PamRule>& rules) {
    if (entries.size() != rules.size()) return false;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto& actual = entries[i].rule;
        const auto& expected = rules[i];
        if (entries[i].isSubstack() || actual.source != expected.source ||
            actual.includeKind != PamIncludeKind::None || actual.module != expected.module ||
            actual.group != expected.group || actual.control != expected.control ||
            actual.arguments != expected.arguments) return false;
    }
    return true;
}

bool expandMfaFaillockSlots(const fs::path& dir, fic::platform::PamFaillockStrategy strategy,
                            std::vector<PamRule>& rules, std::string& error) {
    using fic::platform::PamFaillockStrategy;
    if (strategy != PamFaillockStrategy::PreauthRequisite && strategy != PamFaillockStrategy::PreauthRequired)
        return reject(error, "unsupported SSH MFA faillock strategy");
    const auto readSlot = [&](const std::string& name, PamRule& rule) {
        const auto path = dir / name;
        const auto source = readTrusted(path, 0, 4096, error);
        std::vector<PamRule> children;
        if (source.status != SecureStateReadStatus::Proven ||
            !PamConfiguration::parseRulesContent(path, source.content, children, error) ||
            children.size() != 1 || children.front().group != PamManagementGroup::Auth ||
            children.front().includeKind != PamIncludeKind::None)
            return reject(error, "unexpected SSH MFA faillock slot: " + name);
        rule = std::move(children.front());
        return true;
    };
    // Bind the requested strategy to the existing owned slot. The dedicated
    // SSH calls share its provider/configuration but use stricter controls.
    PamRule preauth;
    if (!readSlot("fic-faillock-preauth", preauth)) return false;
    const auto expected = strategy == PamFaillockStrategy::PreauthRequisite ? "requisite" : "required";
    if (preauth.module != "pam_faillock.so" || preauth.control != expected ||
        preauth.arguments != std::vector<std::string>{"preauth", "local_users_only"})
        return reject(error, "incompatible SSH MFA faillock preauth slot");

    std::vector<PamRule> expanded;
    for (const auto& rule : rules) {
        if (rule.includeKind == PamIncludeKind::None) {
            expanded.push_back(rule);
            continue;
        }
        PamRule child;
        if (!readSlot(rule.includeTarget, child)) return false;
        const bool matches = rule.includeTarget == "fic-faillock-authfail" &&
            child.module == "pam_faillock.so" && child.arguments == std::vector<std::string>{"authfail", "local_users_only"} &&
            child.control == "[default=die]";
        if (!matches) return reject(error, "incompatible SSH MFA faillock slot: " + rule.includeTarget);
        expanded.push_back(std::move(child));
    }
    rules.swap(expanded);
    return true;
}

} // namespace

bool buildDebian13MfaTopology(const std::vector<PamMfaFactor>& factors,
                             PamMfaTopology& topology, std::string& error) {
    if (factors != std::vector<PamMfaFactor>{PamMfaFactor::GoogleTotp}) {
        topology = {};
        return reject(error, "unsupported Debian 13 MFA factor set");
    }
    return buildDebian13MfaTopology(PamMfaForm::InteractiveTwoPrompt, false, topology, error);
}

bool buildDebian13MfaTopology(PamMfaForm form, bool hasSssdPasswordRoute,
                             PamMfaTopology& topology, std::string& error, bool sshFaillock, SshPamFactor sshFactor) {
    if (sshFactor == SshPamFactor::ExperimentalV2 &&
        form != PamMfaForm::SshStagedAuthentication)
        return reject(error, "experimental SSH MFA v2 requires the staged graph");

    topology = {};
    if (sshFaillock && form != PamMfaForm::SshStagedAuthentication)
        return reject(error, "faillock attachment requires the staged SSH topology");
    topology.neutralSlot = mfaNeutralSlot;
    switch (form) {
    case PamMfaForm::InteractiveTwoPrompt:
        topology.slotName = mfaSlotName;
        topology.requiredSlot = mfaRequiredSlot;
        topology.profile = "Name: FIC mandatory MFA hook\nDefault: no\nPriority: -100002\n"
                           "Auth-Type: Additional\nAuth:\n    substack fic-mfa\n";
        break;
    case PamMfaForm::SingleInputForwardPass:
        topology.slotName = "fic-mfa-forward";
        topology.requiredSlot = std::string(mfaIdentityGuard) +
            "auth [success=ok default=die] " + mfaGoogleOptions + " forward_pass\n";
        break;
    case PamMfaForm::SshStagedAuthentication: {
        topology.slotName = mfaSshAuthSlot;
        if (sshFactor == SshPamFactor::ExperimentalV2 && hasSssdPasswordRoute) {
            const char* localPreauth = sshFaillock
                ? "auth [success=ok default=die] pam_faillock.so preauth local_users_only\n" : "";
            topology.requiredSlot = std::string("auth [success=") + (sshFaillock ? "5" : "4") +
                " auth_err=ignore ignore=ignore default=die] pam_fic_ssh_stage_v2.so\n";
            topology.requiredSlot += mfaIdentityGuard;
            topology.requiredSlot += std::string("auth [success=ignore perm_denied=") +
                (sshFaillock ? "2" : "1") + " default=die] pam_localuser.so\n";
            topology.requiredSlot += localPreauth;
            topology.requiredSlot += "auth [success=done default=die] pam_fic_factor.so ssh\n"
                "auth [success=done default=die] pam_fic_factor.so ssh-domain\n";
            topology.requiredSlot += std::string("auth [success=ok ignore=") +
                (sshFaillock ? "4" : "1") + " default=die] pam_fic_factor.so ssh-primary-mixed\n";
            topology.requiredSlot += localPreauth;
            topology.requiredSlot += sshFaillock
                ? "auth [success=done auth_err=ignore default=die] pam_unix.so\n"
                  "auth include fic-faillock-authfail\n"
                  "auth requisite pam_deny.so\n"
                : "auth [success=done default=die] pam_unix.so\n";
            topology.requiredSlot += "auth [success=done default=die] pam_sss.so forward_pass\n";
            topology.attachment = "auth substack " + topology.slotName + "\n";
            error.clear();
            return true;
        }
        // The password stage skips the entire OTP branch, including its
        // terminal deny. Use the same faillock provider and configuration as
        // the owned preauth slot, with an SSH-only control that rejects IGNORE.
        const unsigned totpRules = (sshFaillock ? 4 : 2) +
                                   (hasSssdPasswordRoute ? 2 : 0);
        topology.requiredSlot = "auth [success=" + std::to_string(totpRules) +
            " auth_err=ignore ignore=ignore default=die] " +
            (sshFactor == SshPamFactor::ExperimentalV2
                ? "pam_fic_ssh_stage_v2.so\n" : "pam_fic_ssh_stage.so\n");
        topology.requiredSlot += mfaIdentityGuard;
        if (hasSssdPasswordRoute) {
            topology.requiredSlot += std::string("auth [success=ignore perm_denied=") +
                (sshFaillock ? "2" : "1") + " default=die] pam_localuser.so\n";
        }
        if (sshFaillock)
            topology.requiredSlot += "auth [success=ok default=die] pam_faillock.so preauth local_users_only\n";
        topology.requiredSlot += std::string("auth [success=done default=die] ") +
            (sshFactor == SshPamFactor::ExperimentalV2 ? "pam_fic_factor.so ssh" : mfaGoogleOptions) +
            "\n";
        if (hasSssdPasswordRoute)
            topology.requiredSlot += "auth [success=done default=die] pam_permit.so\n";
        if (sshFaillock)
            topology.requiredSlot += "auth requisite pam_deny.so\n"
                "auth [success=ok default=die] pam_faillock.so preauth local_users_only\n";
        break;
    }
    default:
        return reject(error, "unsupported Debian 13 MFA topology");
    }
    topology.attachment = "auth substack " + topology.slotName + "\n";
    if (form != PamMfaForm::InteractiveTwoPrompt) {
        if (sshFactor == SshPamFactor::ExperimentalV2)
            topology.requiredSlot += "auth [success=ok default=die] pam_fic_factor.so ssh-primary\n";
        const int afterUnix = 1 + static_cast<int>(hasSssdPasswordRoute) + static_cast<int>(sshFaillock);
        topology.requiredSlot += "auth [success=" + std::to_string(afterUnix) +
            (sshFaillock && sshFactor == SshPamFactor::ExperimentalV2
                ? " auth_err=ignore default=die] " : " default=ignore] ");
        topology.requiredSlot += "pam_unix.so";
        if (form == PamMfaForm::SingleInputForwardPass)
            topology.requiredSlot += " use_first_pass";
        topology.requiredSlot += '\n';
        if (hasSssdPasswordRoute) {
            topology.requiredSlot += std::string("auth [success=") + (sshFaillock ? "2" : "1") +
                (form == PamMfaForm::SshStagedAuthentication
                    ? " auth_err=ignore user_unknown=ignore default=die]" : " default=ignore]") +
                " pam_sss.so use_first_pass\n";
        }
        if (sshFaillock) topology.requiredSlot += "auth include fic-faillock-authfail\n";
        topology.requiredSlot += "auth requisite pam_deny.so\nauth required pam_permit.so\n";
    }
    error.clear();
    return true;
}

bool verifyDebian13Mfa(const fic::platform::PlatformProfile& platform,
                      const std::string& service, PamMfaProofTarget target,
                      std::string& error) {
    error.clear();
    const auto& pam = platform.pam;
    if (platform.id != "debian-13" || pam.configDirectories.empty() || !matchesScope(pam, service))
        return reject(error, "unsupported Debian 13 MFA PAM service");
    if (service.empty() || fs::path(service).filename() != service || service == "." || service == "..")
        return reject(error, "invalid MFA PAM service name");
    const auto directory = pam.configDirectories.front();
    const auto primary = directory / "common-auth";
    const auto serviceFile = directory / service;
    const auto factor = directory / mfaSlotName;
    PamMfaTopology topology;
    if (!buildDebian13MfaTopology({PamMfaFactor::GoogleTotp}, topology, error)) return false;
    const auto actual = readTrusted(factor, 0, 4096, error);
    const bool candidate = target == PamMfaProofTarget::Candidate;
    if (actual.status != SecureStateReadStatus::Proven ||
        actual.content != (candidate ? topology.neutralSlot : topology.requiredSlot))
        return reject(error, "MFA slot has unsupported or untrusted content");

    PamConfiguration configuration(pam);
    PamEffectiveStack stack;
    if (!configuration.buildEffectiveStack(service, PamManagementGroup::Auth, stack, error) ||
        !proveSources(stack, directory, serviceFile, error)) return false;
    unsigned unixCount = 0, sssCount = 0, guards = 0, hooks = 0;
    std::set<std::string> modules{google, "pam_succeed_if.so"};
    for (auto& entry : stack.entries) {
        const auto& rule = entry.rule;
        if (!entry.isSubstack()) {
            if (!checkRule(rule, primary, serviceFile, unixCount, sssCount))
                return reject(error, "unsupported MFA authentication rule: " + rule.module);
            modules.insert(rule.module);
            continue;
        }
        if (rule.source != primary || entry.substack.empty())
            return reject(error, "unexpected MFA substack placement");
        if (rule.includeTarget == mfaSlotName) {
            if (++hooks != 1) return reject(error, "duplicate MFA substack");
            if (!matchesMfaSlotRules(entry.substack, factor, actual.content))
                return reject(error, "effective MFA slot differs from the trusted snapshot");
            if (candidate) {
                std::vector<PamRule> rules;
                if (!PamConfiguration::parseRulesContent(factor, topology.requiredSlot, rules, error))
                    return false;
                entry.substack.clear();
                for (auto& parsed : rules) entry.substack.push_back({std::move(parsed), {}});
            }
        } else if (rule.includeTarget == "fic-empty-password" && ++guards == 1) {
            for (const auto& child : entry.substack) {
                if (child.isSubstack() || child.rule.source != directory / "fic-empty-password" ||
                    !checkRule(child.rule, primary, serviceFile, unixCount, sssCount))
                    return reject(error, "unsupported empty-password substack");
                modules.insert(child.rule.module);
            }
        } else {
            return reject(error, "unexpected or duplicate PAM substack");
        }
    }
    if (unixCount != 1 || sssCount > 1 || hooks != 1)
        return reject(error, "MFA requires one Unix Primary and one factor substack");
    for (const auto& module : modules)
        if (!trustedModule(pam, module, error)) return false;
    if (!provePasswordIdentities(sssCount != 0, error)) return false;
    return proveTotpStore(error) &&
           proveMfaAuthenticationPaths(stack, pam, primary, factor, sssCount != 0, error);
}

static bool verifyDedicatedMfa(const fic::platform::PlatformProfile& platform,
                      const std::string& service, PamMfaProofTarget target,
                      PamMfaForm form, bool hasSssdPasswordRoute, std::string& error,
                      std::optional<fic::platform::PamFaillockStrategy> sshFaillock,
                      const PamSshMfaCandidate* projected,
                      SshPamFactor sshFactor = SshPamFactor::GoogleTotp) {
    if (sshFaillock && form != PamMfaForm::SshStagedAuthentication)
        return reject(error, "faillock attachment requires staged SSH");
    if (form == PamMfaForm::InteractiveTwoPrompt)
        return verifyDebian13Mfa(platform, service, target, error);
    const auto& pam = platform.pam;
    const bool ssh = form == PamMfaForm::SshStagedAuthentication;
    if (platform.id != "debian-13" || pam.configDirectories.empty() ||
        service != (ssh ? mfaSshService : "xrdp-sesman"))
        return reject(error, "unsupported dedicated Debian 13 MFA PAM service");
    PamMfaTopology topology;
    if (!buildDebian13MfaTopology(form, hasSssdPasswordRoute, topology, error, sshFaillock.has_value(), sshFactor)) return false;
    const auto directory = pam.configDirectories.front();
    const auto serviceFile = directory / service;
    const auto slot = directory / topology.slotName;
    std::string slotContent;
    if (projected) {
        slotContent = projected->authSlot;
    } else {
        const auto actual = readTrusted(slot, 0, 4096, error);
        if (actual.status != SecureStateReadStatus::Proven)
            return reject(error, "MFA slot is absent or untrusted");
        slotContent = actual.content;
    }
    const bool candidate = target == PamMfaProofTarget::Candidate;
    if (slotContent != (candidate ? topology.neutralSlot : topology.requiredSlot))
        return reject(error, "MFA slot has unsupported or untrusted content");

    PamConfiguration configuration(pam);
    if (projected &&
        (!configuration.projectService(service, projected->service, error) ||
         !configuration.projectService(topology.slotName, projected->authSlot, error)))
        return false;
    PamEffectiveStack stack;
    if (!configuration.buildEffectiveStack(service, PamManagementGroup::Auth, stack, error) ||
        !proveSources(stack, directory, serviceFile, error, topology.slotName,
                      sshFaillock.has_value(), projected)) return false;
    if (stack.entries.size() != 1 || !stack.entries.front().isSubstack() ||
        stack.entries.front().rule.source != serviceFile ||
        stack.entries.front().rule.includeTarget != topology.slotName)
        return reject(error, "dedicated MFA service must have one exact auth substack");

    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(slot, topology.requiredSlot, rules, error))
        return false;
    if (sshFaillock && !expandMfaFaillockSlots(directory, *sshFaillock, rules, error)) return false;
    const auto& installed = stack.entries.front().substack;
    if (candidate ? !matchesMfaSlotRules(installed, slot, slotContent) : !sameEffectiveRules(installed, rules))
        return reject(error, "dedicated MFA service does not reach the expected rules");
    for (const auto& rule : rules) {
        if (!trustedModule(pam, rule.module, error)) return false;
    }
    if (candidate) {
        auto& children = stack.entries.front().substack;
        children.clear();
        for (auto& rule : rules) children.push_back({std::move(rule), {}});
    }
    return provePasswordIdentities(hasSssdPasswordRoute, error, sshFactor == SshPamFactor::ExperimentalV2) &&
           (sshFactor != SshPamFactor::GoogleTotp || proveTotpStore(error)) &&
           proveMfaAuthenticationPaths(stack, pam, slot, slot, hasSssdPasswordRoute, error, form,
                                       sshFaillock.has_value(), sshFactor);
}

bool verifyDebian13Mfa(const fic::platform::PlatformProfile& platform,
                      const std::string& service, PamMfaProofTarget target,
                      PamMfaForm form, bool hasSssdPasswordRoute, std::string& error,
                      std::optional<fic::platform::PamFaillockStrategy> sshFaillock) {
    return verifyDedicatedMfa(platform, service, target, form, hasSssdPasswordRoute,
                              error, sshFaillock, nullptr);
}

bool proveDebian13MfaPrerequisites(const fic::platform::PlatformProfile& platform,
                                   bool hasSssdPasswordRoute, std::string& error) {
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return reject(error, "system MFA prerequisites are only defined on Debian 13");
    // System MFA trusts the default pam_localuser file as its scope boundary.
    // Even without SSSD, an NSS provider outside files must not supply a
    // primary credential for an account which the gate would classify remote.
    return provePasswordIdentities(hasSssdPasswordRoute, error, true) && proveTotpStore(error);
}

bool buildDebian13SshMfaCandidate(const fic::platform::PlatformProfile& platform,
    bool sssd, std::optional<fic::platform::PamFaillockStrategy> faillock,
    PamSshMfaCandidate& candidate, std::string& error, SshPamFactor sshFactor) {
    candidate = {};
    const auto& pam = platform.pam;
    if (platform.id != "debian-13" || pam.configDirectories.empty())
        return reject(error, "unsupported SSH MFA PAM platform");
    PamConfiguration configuration(pam);
    std::vector<std::string> existing;
    if (!configuration.existingServices({mfaSshService, mfaSshAuthSlot}, existing, error))
        return false;
    if (!existing.empty()) return reject(error, "dedicated SSH MFA PAM file already exists");
    const auto source = readTrusted(pam.configDirectories.front() / "sshd", 0, 1024 * 1024, error);
    if (source.status != SecureStateReadStatus::Proven)
        return reject(error, "installed sshd PAM service untrusted");
    PamMfaTopology topology;
    if (!buildDebian13MfaTopology(PamMfaForm::SshStagedAuthentication, sssd, topology,
                                  error, faillock.has_value(), sshFactor)) return false;
    std::istringstream lines(source.content);
    std::string service, line;
    bool replaced = false;
    while (std::getline(lines, line)) {
        if (line == "@include common-auth") {
            if (replaced) return reject(error, "duplicate sshd PAM common-auth attachment");
            service += topology.attachment;
            replaced = true;
        } else {
            service += line + '\n';
        }
    }
    if (!replaced) return reject(error, "unsupported sshd PAM common-auth attachment");
    candidate = {std::move(service), std::move(topology.requiredSlot)};
    return true;
}

bool verifyDebian13SshMfaInputs(const fic::platform::PlatformProfile& platform, bool sssd,
                               std::optional<fic::platform::PamFaillockStrategy> faillock,
                               const std::map<std::string, std::string>& inputs, std::string& error,
                               const PamSshMfaCandidate* candidate, SshPamFactor sshFactor) {
    const auto& pam = platform.pam;
    const auto covered = [&](const fs::path& path) {
        return inputs.count(path.string()) != 0 ||
            reject(error, "SSH MFA activation lacks authorized PAM input: " + path.string());
    };
    if (platform.id != "debian-13" || pam.configDirectories.empty())
        return reject(error, "unsupported SSH MFA activation platform");
    if (!covered("/etc/nsswitch.conf") || !covered("/etc/passwd") ||
        (faillock && !covered("/etc/security/faillock.conf"))) return false;
    if (sssd) {
        if (!covered("/etc/sssd/sssd.conf")) return false;
        std::error_code ec;
        for (fs::directory_iterator it("/etc/sssd/conf.d", ec), end; !ec && it != end; it.increment(ec))
            if (it->path().extension() == ".conf" && !covered(it->path())) return false;
        if (ec) return reject(error, "cannot establish SSSD drop-in coverage");
    }
    if (sshFactor == SshPamFactor::GoogleTotp) {
        std::error_code ec;
        for (fs::directory_iterator it(store, ec), end; !ec && it != end; it.increment(ec))
            if (!covered(it->path())) return false;
        if (ec) return reject(error, "cannot establish SSH MFA registration coverage");
    }
    // V2 registrations are mutable durable state, checked by the factor
    // worker on every attempt; they are not configuration snapshot bytes.

    PamConfiguration config(pam);
    if (candidate) {
        const auto& directory = pam.configDirectories.front();
        const auto exact = [&](const char* name, const std::string& content) {
            const auto found = inputs.find((directory / name).string());
            return found != inputs.end() && found->second == content;
        };
        if (!exact(mfaSshService, candidate->service) ||
            !exact(mfaSshAuthSlot, candidate->authSlot))
            return reject(error, "SSH MFA planned PAM bytes differ from the authorized snapshot");
        if (!config.projectService(mfaSshService, candidate->service, error) ||
            !config.projectService(mfaSshAuthSlot, candidate->authSlot, error))
            return false;
    }
    const auto pinStack = [&](const PamEffectiveStack& stack) {
        for (const auto& source : stack.sourceFiles) if (!covered(source)) return false;
        std::vector<const PamStackEntry*> pending;
        for (const auto& entry : stack.entries) pending.push_back(&entry);
        while (!pending.empty()) {
            const auto& entry = *pending.back();
            pending.pop_back();
            if (entry.isSubstack()) {
                for (const auto& child : entry.substack) pending.push_back(&child);
                continue;
            }
            fs::path module;
            if (fs::path(entry.rule.module).filename() != entry.rule.module ||
                !trustedModule(pam, entry.rule.module, error, &module) || !covered(module)) return false;
        }
        return true;
    };
    PamEffectiveStack auth;
    if (!config.buildEffectiveStack(mfaSshService, PamManagementGroup::Auth, auth, error) ||
        !pinStack(auth)) return false;
    PamEffectiveStack legacyAuth;
    if (!config.buildEffectiveStack("sshd", PamManagementGroup::Auth, legacyAuth, error) ||
        !pinStack(legacyAuth)) return false;
    const auto hasLegacyFaillock = [](const auto& self, const auto& entries) -> bool {
        return std::any_of(entries.begin(), entries.end(), [&](const auto& entry) {
            return entry.rule.module == "pam_faillock.so" || self(self, entry.substack);
        });
    };
    if (hasLegacyFaillock(hasLegacyFaillock, legacyAuth.entries) != faillock.has_value())
        return reject(error, "SSH MFA faillock reference disagrees with the existing sshd authentication stack");
    if (faillock && detectPamFaillockStrategy(legacyAuth, error) != faillock)
        return reject(error, "SSH MFA and existing sshd require the same faillock strategy");
    for (const auto group : {PamManagementGroup::Account, PamManagementGroup::Password,
                             PamManagementGroup::Session}) {
        PamEffectiveStack legacy, dedicated;
        if (!config.buildEffectiveStack("sshd", group, legacy, error) ||
            !config.buildEffectiveStack(mfaSshService, group, dedicated, error) ||
            !pinStack(legacy) || !pinStack(dedicated)) return false;
        std::vector<PamRule> expected;
        for (const auto& entry : legacy.entries) {
            auto rule = entry.rule;
            if (rule.source.filename() == "sshd") rule.source.replace_filename(mfaSshService);
            expected.push_back(std::move(rule));
        }
        if (!sameEffectiveRules(dedicated.entries, expected))
            return reject(error, "dedicated SSH MFA changes a non-auth PAM stack");
        if (group == PamManagementGroup::Account && faillock) {
            const auto count = std::count_if(dedicated.entries.begin(), dedicated.entries.end(), [&](const auto& entry) {
                return entry.rule.source == pam.configDirectories.front() / "fic-faillock-account" &&
                    entry.rule.module == "pam_faillock.so" && entry.rule.control == "required" &&
                    entry.rule.arguments == std::vector<std::string>{"local_users_only"};
            });
            if (count != 1) return reject(error, "SSH MFA lacks the required faillock account rule");
        }
    }
    using fic::incident::PamIncidentAccessGateVerifier;
    return verifyDedicatedMfa(platform, mfaSshService, PamMfaProofTarget::Installed,
                              PamMfaForm::SshStagedAuthentication, sssd, error, faillock, candidate, sshFactor) &&
           (candidate ? PamIncidentAccessGateVerifier::proveProjectedSshMfaService(pam, candidate->service, error)
                      : PamIncidentAccessGateVerifier::proveRequiredService(pam, mfaSshService, error));
}

} // namespace fic::identity::pam
