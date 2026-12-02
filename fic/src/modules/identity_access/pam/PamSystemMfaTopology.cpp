#include "modules/identity_access/pam/PamSystemMfaTopology.h"

#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "modules/identity_access/pam/PamTrustedFile.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace fic::identity::pam {
namespace {

namespace fs = std::filesystem;
using fic::core::SecureStateReadStatus;

constexpr char google[] = "pam_google_authenticator.so";
constexpr char succeedIf[] = "pam_succeed_if.so";
constexpr char localUser[] = "pam_localuser.so";

constexpr char beforeSelectorControl[] = "[success=ignore auth_err=2 default=die]";
constexpr char beforeGuardControl[] = "[success=ignore default=die]";
constexpr char afterSelectorControl[] = "[success=2 auth_err=ignore default=die]";
constexpr char afterFactorControl[] = "[success=ok default=die]";
constexpr char guardLocalUserControl[] = "[success=ignore perm_denied=1 default=die]";
constexpr char guardUnixControl[] = "[success=ok default=die]";
constexpr char sssFailFastControl[] =
    "[success=2 auth_err=ignore user_unknown=ignore default=die]";

bool fail(std::string& error, const std::string& message) {
    error = message;
    return false;
}

// Bracket controls may carry arbitrary internal whitespace from a local edit.
std::string compact(std::string value) {
    value.erase(std::remove_if(value.begin(), value.end(),
                               [](unsigned char c) { return std::isspace(c); }),
                value.end());
    return value;
}

struct ExpectedRule {
    const char* module;
    const char* control;
    std::vector<std::string> arguments;
};

bool matchesRule(const PamRule& rule, const ExpectedRule& expected) {
    return rule.includeKind == PamIncludeKind::None &&
           rule.group == PamManagementGroup::Auth &&
           rule.module == expected.module &&
           compact(rule.control) == compact(expected.control) &&
           rule.arguments == expected.arguments;
}

std::size_t findBlock(const std::vector<PamStackEntry>& entries,
                      const std::vector<ExpectedRule>& expected, std::size_t from,
                      std::size_t& matches) {
    matches = 0;
    for (std::size_t start = from; start + expected.size() <= entries.size(); ++start) {
        bool all = true;
        for (std::size_t i = 0; i < expected.size(); ++i) {
            if (entries[start + i].isSubstack() ||
                !matchesRule(entries[start + i].rule, expected[i])) {
                all = false;
                break;
            }
        }
        if (all) {
            ++matches;
            if (matches == 1) return start;
        }
    }
    return std::string::npos;
}

std::string profileText(const char* name, int priority, const char* type,
                        const std::vector<std::string>& lines) {
    std::ostringstream out;
    out << "Name: " << name << "\nDefault: no\nPriority: " << priority
        << "\nAuth-Type: " << type << "\nAuth:\n";
    for (const auto& line : lines) out << "    " << line << "\n";
    return out.str();
}

} // namespace


const std::vector<PamSystemMfaRoute>& systemMfaRoutes() {
    // Debian 13 catalog proven by the research E2E matrix. Unknown services are
    // interactive: a client that only accepts one field fails closed instead of
    // silently receiving single-factor access.
    static const std::vector<PamSystemMfaRoute> routes = {
        {"login", PamSystemMfaInput::Interactive},
        {"lightdm", PamSystemMfaInput::Interactive},
        {"gdm-password", PamSystemMfaInput::Interactive},
        {"sddm", PamSystemMfaInput::SingleInput},
        {"xrdp-sesman", PamSystemMfaInput::SingleInput},
        {"tigervnc", PamSystemMfaInput::SingleInput},
        {"vnc", PamSystemMfaInput::SingleInput},
        {"sudo", PamSystemMfaInput::Interactive},
        {"su", PamSystemMfaInput::Interactive},
        {"su-l", PamSystemMfaInput::Interactive},
        {"polkit-1", PamSystemMfaInput::Interactive},
        // Inherited application PAM clients (no service-specific adapter).
        {"chfn", PamSystemMfaInput::Interactive},
        {"chsh", PamSystemMfaInput::Interactive},
        {"cups", PamSystemMfaInput::Interactive},
        {"ppp", PamSystemMfaInput::Interactive},
    };
    return routes;
}

std::optional<PamSystemMfaRoute> systemMfaRoute(const std::string& service) {
    const auto& routes = systemMfaRoutes();
    const auto found = std::find_if(routes.begin(), routes.end(),
                                    [&](const auto& route) { return route.service == service; });
    if (found == routes.end()) return std::nullopt;
    return *found;
}

bool systemMfaSingleInputService(const std::string& service) {
    const auto route = systemMfaRoute(service);
    return route && route->input == PamSystemMfaInput::SingleInput;
}

const std::string& systemMfaServiceSelector() {
    static const std::string selector = [] {
        std::string value;
        for (const auto& route : systemMfaRoutes()) {
            if (route.input != PamSystemMfaInput::SingleInput) continue;
            if (!value.empty()) value += ':';
            value += route.service;
        }
        return value;
    }();
    return selector;
}

bool buildDebian13SystemMfaProfiles(PamSystemMfaProfileContent& profiles,
                                    std::string& error) {
    profiles = {};
    const std::string& selector = systemMfaServiceSelector();
    if (selector.empty())
        return fail(error, "system MFA catalog has no single-input service");

    const std::string secret = std::string("secret=") + systemMfaTotpSecret;
    profiles.before = profileText(
        "FIC mandatory MFA single-input gate", 50000, "Primary",
        {
            std::string(beforeSelectorControl) + " pam_succeed_if.so service in " +
                selector + " quiet",
            std::string(beforeGuardControl) + " pam_succeed_if.so user !~ */* quiet",
            std::string(beforeGuardControl) +
                " pam_google_authenticator.so user=root " + secret +
                " noskewadj forward_pass",
        });
    profiles.guard = profileText(
        "FIC mandatory MFA empty password guard", -99998, "Additional",
        {
            // Exact same body as the standalone deny_empty_password_login
            // policy: one admitted guard implementation, two owners.
            std::string(guardLocalUserControl) + " pam_localuser.so",
            std::string(guardUnixControl) + " pam_unix.so use_first_pass",
            "optional pam_deny.so",
        });
    profiles.after = profileText(
        "FIC mandatory MFA interactive gate", -99999, "Additional",
        {
            std::string(afterSelectorControl) + " pam_succeed_if.so service in " +
                selector + " quiet",
            std::string(beforeGuardControl) + " pam_succeed_if.so user !~ */* quiet",
            std::string(afterFactorControl) +
                " pam_google_authenticator.so user=root " + secret + " noskewadj",
        });
    error.clear();
    return true;
}

PamSystemMfaPublication systemMfaPublication() {
    return {{systemMfaBeforeProfile, systemMfaGuardProfile, systemMfaAfterProfile}};
}

std::vector<std::string> PamSystemMfaPublication::enableArguments() const {
    std::vector<std::string> arguments{"--enable"};
    arguments.insert(arguments.end(), profiles.begin(), profiles.end());
    return arguments;
}

std::vector<std::string> PamSystemMfaPublication::disableArguments() const {
    std::vector<std::string> arguments{"--disable"};
    arguments.insert(arguments.end(), profiles.begin(), profiles.end());
    return arguments;
}

bool proveSystemMfaAuthGraph(const PamEffectiveStack& stack,
                             const std::string& service,
                             const fic::platform::PamPlatformConfig& platform,
                             const std::filesystem::path& primarySource,
                             bool hasSssdPasswordRoute, std::string& error) {
    error.clear();
    if (stack.group != PamManagementGroup::Auth)
        return fail(error, "system MFA proof requires an authentication stack");
    const std::string selector = systemMfaServiceSelector();
    const std::string secret = std::string("secret=") + systemMfaTotpSecret;

    const std::vector<ExpectedRule> before{
        {succeedIf, beforeSelectorControl, {"service", "in", selector, "quiet"}},
        {succeedIf, beforeGuardControl, {"user", "!~", "*/*", "quiet"}},
        {google, beforeGuardControl, {"user=root", secret, "noskewadj", "forward_pass"}},
    };
    const std::vector<ExpectedRule> guard{
        {localUser, guardLocalUserControl, {}},
        {"pam_unix.so", guardUnixControl, {"use_first_pass"}},
        {"pam_deny.so", "optional", {}},
    };
    const std::vector<ExpectedRule> after{
        {succeedIf, afterSelectorControl, {"service", "in", selector, "quiet"}},
        {succeedIf, beforeGuardControl, {"user", "!~", "*/*", "quiet"}},
        {google, afterFactorControl, {"user=root", secret, "noskewadj"}},
    };

    std::size_t beforeMatches = 0, guardMatches = 0, afterMatches = 0;
    const std::size_t beforeAt = findBlock(stack.entries, before, 0, beforeMatches);
    if (beforeAt == std::string::npos || beforeMatches != 1)
        return fail(error, "missing or duplicated mandatory MFA before-primary gate");
    const std::size_t guardAt =
        findBlock(stack.entries, guard, beforeAt + before.size(), guardMatches);
    if (guardAt == std::string::npos || guardMatches != 1)
        return fail(error, "missing or duplicated mandatory MFA empty-password guard");
    const std::size_t afterAt =
        findBlock(stack.entries, after, guardAt + guard.size(), afterMatches);
    if (afterAt == std::string::npos || afterMatches != 1)
        return fail(error, "missing or duplicated mandatory MFA interactive gate");

    std::size_t unixPrimary = std::string::npos;
    std::size_t sssPrimary = std::string::npos;
    std::size_t googleRules = 0;
    for (std::size_t index = 0; index < stack.entries.size(); ++index) {
        const auto& entry = stack.entries[index];
        if (entry.isSubstack())
            return fail(error, "unexpected MFA substack in the common auth stack");
        const auto& rule = entry.rule;
        if (compact(rule.control).find("done") != std::string::npos)
            return fail(error, "success=done/default=done is outside the MFA contract");
        if (rule.module == google) ++googleRules;
        if (rule.module == "pam_unix.so" && rule.source == primarySource &&
            unixPrimary == std::string::npos &&
            compact(rule.control).find("default=ignore") != std::string::npos)
            unixPrimary = index;
        if (rule.module == "pam_sss.so" && rule.source == primarySource) {
            if (sssPrimary != std::string::npos)
                return fail(error, "duplicated SSSD primary");
            if (compact(rule.control) != compact(sssFailFastControl))
                return fail(error,
                            "SSSD primary does not use the FIC fail-fast provider-error control");
            sssPrimary = index;
        }
    }
    if (googleRules != 2)
        return fail(error, "system MFA requires exactly two Google TOTP rules");
    if (unixPrimary == std::string::npos)
        return fail(error, "system MFA requires one Unix primary");
    if (unixPrimary < beforeAt + before.size() || unixPrimary > guardAt)
        return fail(error, "Unix primary is not between the MFA gates");
    if (hasSssdPasswordRoute != (sssPrimary != std::string::npos))
        return fail(error, "SSSD presence disagrees with the admitted password route");

    const auto& unixRule = stack.entries[unixPrimary].rule;
    if (!std::any_of(unixRule.arguments.begin(), unixRule.arguments.end(),
                     [](const auto& argument) {
                         return argument == "try_first_pass" || argument == "use_first_pass";
                     }))
        return fail(error,
                    "single-input MFA requires a Unix primary that accepts the forwarded token");

    return proveSystemMfaAuthenticationPaths(
        stack, platform, primarySource, selector, systemMfaSingleInputService(service),
        hasSssdPasswordRoute, error);
}


namespace {

bool provePackageProfile(const fs::path& path, const std::string& expected,
                         std::string& error) {
    const auto content = readTrustedPamFile(path, 0644, 16 * 1024, error);
    if (content.status != SecureStateReadStatus::Proven)
        return fail(error, "MFA package profile is absent or untrusted: " + path.string());
    return content.content == expected ||
           fail(error, "MFA package profile differs from the admitted body: " + path.string());
}

bool proveSelection(const fs::path& state, const std::vector<std::string>& profiles,
                    std::string& error) {
    const auto content = readTrustedPamFile(state, 0, 64 * 1024, error);
    if (content.status != SecureStateReadStatus::Proven)
        return fail(error, "pam-auth-update auth selection is untrusted");
    std::istringstream lines(content.content);
    std::string line;
    std::map<std::string, unsigned> counts;
    while (std::getline(lines, line)) {
        const std::string prefix = "Module: ";
        if (line.compare(0, prefix.size(), prefix) == 0) ++counts[line.substr(prefix.size())];
    }
    for (const auto& profile : profiles)
        if (counts[profile] != 1)
            return fail(error, "MFA profile is not selected exactly once: " + profile);
    return true;
}

} // namespace

bool verifySystemMfaPackageProfiles(const std::string& profileDirectory,
                                    std::string& error) {
    error.clear();
    if (profileDirectory.empty() ||
        fs::path(profileDirectory).lexically_normal().string() != profileDirectory)
        return fail(error, "invalid pam-auth-update profile directory");
    PamSystemMfaProfileContent profiles;
    if (!buildDebian13SystemMfaProfiles(profiles, error)) return false;
    const fs::path profileRoot(profileDirectory);
    return provePackageProfile(profileRoot / systemMfaBeforeProfile, profiles.before, error) &&
           provePackageProfile(profileRoot / systemMfaGuardProfile, profiles.guard, error) &&
           provePackageProfile(profileRoot / systemMfaAfterProfile, profiles.after, error);
}

bool verifyDebian13SystemMfa(const fic::platform::PlatformProfile& platform,
                             const std::string& profileDirectory,
                             std::string& error) {
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return fail(error, "system MFA is only admitted on Debian 13");
    if (!verifySystemMfaPackageProfiles(profileDirectory, error)) return false;
    if (!proveSelection(fs::path("/var/lib/pam") / "auth",
                        {systemMfaBeforeProfile, systemMfaGuardProfile,
                         systemMfaAfterProfile},
                        error))
        return false;

    const fs::path directory = platform.pam.configDirectories.front();
    const fs::path commonAuth = directory / "common-auth";
    const auto common = readTrustedPamFile(commonAuth, 0, 1024 * 1024, error);
    if (common.status != SecureStateReadStatus::Proven)
        return fail(error, "common-auth is absent or untrusted");
    std::vector<PamRule> commonRules;
    if (!PamConfiguration::parseRulesContent(commonAuth, common.content, commonRules, error))
        return false;
    const bool hasSssd = std::any_of(commonRules.begin(), commonRules.end(),
                                     [](const auto& rule) {
                                         return rule.module == "pam_sss.so";
                                     });

    PamConfiguration configuration(platform.pam);
    std::vector<std::string> services{"common-auth"};
    for (const auto& route : systemMfaRoutes())
        if (configuration.serviceExists(route.service)) services.push_back(route.service);
    for (const auto& service : services) {
        PamEffectiveStack stack;
        if (!configuration.buildEffectiveStack(service, PamManagementGroup::Auth, stack, error))
            return false;
        if (!proveSystemMfaAuthGraph(stack, service, platform.pam, commonAuth, hasSssd, error))
            return fail(error, "system MFA verification failed for " + service + ": " + error);
    }
    return true;
}

const std::string& systemMfaStockSssdProfileContent() {
    // Exact Debian 13 (sssd-common) /usr/share/pam-configs/sss bytes at the
    // researched package revision. A package update that changes this
    // profile makes the derivative stale and must fail closed.
    static const std::string content =
        "Name: SSS authentication\n"
        "Default: yes\n"
        "Priority: 128\n"
        "\n"
        "Auth-Type: Primary\n"
        "Auth:\n"
        "\t[success=end default=ignore]\tpam_sss.so use_first_pass\n"
        "Auth-Initial:\n"
        "\t[success=end default=ignore]\tpam_sss.so forward_pass\n"
        "Account-Type: Additional\n"
        "Account:\n"
        "\tsufficient\t\t\tpam_localuser.so\n"
        "\t[default=bad success=ok user_unknown=ignore]\tpam_sss.so\n"
        "Session-Type: Additional\n"
        "Session-Interactive-Only: yes\n"
        "Session:\n"
        "\toptional\t\t\tpam_sss.so\n"
        "Password-Type: Primary\n"
        "Password:\n"
        "\tsufficient\t\t\tpam_sss.so use_authtok\n"
        "Password-Initial:\n"
        "\tsufficient\t\t\tpam_sss.so\n";
    return content;
}

std::string systemMfaSssdProfileContent() {
    // Only the Auth controls change. Every other management group is copied
    // verbatim from the stock profile.
    static const std::string content =
        "Name: FIC SSS fail-fast provider errors\n"
        "Default: no\n"
        "Priority: 128\n"
        "\n"
        "Auth-Type: Primary\n"
        "Auth:\n"
        "\t[success=end auth_err=ignore user_unknown=ignore default=die]\tpam_sss.so use_first_pass\n"
        "Auth-Initial:\n"
        "\t[success=end auth_err=ignore user_unknown=ignore default=die]\tpam_sss.so forward_pass\n"
        "Account-Type: Additional\n"
        "Account:\n"
        "\tsufficient\t\t\tpam_localuser.so\n"
        "\t[default=bad success=ok user_unknown=ignore]\tpam_sss.so\n"
        "Session-Type: Additional\n"
        "Session-Interactive-Only: yes\n"
        "Session:\n"
        "\toptional\t\t\tpam_sss.so\n"
        "Password-Type: Primary\n"
        "Password:\n"
        "\tsufficient\t\t\tpam_sss.so use_authtok\n"
        "Password-Initial:\n"
        "\tsufficient\t\t\tpam_sss.so\n";
    return content;
}

bool verifySystemMfaSssdProfile(const std::string& profileDirectory,
                                const std::string& stateDirectory,
                                bool derivativeActive, std::string& error) {
    error.clear();
    const auto strip = [](std::string value) {
        while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) value.pop_back();
        return value;
    };
    const auto stock = readTrustedPamFile(fs::path(profileDirectory) / "sss", 0644,
                                          16 * 1024, error);
    if (stock.status != SecureStateReadStatus::Proven)
        return fail(error, "stock SSSD PAM profile is absent or untrusted");
    if (strip(stock.content) != strip(systemMfaStockSssdProfileContent()))
        return fail(error,
                    "stock SSSD PAM profile changed; the FIC derivative is stale and "
                    "will not be activated");
    const auto clone = readTrustedPamFile(fs::path(profileDirectory) / systemMfaSssdProfile,
                                          0644, 16 * 1024, error);
    if (clone.status != SecureStateReadStatus::Proven)
        return fail(error, "FIC SSSD derivative profile is absent or untrusted");
    if (strip(clone.content) != strip(systemMfaSssdProfileContent()))
        return fail(error, "FIC SSSD derivative profile differs from the admitted body");
    const auto selection = readTrustedPamFile(fs::path(stateDirectory) / "auth", 0,
                                              64 * 1024, error);
    if (selection.status != SecureStateReadStatus::Proven)
        return fail(error, "pam-auth-update auth selection is untrusted");
    std::istringstream lines(selection.content);
    std::string line;
    unsigned derivative = 0, stockSelected = 0;
    while (std::getline(lines, line)) {
        if (line == std::string("Module: ") + systemMfaSssdProfile) ++derivative;
        if (line == "Module: sss") ++stockSelected;
    }
    if (derivativeActive && (derivative != 1 || stockSelected != 0))
        return fail(error, "SSSD derivative must be the single active SSSD provider");
    if (!derivativeActive && derivative != 0)
        return fail(error, "SSSD derivative is selected while system MFA is inactive");
    return true;
}

bool verifyDebian13SystemMfaAbsent(const fic::platform::PlatformProfile& platform,
                                   const std::string& profileDirectory,
                                   const std::string& stateDirectory,
                                   std::string& error) {
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return fail(error, "system MFA is only defined on Debian 13");
    if (!verifySystemMfaPackageProfiles(profileDirectory, error)) return false;
    const auto selection = readTrustedPamFile(fs::path(stateDirectory) / "auth", 0,
                                              64 * 1024, error);
    if (selection.status != SecureStateReadStatus::Proven)
        return fail(error, "pam-auth-update auth selection is untrusted");
    std::istringstream lines(selection.content);
    std::string line;
    while (std::getline(lines, line)) {
        for (const auto* profile : {systemMfaBeforeProfile, systemMfaGuardProfile,
                                    systemMfaAfterProfile, systemMfaSssdProfile}) {
            if (line == std::string("Module: ") + profile)
                return fail(error,
                            std::string("MFA profile remains selected after release: ") + profile);
        }
    }
    const fs::path commonAuth = platform.pam.configDirectories.front() / "common-auth";
    const auto common = readTrustedPamFile(commonAuth, 0, 1024 * 1024, error);
    if (common.status != SecureStateReadStatus::Proven)
        return fail(error, "common-auth is absent or untrusted");
    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(commonAuth, common.content, rules, error))
        return false;
    for (const auto& rule : rules) {
        if (rule.module == google)
            return fail(error, "Google TOTP rule remains in common-auth after release");
        if (rule.module == "pam_sss.so" &&
            compact(rule.control) == compact(sssFailFastControl))
            return fail(error, "FIC SSSD fail-fast primary remains after release");
    }
    return true;
}

} // namespace fic::identity::pam

