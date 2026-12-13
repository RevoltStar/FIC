#include "modules/identity_access/pam/PamSystemMfaTopology.h"

#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "modules/identity_access/pam/PamTrustedFile.h"
#include "modules/identity_access/pam/PamUnlockEnvelopePublication.h"
#include "modules/identity_access/pam/PamUnlockEnvelopeRenderer.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
#include "pam-modules/UnlockTotp.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <locale>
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

constexpr char beforeSelectorControl[] = "[success=ignore auth_err=4 default=die]";
constexpr char beforeGuardControl[] = "[success=ignore default=die]";
constexpr char afterSelectorControl[] = "[success=4 auth_err=ignore default=die]";
constexpr char unlockControl[] = "[success=1 ignore=ignore default=die]";
constexpr char afterFactorControl[] = "[success=ok default=die]";
constexpr char factorLocalUserControl[] = "[success=ignore perm_denied=3 default=die]";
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

// Counts EVERY occurrence in the whole stack (so a duplicate outside the
// expected search range is still detected) and returns the first occurrence
// at or after `from`.
std::size_t findBlock(const std::vector<PamStackEntry>& entries,
                      const std::vector<ExpectedRule>& expected, std::size_t from,
                      std::size_t& matches) {
    matches = 0;
    std::size_t first = std::string::npos;
    for (std::size_t start = 0; start + expected.size() <= entries.size(); ++start) {
        bool all = true;
        for (std::size_t i = 0; i < expected.size(); ++i) {
            if (entries[start + i].isSubstack() ||
                !matchesRule(entries[start + i].rule, expected[i])) {
                all = false;
                break;
            }
        }
        if (!all) continue;
        ++matches;
        if (first == std::string::npos && start >= from) first = start;
    }
    return first;
}

std::string profileText(const char* name, int priority, const char* type,
                        const std::vector<std::string>& lines) {
    std::ostringstream out;
    out.imbue(std::locale::classic()); // Canonical package bytes, independent of daemon locale.
    out << "Name: " << name << "\nDefault: no\nPriority: " << priority
        << "\nAuth-Type: " << type << "\nAuth:\n";
    for (const auto& line : lines) out << "    " << line << "\n";
    return out.str();
}

bool hasFaillockModule(const std::vector<PamStackEntry>& entries) {
    for (const auto& entry : entries) {
        if (entry.rule.module == "pam_faillock.so") return true;
        if (hasFaillockModule(entry.substack)) return true;
    }
    return false;
}

// Effective pam_faillock accounting rules, including nested substacks. A rule
// duplicated inside a substack is a second executable instance and must not be
// accepted as a single accounting barrier.
struct FaillockRuleCounts {
    unsigned preauth = 0;
    unsigned authfail = 0;
    unsigned authsucc = 0;
    bool nested = false;
};

void countFaillockRules(const std::vector<PamStackEntry>& entries, bool nested,
                        FaillockRuleCounts& counts) {
    for (const auto& entry : entries) {
        if (entry.isSubstack()) {
            countFaillockRules(entry.substack, true, counts);
            continue;
        }
        if (entry.rule.includeKind != PamIncludeKind::None) continue;
        if (entry.rule.module != "pam_faillock.so") continue;
        const auto hasArg = [&](const char* argument) {
            return std::find(entry.rule.arguments.begin(), entry.rule.arguments.end(),
                             argument) != entry.rule.arguments.end();
        };
        if (hasArg("preauth")) ++counts.preauth;
        else if (hasArg("authfail")) ++counts.authfail;
        else if (hasArg("authsucc")) ++counts.authsucc;
        if (nested) counts.nested = true;
    }
}

bool successJump(const PamRule& rule, int& jump) {
    const auto control = compact(rule.control);
    const auto position = control.find("success=");
    if (position == std::string::npos) return false;
    const auto start = position + std::string("success=").size();
    std::size_t end = start;
    while (end < control.size() && std::isdigit(static_cast<unsigned char>(control[end]))) ++end;
    if (end == start) return false;
    jump = std::stoi(control.substr(start, end - start));
    return jump >= 0;
}

// The numeric success jump of a Primary provider is not pinned: it is
// admitted only when it lands exactly on the pam-auth-update priming
// `pam_permit` and skips nothing but other Primary providers and the
// faillock/deny accounting barriers of the same generated block.
bool proveSuccessLanding(const std::vector<PamStackEntry>& entries,
                         std::size_t index, const PamRule& rule,
                         const std::string& label, std::string& error) {
    int jump = 0;
    if (!successJump(rule, jump))
        return fail(error, label + " has no numeric success jump");
    const std::size_t target = index + 1 + static_cast<std::size_t>(jump);
    if (target >= entries.size())
        return fail(error, label + " success jump leaves the authentication stack");
    if (entries[target].isSubstack() || entries[target].rule.module != "pam_permit.so")
        return fail(error,
                    label + " success jump does not land on the priming pam_permit");
    for (std::size_t skipped = index + 1; skipped < target; ++skipped) {
        if (entries[skipped].isSubstack())
            return fail(error, label + " success jump skips a substack");
        const auto& module = entries[skipped].rule.module;
        if (module != "pam_sss.so" && module != "pam_faillock.so" &&
            module != "pam_deny.so")
            return fail(error, label + " success jump skips an unexpected module: " + module);
    }
    return true;
}

// The standard FIC package hook `fic-empty-password-hook`
// (Additional -100001, `substack fic-empty-password`) is part of every
// installed FIC system. Only that exact, independently validated substack is
// admitted here: the neutral package body or the admitted fail-fast guard.
std::vector<ExpectedRule> mfaBeforeBlock() {
    const std::string& selector = systemMfaServiceSelector();
    const std::string secret = std::string("secret=") + systemMfaTotpSecret;
    return {
        {succeedIf, beforeSelectorControl, {"service", "in", selector, "quiet"}},
        {localUser, factorLocalUserControl, {}},
        {succeedIf, beforeGuardControl, {"user", "!~", "*/*", "quiet"}},
        {unlock::module, unlockControl, {"forward_pass"}},
        {google, beforeGuardControl, {"user=root", secret, "noskewadj", "forward_pass"}},
    };
}

std::vector<ExpectedRule> mfaGuardBlock() {
    return {
        {localUser, guardLocalUserControl, {}},
        {"pam_unix.so", guardUnixControl, {"use_first_pass"}},
        {"pam_deny.so", "optional", {}},
    };
}

std::vector<ExpectedRule> mfaAfterBlock() {
    const std::string& selector = systemMfaServiceSelector();
    const std::string secret = std::string("secret=") + systemMfaTotpSecret;
    return {
        {succeedIf, afterSelectorControl, {"service", "in", selector, "quiet"}},
        {localUser, factorLocalUserControl, {}},
        {succeedIf, beforeGuardControl, {"user", "!~", "*/*", "quiet"}},
        {unlock::module, unlockControl, {}},
        {google, afterFactorControl, {"user=root", secret, "noskewadj"}},
    };
}

bool proveStandaloneEmptyPasswordSubstack(const PamStackEntry& entry,
                                          const std::filesystem::path& slotPath,
                                          std::string& error) {
    const auto& rule = entry.rule;
    if (compact(rule.control) != "substack" ||
        rule.includeTarget != "fic-empty-password")
        return fail(error, "unexpected substack in the MFA authentication stack: " +
                           rule.includeTarget);
    if (entry.substack.empty())
        return fail(error, "empty standalone empty-password substack");
    for (const auto& child : entry.substack) {
        if (child.isSubstack() || child.rule.source != slotPath)
            return fail(error,
                        "standalone empty-password substack has an unexpected source or nesting");
    }
    if (entry.substack.size() == 1) {
        const auto& only = entry.substack.front().rule;
        return (only.module == "pam_deny.so" && compact(only.control) == "optional" &&
                only.arguments.empty()) ||
               fail(error,
                    "standalone empty-password substack is neither neutral nor the admitted guard");
    }
    const std::vector<ExpectedRule> guard{
        {localUser, guardLocalUserControl, {}},
        {"pam_unix.so", guardUnixControl, {"use_first_pass"}},
        {"pam_deny.so", "optional", {}},
    };
    if (entry.substack.size() != guard.size())
        return fail(error, "standalone empty-password substack is not the admitted guard");
    for (std::size_t i = 0; i < guard.size(); ++i) {
        if (!matchesRule(entry.substack[i].rule, guard[i]))
            return fail(error,
                        "standalone empty-password substack body differs from the admitted guard");
    }
    return true;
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
        {"kde", PamSystemMfaInput::SingleInput},
        {"xfce4-screensaver", PamSystemMfaInput::Interactive},
        {"sddm", PamSystemMfaInput::SingleInput},
        {"xrdp-sesman", PamSystemMfaInput::SingleInput},
        {"tigervnc", PamSystemMfaInput::SingleInput},
        {"vnc", PamSystemMfaInput::SingleInput},
        {"sudo", PamSystemMfaInput::Interactive},
        {"su", PamSystemMfaInput::Interactive},
        {"su-l", PamSystemMfaInput::Interactive},
        {"polkit-1", PamSystemMfaInput::Interactive},
        // chfn/chsh/cups/ppp inherit the protected common-auth stack, but
        // their service-specific pre-common-auth gates (pam_shells, pam_rootok
        // or a local server ACCOUNT stack) are outside the proven MFA guarantee;
        // they are intentionally not part of the verified route catalog.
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
            std::string(factorLocalUserControl) + " pam_localuser.so",
            std::string(beforeGuardControl) + " pam_succeed_if.so user !~ */* quiet",
            std::string(unlockControl) + " " + unlock::module + " forward_pass",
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
            std::string(factorLocalUserControl) + " pam_localuser.so",
            std::string(beforeGuardControl) + " pam_succeed_if.so user !~ */* quiet",
            std::string(unlockControl) + " " + unlock::module,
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

bool proveSystemMfaAuthGraph(const PamEffectiveStack &stack, const std::string &service,
                             const fic::platform::PamPlatformConfig &platform,
                             const std::filesystem::path &primarySource, bool hasSssdPasswordRoute,
                             std::string &error,
                             std::optional<fic::platform::PamFaillockStrategy> faillock,
                             bool unlockPasswordOnly) {
    error.clear();
    if (stack.group != PamManagementGroup::Auth)
        return fail(error, "system MFA proof requires an authentication stack");
    FaillockRuleCounts faillockCounts;
    countFaillockRules(stack.entries, false, faillockCounts);
    // A second executable authfail instance would account one failure twice,
    // even when both instances originate from the same included file.
    if (faillockCounts.authfail > 1)
        return fail(error, "duplicated pam_faillock authfail accounting rule");
    if (faillockCounts.nested)
        return fail(error,
                    "pam_faillock authfail/preauth/authsucc accounting rule nested in a "
                    "substack is not admitted");
    if (faillockCounts.preauth > 1 || faillockCounts.authsucc > 1)
        return fail(error, "ambiguous pam_faillock preauth/authsucc topology");
    const std::string& selector = systemMfaServiceSelector();
    const std::string secret = std::string("secret=") + systemMfaTotpSecret;

    const std::vector<ExpectedRule> before = mfaBeforeBlock();
    const std::vector<ExpectedRule> guard = mfaGuardBlock();
    const std::vector<ExpectedRule> after = mfaAfterBlock();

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

    const std::filesystem::path emptyPasswordSlot =
        primarySource.parent_path() / "fic-empty-password";
    std::size_t unixPrimary = std::string::npos;
    std::size_t sssPrimary = std::string::npos;
    std::size_t googleRules = 0, unlockRules = 0;
    std::size_t substacks = 0;
    for (std::size_t index = 0; index < stack.entries.size(); ++index) {
        const auto& entry = stack.entries[index];
        if (entry.isSubstack()) {
            if (++substacks > 1 || index < afterAt + after.size())
                return fail(error,
                            "duplicated or misplaced standalone empty-password substack");
            if (!proveStandaloneEmptyPasswordSubstack(entry, emptyPasswordSlot, error))
                return false;
            continue;
        }
        if (entry.rule.includeKind != PamIncludeKind::None)
            return fail(error, "unexpanded include in the effective MFA authentication stack");
        const auto& rule = entry.rule;
        if (compact(rule.control).find("done") != std::string::npos)
            return fail(error, "success=done/default=done is outside the MFA contract");
        if (rule.module == google) ++googleRules;
        if (rule.module == unlock::module) ++unlockRules;
        if (rule.module == "pam_unix.so" && rule.source == primarySource &&
            unixPrimary == std::string::npos &&
            compact(rule.control).find("default=ignore") != std::string::npos)
            unixPrimary = index;
        if (rule.module == "pam_sss.so" && rule.source == primarySource) {
            if (sssPrimary != std::string::npos)
                return fail(error, "duplicated SSSD primary");
            const auto control = compact(rule.control);
            if (control.find("success=") == std::string::npos ||
                control.find("auth_err=ignore") == std::string::npos ||
                control.find("user_unknown=ignore") == std::string::npos ||
                control.find("default=die") == std::string::npos ||
                control.find("default=ignore") != std::string::npos)
                return fail(error,
                            "SSSD primary does not use the FIC fail-fast provider-error control");
            sssPrimary = index;
        }
    }
    if (googleRules != 2)
        return fail(error, "system MFA requires exactly two Google TOTP rules");
    if (unlockRules != 2)
        return fail(error, "system MFA requires exactly two exclusive unlock TOTP gates");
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
    if (hasSssdPasswordRoute &&
        (unixPrimary >= sssPrimary ||
         std::find(unixRule.arguments.begin(), unixRule.arguments.end(), "try_first_pass") ==
             unixRule.arguments.end() ||
         std::find(unixRule.arguments.begin(), unixRule.arguments.end(), "use_first_pass") !=
             unixRule.arguments.end()))
        return fail(error, "SSSD requires an earlier Unix primary that can obtain a token");
    if (!proveSuccessLanding(stack.entries, unixPrimary, unixRule, "Unix primary", error))
        return false;
    if (sssPrimary != std::string::npos &&
        !proveSuccessLanding(stack.entries, sssPrimary, stack.entries[sssPrimary].rule,
                             "SSSD primary", error))
        return false;

    std::optional<fic::platform::PamFaillockStrategy> strategy = faillock;
    if (!strategy && hasFaillockModule(stack.entries)) {
        std::string detection;
        strategy = detectPamFaillockStrategy(stack, detection);
        if (!strategy)
            return fail(error, "unsupported pam_faillock topology: " + detection);
    }
    if (strategy) {
        if (unlock::controlsService(service) &&
            *strategy == fic::platform::PamFaillockStrategy::Authsucc)
            return fail(error, "unlock MFA requires preauth faillock, not authsucc");
        if (*strategy == fic::platform::PamFaillockStrategy::Authsucc) {
            if (faillockCounts.authsucc != 1 || faillockCounts.authfail != 1 ||
                faillockCounts.preauth != 0)
                return fail(error,
                            "Authsucc topology requires exactly one authsucc and one "
                            "authfail rule and no preauth rule");
        } else if (faillockCounts.preauth != 1 || faillockCounts.authfail != 1 ||
                   faillockCounts.authsucc != 0) {
            return fail(error,
                        "preauth topology requires exactly one preauth and one authfail "
                        "rule and no authsucc rule");
        }
    }
    return proveSystemMfaAuthenticationPaths(
        stack, platform, primarySource, selector, systemMfaSingleInputService(service),
        hasSssdPasswordRoute, error, strategy, unlockPasswordOnly);
}

bool projectWithoutSystemMfa(PamEffectiveStack& stack,
                            const fic::platform::PamPlatformConfig& platform,
                            const fs::path& primarySource, std::string& error) {
    const bool hasSssd = std::any_of(stack.entries.begin(), stack.entries.end(),
        [](const auto& entry) { return entry.rule.module == "pam_sss.so"; });
    if (!proveSystemMfaAuthGraph(stack, stack.service, platform, primarySource, hasSssd, error))
        return false;

    // Keep every rule position so this proof does not reinterpret PAM jumps.
    // These are the exact blocks whose controls and arguments were just proven.
    for (const auto& block : {mfaBeforeBlock(), mfaGuardBlock(), mfaAfterBlock()}) {
        std::size_t matches = 0;
        const auto first = findBlock(stack.entries, block, 0, matches);
        if (matches != 1) return fail(error, "ambiguous System MFA block in standalone proof");
        for (std::size_t i = first; i < first + block.size(); ++i) {
            auto& rule = stack.entries[i].rule;
            if (rule.source != primarySource)
                return fail(error, "System MFA block outside common-auth");
            rule.control = "[default=ignore]";
            rule.module = "pam_permit.so";
            rule.arguments.clear();
        }
    }
    return true;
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

bool readSelectionCounts(const fs::path& stateDirectory,
                         std::map<std::string, unsigned>& counts,
                         std::string& error) {
    counts.clear();
    const auto content =
        readTrustedPamFile(stateDirectory / "auth", 0, 64 * 1024, error);
    if (content.status != SecureStateReadStatus::Proven) {
        if (error.empty()) error = "pam-auth-update auth selection is untrusted";
        return false;
    }
    std::istringstream lines(content.content);
    std::string line;
    while (std::getline(lines, line)) {
        const std::string prefix = "Module: ";
        if (line.compare(0, prefix.size(), prefix) == 0) ++counts[line.substr(prefix.size())];
    }
    return true;
}

bool proveSelection(const fs::path& state, const std::vector<std::string>& profiles,
                    std::string& error) {
    std::map<std::string, unsigned> counts;
    if (!readSelectionCounts(state.parent_path(), counts, error)) return false;
    for (const auto& profile : profiles)
        if (counts[profile] != 1)
            return fail(error, "MFA profile is not selected exactly once: " + profile);
    return true;
}

// Single contract shared by the active verifier, the absence verifier and the
// inspection: stock selection, derivative selection and the effective
// pam_sss.so control must agree. Any other combination is a conflict.
enum class SssdRoute { None, Stock, Derivative, Conflict };

struct SssdRouteInspection {
    SssdRoute route = SssdRoute::Conflict;
    unsigned stockSelected = 0;
    unsigned derivativeSelected = 0;
    unsigned effectiveRules = 0;
    unsigned failFastRules = 0;
    unsigned stockControlRules = 0;
    std::string detail;
};

// Exact Debian 13 stock contract from /usr/share/pam-configs/sss:
//   [success=end default=ignore] pam_sss.so use_first_pass
// pam-auth-update resolves `end` to the numeric jump that skips the rest of
// the primary block and lands on the priming pam_permit. Whole-control
// semantics are checked: [success=ignore default=ignore] silently ignores a
// successful SSSD authentication and must never be classified as Stock.
bool parseSssdSuccessJump(const std::string& control, bool& endJump,
                          unsigned& jump, bool derivative) {
    std::string value = control;
    const auto first = value.find_first_not_of(" \t");
    const auto last = value.find_last_not_of(" \t");
    if (first == std::string::npos || value[first] != '[' || value[last] != ']')
        return false;
    value = value.substr(first + 1, last - first - 1);
    std::istringstream actions(value);
    bool success = false;
    bool defaultAction = false;
    bool authErrIgnore = false;
    bool userUnknownIgnore = false;
    for (std::string action; actions >> action;) {
        const auto equals = action.find('=');
        if (equals == std::string::npos) return false;
        const std::string key = action.substr(0, equals);
        const std::string argument = action.substr(equals + 1);
        if (key == "success") {
            if (success) return false;
            success = true;
            if (argument == "end") {
                // Profile-level representation only. An effective
                // /etc/pam.d/common-auth must carry the resolved numeric jump;
                // isAdmittedSssdRule() rejects this form there.
                endJump = true;
                continue;
            }
            if (argument.empty()) return false;
            unsigned long long value = 0;
            for (const char c : argument) {
                if (std::isdigit(static_cast<unsigned char>(c)) == 0) return false;
                value = value * 10 + static_cast<unsigned>(c - '0');
                // A jump beyond the stack is invalid anyway; cap the
                // accumulation so malformed input cannot overflow.
                if (value > 1000000ULL) return false;
            }
            // Linux-PAM resolves success=0 to ignore, never to a jump.
            if (value == 0) return false;
            jump = static_cast<unsigned>(value);
        } else if (key == "default") {
            if (defaultAction || argument != (derivative ? "die" : "ignore"))
                return false;
            defaultAction = true;
        } else if (derivative && key == "auth_err") {
            if (authErrIgnore || argument != "ignore") return false;
            authErrIgnore = true;
        } else if (derivative && key == "user_unknown") {
            if (userUnknownIgnore || argument != "ignore") return false;
            userUnknownIgnore = true;
        } else {
            return false;
        }
    }
    return success && defaultAction &&
           (!derivative || (authErrIgnore && userUnknownIgnore));
}

bool isAdmittedSssdRule(const PamRule& rule, std::size_t index,
                     const std::vector<PamStackEntry>& entries, bool derivative = false) {
    if (rule.includeKind != PamIncludeKind::None ||
        rule.module != "pam_sss.so" || rule.arguments.size() != 1 ||
        rule.arguments.front() != "use_first_pass")
        return false;
    bool endJump = false;
    unsigned jump = 0;
    if (!parseSssdSuccessJump(rule.control, endJump, jump, derivative)) return false;
    // Effective common-auth must carry the numeric jump emitted by
    // pam-auth-update; `end` is only the profile-level representation.
    if (endJump) return false;
    const std::size_t target = index + 1 + jump;
    if (target >= entries.size() || entries[target].isSubstack() ||
        entries[target].rule.includeKind != PamIncludeKind::None ||
        !entries[target].rule.arguments.empty() ||
        entries[target].rule.module != "pam_permit.so" ||
        compact(entries[target].rule.control) != "required")
        return false;
    // Failure path: pam_sss.so default=ignore continues the stack, so a real
    // fail-closed barrier must run before the permitting pam_permit. The
    // Debian 13 stock barrier is exactly `requisite pam_deny.so`; optional/
    // required deny and any unknown module are not admitted.
    unsigned barriers = 0;
    for (std::size_t skipped = index + 1; skipped < target; ++skipped) {
        if (entries[skipped].isSubstack()) return false;
        const auto& skippedRule = entries[skipped].rule;
        if (skippedRule.includeKind != PamIncludeKind::None) {
            // Only the canonical accounting slot may precede the deny.
            // Its body is independently proven by the owned-slot verifier.
            if (skipped != index + 1 || target != index + 3 ||
                skippedRule.includeKind != PamIncludeKind::Include ||
                skippedRule.includeTarget != "fic-faillock-authfail" ||
                compact(skippedRule.control) != "include" ||
                !skippedRule.arguments.empty())
                return false;
            continue;
        }
        if (skippedRule.module == "pam_deny.so" &&
            compact(skippedRule.control) == "requisite" &&
            skippedRule.arguments.empty()) {
            ++barriers;
            continue;
        }
        return false;
    }
    return barriers == 1;
}

SssdRouteInspection inspectSssdRoute(const std::map<std::string, unsigned>& selection,
                                     const std::vector<PamStackEntry>& entries) {
    SssdRouteInspection result;
    result.stockSelected = selection.count("sss") ? selection.at("sss") : 0;
    result.derivativeSelected =
        selection.count(systemMfaSssdProfile) ? selection.at(systemMfaSssdProfile) : 0;
    for (std::size_t index = 0; index < entries.size(); ++index) {
        const auto& entry = entries[index];
        if (entry.isSubstack()) {
            for (const auto& child : entry.substack) {
                if (child.rule.module != "pam_sss.so") continue;
                ++result.effectiveRules;
                const auto control = compact(child.rule.control);
                if (control.find("auth_err=ignore") != std::string::npos &&
                    control.find("user_unknown=ignore") != std::string::npos &&
                    control.find("default=die") != std::string::npos)
                    ++result.failFastRules;
            }
            continue;
        }
        if (entry.rule.module != "pam_sss.so") continue;
        ++result.effectiveRules;
        const auto control = compact(entry.rule.control);
        if (control.find("auth_err=ignore") != std::string::npos &&
            control.find("user_unknown=ignore") != std::string::npos &&
            control.find("default=die") != std::string::npos) {
            if (isAdmittedSssdRule(entry.rule, index, entries, true))
                ++result.failFastRules;
        } else if (isAdmittedSssdRule(entry.rule, index, entries)) {
            ++result.stockControlRules;
        }
    }
    if (result.stockSelected > 1 || result.derivativeSelected > 1) {
        result.detail = "duplicated SSSD profile selection";
        return result;
    }
    if (result.stockSelected != 0 && result.derivativeSelected != 0) {
        result.detail = "stock and FIC derivative SSSD profiles are both selected";
        return result;
    }
    if (result.stockSelected == 0 && result.derivativeSelected == 0) {
        if (result.effectiveRules != 0) {
            result.detail = "pam_sss.so is effective without a selected SSSD profile";
            return result;
        }
        result.route = SssdRoute::None;
        return result;
    }
    if (result.effectiveRules != 1) {
        result.detail = "the effective SSSD provider is not exactly one pam_sss.so rule";
        return result;
    }
    if (result.stockSelected == 1) {
        if (result.failFastRules != 0 || result.stockControlRules != 1) {
            result.detail = "stock SSSD selection does not carry the stock pam_sss.so control";
            return result;
        }
        result.route = SssdRoute::Stock;
        return result;
    }
    if (result.failFastRules != 1 || result.stockControlRules != 0) {
        result.detail = "FIC derivative selection does not carry the fail-fast control";
        return result;
    }
    result.route = SssdRoute::Derivative;
    return result;
}

} // namespace

PamSystemMfaSssdRouteInspection inspectSssdRouteContract(
    const std::map<std::string, unsigned>& selection,
    const std::vector<PamStackEntry>& entries) {
    const SssdRouteInspection internal = inspectSssdRoute(selection, entries);
    PamSystemMfaSssdRouteInspection result;
    switch (internal.route) {
    case SssdRoute::None: result.route = PamSystemMfaSssdRouteKind::None; break;
    case SssdRoute::Stock: result.route = PamSystemMfaSssdRouteKind::Stock; break;
    case SssdRoute::Derivative:
        result.route = PamSystemMfaSssdRouteKind::Derivative; break;
    case SssdRoute::Conflict:
        result.route = PamSystemMfaSssdRouteKind::Conflict; break;
    }
    result.detail = internal.detail;
    return result;
}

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

bool verifySystemMfaUnlockResources(const fic::platform::PlatformProfile& platform,
                                    std::string& error) {
    for (const auto *module : {unlock::module, unlockEnvelopeStageModule, systemMfaGoogleModule}) {
        bool found = false;
        for (const auto& directory : platform.pam.moduleDirectories) {
            std::error_code ec;
            const auto real = fs::canonical(directory, ec);
            if (ec) continue;
            const auto path = real / module;
            if (!fs::exists(path, ec) && !ec) continue;
            if (!unlock::trustedObject(path, 0, error)) return false;
            found = true;
            break;
        }
        if (!found) return fail(error, std::string("missing or untrusted MFA module: ") + module);
    }
    PamConfiguration configuration(platform.pam);
    if (configuration.serviceExists("kde") || configuration.serviceExists("xfce4-screensaver"))
        return unlock::proveHelper(error);
    return true;
}

namespace {
// The same admitted original/private projection is used by both full MFA
// verification and existing lockout capability revalidation. A generic probe
// must not mistake the mandatory outer proxy for a missing Primary.
} // namespace

bool projectVerifiedUnlockService(
    const fic::platform::PamPlatformConfig &platform, PamConfiguration &configuration,
    const std::string &service, std::string &error,
    std::optional<std::uint64_t> releasingUnlockOwner) {
    const auto candidate=std::find_if(unlockEnvelopeRoutes().begin(),unlockEnvelopeRoutes().end(),
        [&](const auto& route){return route.service==service;});
    if(candidate==unlockEnvelopeRoutes().end())return true;
    if (platform.configDirectories.empty())
        return fail(error, "missing PAM configuration directory");
    const auto directory = platform.configDirectories.front();
    auto routePaths = MfaAuthGraphPaths::production();
    routePaths.pamServices = directory;
    routePaths.vendorPamServices = platform.configDirectories.size() > 1
                                       ? std::filesystem::path(platform.configDirectories[1])
                                       : std::filesystem::path{};
    bool fromVendor = false;
    const auto body = readMfaUnlockService(routePaths, service, fromVendor, error);
    if (body.status != SecureStateReadStatus::Proven)
        return false;
    const auto& route = *candidate;
    std::uint64_t owner = 0;
    std::string original;
    if (!inspectOwnedUnlockOuterEnvelope(route, body.content, directory, owner, original, error))
        return false;
    if (owner) {
        auto paths = routePaths;
        if (releasingUnlockOwner) {
            if (owner != *releasingUnlockOwner ||
                !preflightUnlockEnvelopeRelease(owner, paths, error))
                return false;
        } else {
            const auto proof =
                verifyUnlockOuterEnvelope(route, original, body.content, paths, directory);
            if (!proof.ok)
                return fail(error, proof.detail);
        }
        if (!configuration.projectService(service, original, error))
            return false;
    }
    return true;
}
bool verifySystemMfaAccountLockout(
    const PamEffectiveStack& account, const fic::platform::PamPlatformConfig& platform,
    std::optional<fic::platform::PamFaillockStrategy> strategy, std::string& error) {
    unsigned total = 0;
    unsigned canonical = 0;
    const auto count = [&](const auto& visit, const std::vector<PamStackEntry>& entries) -> void {
        for (const auto& entry : entries) {
            if (entry.isSubstack()) {
                visit(visit, entry.substack);
            } else if (fs::path(entry.rule.module).filename() == "pam_faillock.so") {
                ++total;
                if (entry.rule.module == "pam_faillock.so" &&
                    entry.rule.control == "required" &&
                    entry.rule.arguments == std::vector<std::string>{"local_users_only"})
                    ++canonical;
            }
        }
    };
    count(count, account.entries);
    if (!strategy || *strategy == fic::platform::PamFaillockStrategy::Authsucc) {
        if (total != 0)
            return fail(error, "neutral/Authsucc account topology must not carry pam_faillock");
        return true;
    }
    if (total != 1 || canonical != 1)
        return fail(error, "preauth account topology requires exactly one canonical pam_faillock");
    return proveAccountLockoutReachability(account, platform, error);
}

bool verifyDebian13SystemMfa(const fic::platform::PlatformProfile& platform,
                             const std::string& profileDirectory,
                             std::string& error) {
    return verifyDebian13SystemMfa(platform, profileDirectory, "/var/lib/pam", error);
}

bool verifyDebian13SystemMfa(const fic::platform::PlatformProfile &platform,
                             const std::string &profileDirectory, const std::string &stateDirectory,
                             std::string &error,
                             std::optional<std::uint64_t> releasingUnlockOwner) {
    error.clear();
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty())
        return fail(error, "system MFA is only admitted on Debian 13");
    if (!verifySystemMfaPackageProfiles(profileDirectory, error)) return false;
    if (!verifySystemMfaUnlockResources(platform, error)) return false;
    std::map<std::string, unsigned> selection;
    if (!readSelectionCounts(stateDirectory, selection, error)) return false;
    for (const auto* profile : {systemMfaBeforeProfile, systemMfaGuardProfile,
                                systemMfaAfterProfile}) {
        if (selection[profile] != 1)
            return fail(error, std::string("MFA profile is not selected exactly once: ") +
                               profile);
    }

    const fs::path directory = platform.pam.configDirectories.front();
    const fs::path commonAuth = directory / "common-auth";
    const auto common = readTrustedPamFile(commonAuth, 0, 1024 * 1024, error);
    if (common.status != SecureStateReadStatus::Proven)
        return fail(error, "common-auth is absent or untrusted");
    std::vector<PamRule> commonRules;
    if (!PamConfiguration::parseRulesContent(commonAuth, common.content, commonRules, error))
        return false;
    const auto route = inspectSssdRoute(selection, [&] {
        std::vector<PamStackEntry> entries;
        entries.reserve(commonRules.size());
        for (const auto& rule : commonRules) entries.push_back({rule, {}});
        return entries;
    }());
    if (route.route == SssdRoute::Conflict)
        return fail(error, "SSSD topology conflict: " + route.detail);
    if (route.route == SssdRoute::Stock)
        return fail(error,
                    "SSSD route must use the FIC fail-fast derivative while system MFA "
                    "is active");
    const bool hasSssd = route.route == SssdRoute::Derivative;
    if (hasSssd &&
        !verifySystemMfaSssdProfile(profileDirectory, stateDirectory, true, error))
        return false;
    if (!proveDebian13MfaPrerequisites(platform, hasSssd, error)) return false;

    PamConfiguration configuration(platform.pam);
    std::vector<std::string> services{"common-auth"};
    for (const auto& route : systemMfaRoutes())
        if (configuration.serviceExists(route.service)) services.push_back(route.service);
    for (const auto& service : services) {
        if (!projectVerifiedUnlockService(platform.pam, configuration, service, error,
                                          releasingUnlockOwner))
            return false;
        PamEffectiveStack stack;
        if (!configuration.buildEffectiveStack(service, PamManagementGroup::Auth, stack, error))
            return false;
        if (!proveSystemMfaAuthGraph(stack, service, platform.pam, commonAuth, hasSssd, error))
            return fail(error, "system MFA verification failed for " + service + ": " + error);
        if (service == "common-auth") continue;
        std::optional<fic::platform::PamFaillockStrategy> strategy;
        if (hasFaillockModule(stack.entries)) {
            strategy = detectPamFaillockStrategy(stack, error);
            if (!strategy)
                return fail(error,
                            "unsupported pam_faillock topology for " + service + ": " + error);
        }
        // KDE never calls account; XFCE ignores its verdict. Their lockout
        // protection is the proven preauth auth graph above, with no promise
        // that an ignored/missing account phase resets the tally.
        if (unlock::controlsService(service)) continue;
        PamEffectiveStack account;
        if (!configuration.buildEffectiveStack(service, PamManagementGroup::Account, account,
                                               error))
            return false;
        if (!verifySystemMfaAccountLockout(account, platform.pam, strategy, error))
            return fail(error, "account lockout proof failed for " + service + ": " + error);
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

PamSystemMfaInspection inspectSystemMfa(const fic::platform::PlatformProfile& platform,
                                        const std::string& profileDirectory,
                                        const std::string& stateDirectory) {
    PamSystemMfaInspection result;
    result.state = PamSystemMfaState::Unprovable;
    if (platform.id != "debian-13" || platform.pam.configDirectories.empty()) {
        result.detail = "system MFA is only defined on Debian 13";
        return result;
    }
    std::map<std::string, unsigned> selection;
    std::string error;
    if (!readSelectionCounts(stateDirectory, selection, error)) {
        result.detail = "selection state: " + error;
        return result;
    }

    const fs::path commonAuth =
        platform.pam.configDirectories.front() / "common-auth";
    const auto common = readTrustedPamFile(commonAuth, 0, 1024 * 1024, error);
    if (common.status != SecureStateReadStatus::Proven) {
        result.detail = "common-auth: " + error;
        return result;
    }
    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(commonAuth, common.content, rules, error)) {
        result.detail = "common-auth parse: " + error;
        return result;
    }
    std::vector<PamStackEntry> entries;
    entries.reserve(rules.size());
    for (auto& rule : rules) entries.push_back({std::move(rule), {}});

    const auto sssdRoute = inspectSssdRoute(selection, entries);
    result.sssdDerivative = sssdRoute.route == SssdRoute::Derivative;
    result.stockSss = sssdRoute.stockSelected;
    result.mfaSelectionCount = selection[systemMfaBeforeProfile] +
                               selection[systemMfaGuardProfile] +
                               selection[systemMfaAfterProfile];
    const bool anySelected = result.mfaSelectionCount != 0 || result.sssdDerivative;
    if (sssdRoute.route == SssdRoute::Conflict) {
        result.state = PamSystemMfaState::Partial;
        result.detail = "SSSD topology conflict: " + sssdRoute.detail;
        return result;
    }

    std::size_t before = 0, guard = 0, after = 0, otp = 0, failFast = 0;
    findBlock(entries, mfaBeforeBlock(), 0, before);
    findBlock(entries, mfaGuardBlock(), 0, guard);
    findBlock(entries, mfaAfterBlock(), 0, after);
    bool hasSssdRule = sssdRoute.effectiveRules != 0;
    for (const auto& entry : entries) {
        const auto& rule = entry.rule;
        if (rule.module == "pam_sss.so") hasSssdRule = true;
        if (rule.module == "pam_google_authenticator.so" &&
            std::find(rule.arguments.begin(), rule.arguments.end(),
                      "secret=" + std::string(systemMfaTotpSecret)) != rule.arguments.end())
            ++otp;
        if (rule.module == "pam_sss.so") {
            const auto control = compact(rule.control);
            if (control.find("auth_err=ignore") != std::string::npos &&
                control.find("user_unknown=ignore") != std::string::npos &&
                control.find("default=die") != std::string::npos)
                ++failFast;
        }
    }
    const bool physical = before + guard + after + otp + failFast != 0;
    if (!physical && !anySelected) {
        result.state = PamSystemMfaState::Absent;
        result.detail = "no system MFA resource is selected or present in common-auth";
        return result;
    }
    const bool selectionCoherent =
        hasSssdRule ? (sssdRoute.route == SssdRoute::Derivative)
                    : (sssdRoute.route == SssdRoute::None);
    if (before == 1 && guard == 1 && after == 1 && otp == 2 && selectionCoherent &&
        selection[systemMfaBeforeProfile] == 1 &&
        selection[systemMfaGuardProfile] == 1 &&
        selection[systemMfaAfterProfile] == 1) {
        std::string verifyError;
        if (verifyDebian13SystemMfa(platform, profileDirectory, stateDirectory, verifyError)) {
            result.state = PamSystemMfaState::Present;
            result.detail = "complete admitted system MFA topology";
        } else {
            result.state = PamSystemMfaState::Partial;
            result.detail = verifyError;
        }
        return result;
    }
    result.state = PamSystemMfaState::Partial;
    result.detail = "incomplete MFA state: selected(before=" +
        std::to_string(selection[systemMfaBeforeProfile]) + ",guard=" +
        std::to_string(selection[systemMfaGuardProfile]) + ",after=" +
        std::to_string(selection[systemMfaAfterProfile]) + ",derivative=" +
        std::to_string(selection[systemMfaSssdProfile]) + ") physical(before=" +
        std::to_string(before) + ",guard=" + std::to_string(guard) + ",after=" +
        std::to_string(after) + ",otp=" + std::to_string(otp) + ",failfast=" +
        std::to_string(failFast) + ")";
    return result;
}

bool verifyDebian13SystemMfaAbsent(const fic::platform::PlatformProfile& platform,
                                   const std::string& profileDirectory,
                                   const std::string& stateDirectory,
                                   std::string& error) {
    error.clear();
    if (!verifySystemMfaPackageProfiles(profileDirectory, error)) return false;
    const auto inspection = inspectSystemMfa(platform, profileDirectory, stateDirectory);
    if (inspection.state != PamSystemMfaState::Absent)
        return fail(error, (inspection.state == PamSystemMfaState::Unprovable
                                ? "system MFA absence is unprovable: "
                                : "system MFA resources remain: ") +
                               inspection.detail);

    // Absence of MFA must not hide a broken SSSD route: verify the shared
    // stock/derivative/effective contract as well.
    std::map<std::string, unsigned> selection;
    if (!readSelectionCounts(stateDirectory, selection, error)) return false;
    const fs::path commonAuth = platform.pam.configDirectories.front() / "common-auth";
    const auto common = readTrustedPamFile(commonAuth, 0, 1024 * 1024, error);
    if (common.status != SecureStateReadStatus::Proven)
        return fail(error, "common-auth is absent or untrusted");
    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(commonAuth, common.content, rules, error))
        return false;
    std::vector<PamStackEntry> entries;
    entries.reserve(rules.size());
    for (auto& rule : rules) entries.push_back({std::move(rule), {}});
    const auto route = inspectSssdRoute(selection, entries);
    if (route.route == SssdRoute::Conflict)
        return fail(error, "SSSD topology conflict after release: " + route.detail);
    if (route.route == SssdRoute::Derivative)
        return fail(error, "FIC SSSD derivative remains selected after release");
    if (route.route == SssdRoute::None) {
        const auto stock = readTrustedPamFile(fs::path(profileDirectory) / "sss", 0644,
                                              16 * 1024, error);
        // A system without libpam-sss has no stock profile to restore.
        // Never excuse a missing or untrusted selected provider.
        if (stock.status == SecureStateReadStatus::Missing) {
            error.clear();
            return true;
        }
    }
    if (!verifySystemMfaSssdProfile(profileDirectory, stateDirectory, false, error))
        return false;
    return true;
}

bool verifySystemMfaReleased(const fic::platform::PlatformProfile& platform,
                             const std::string& profileDirectory,
                             const std::string& stateDirectory,
                             const std::vector<std::string>& journalDomain,
                             std::string& error) {
    if (!verifyDebian13SystemMfaAbsent(platform, profileDirectory, stateDirectory, error))
        return false;
    const bool derivativeDomain =
        std::find(journalDomain.begin(), journalDomain.end(), systemMfaSssdProfile) !=
        journalDomain.end();
    if (!derivativeDomain) return true;

    // The activation domain owned the FIC derivative, so a release is only
    // proven when the stock provider is selected and effective again.
    std::map<std::string, unsigned> selection;
    if (!readSelectionCounts(stateDirectory, selection, error)) return false;
    const fs::path commonAuth = platform.pam.configDirectories.front() / "common-auth";
    const auto common = readTrustedPamFile(commonAuth, 0, 1024 * 1024, error);
    if (common.status != SecureStateReadStatus::Proven)
        return fail(error, "common-auth is absent or untrusted");
    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(commonAuth, common.content, rules, error))
        return false;
    std::vector<PamStackEntry> entries;
    entries.reserve(rules.size());
    for (auto& rule : rules) entries.push_back({std::move(rule), {}});
    const auto route = inspectSssdRoute(selection, entries);
    if (route.route != SssdRoute::Stock)
        return fail(error, "stock SSSD profile is not restored after release: " +
                               route.detail);
    return true;
}

bool verifySystemMfaLockoutScope(const fic::platform::PlatformProfile& platform,
    const std::vector<std::string>& scope,std::string& error) {
    const auto active=inspectSystemMfa(platform,"/usr/share/pam-configs","/var/lib/pam");
    if (active.state!=PamSystemMfaState::Present) return fail(error,active.detail);
    PamConfiguration configuration(platform.pam);
    const auto primary=platform.pam.configDirectories.front()/"common-auth";
    for (const auto& service:scope) {
        if (!projectVerifiedUnlockService(platform.pam, configuration, service, error))
            return false;
        PamEffectiveStack auth,account;
        if (!configuration.buildEffectiveStack(service,PamManagementGroup::Auth,auth,error) ||
            !proveSystemMfaAuthGraph(auth,service,platform.pam,primary,active.sssdDerivative,error)) return false;
        const auto strategy=detectPamFaillockStrategy(auth,error);
        if (!strategy) return fail(error,"lockout strategy is unproven for "+service+": "+error);
        if (!configuration.buildEffectiveStack(service,PamManagementGroup::Account,account,error)) return false;
        if (!verifySystemMfaAccountLockout(account, platform.pam, strategy, error))
            return fail(error, "account lockout proof failed for " + service + ": " + error);
    }
    return true;
}

} // namespace fic::identity::pam

