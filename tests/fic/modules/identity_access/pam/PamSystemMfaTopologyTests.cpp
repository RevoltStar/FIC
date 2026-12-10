#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "platform/PlatformProfile.h"
#include "pam-modules/UnlockTotp.h"
#include "modules/identity_access/pam/PamMfaCredential.h"

#include <algorithm>
#include <iostream>
#include <locale>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace pam = fic::identity::pam;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

fic::platform::PamPlatformConfig testPlatform() {
    fic::platform::PamPlatformConfig platform;
    platform.configDirectories = {"/etc/pam.d"};
    platform.moduleDirectories = {"/lib/security"};
    return platform;
}

const char* beforeLine =
    "[success=ignore auth_err=4 default=die] pam_succeed_if.so service in "
    "kde:sddm:xrdp-sesman:tigervnc:vnc quiet";
const char* factorLocalLine =
    "[success=ignore perm_denied=3 default=die] pam_localuser.so";
const char* userGuardLine =
    "[success=ignore default=die] pam_succeed_if.so user !~ */* quiet";
const char* beforeBridgeLine = "[success=1 ignore=ignore default=die] pam_fic_unlock_totp.so forward_pass";
const char* beforeTotpLine =
    "[success=ignore default=die] pam_google_authenticator.so user=root "
    "secret=/etc/security/fic-mfa/totp-${USER} noskewadj forward_pass";
const char* guardLocalLine =
    "[success=ignore perm_denied=1 default=die] pam_localuser.so";
const char* guardUnixLine = "[success=ok default=die] pam_unix.so use_first_pass";
const char* afterSelectorLine =
    "[success=4 auth_err=ignore default=die] pam_succeed_if.so service in "
    "kde:sddm:xrdp-sesman:tigervnc:vnc quiet";
const char* unlockLine = "[success=1 ignore=ignore default=die] pam_fic_unlock_totp.so";
const char* afterTotpLine =
    "[success=ok default=die] pam_google_authenticator.so user=root "
    "secret=/etc/security/fic-mfa/totp-${USER} noskewadj";

std::string join(const std::vector<std::string>& lines) {
    std::string result;
    for (const auto& line : lines) result += "auth " + line + "\n";
    return result;
}

std::vector<std::string> canonicalLines() {
    return {
        beforeLine, factorLocalLine,
        userGuardLine,
        beforeBridgeLine,
        beforeTotpLine,
        "[success=1 default=ignore] pam_unix.so nullok try_first_pass",
        "requisite pam_deny.so",
        "required pam_permit.so",
        guardLocalLine,
        guardUnixLine,
        "optional pam_deny.so",
        afterSelectorLine, factorLocalLine,
        userGuardLine,
        unlockLine,
        afterTotpLine,
    };
}

pam::PamStackEntry emptyPasswordSubstack(bool active) {
    pam::PamStackEntry entry;
    entry.rule.source = "/etc/pam.d/common-auth";
    entry.rule.group = pam::PamManagementGroup::Auth;
    entry.rule.control = "substack";
    entry.rule.includeKind = pam::PamIncludeKind::Substack;
    entry.rule.includeTarget = "fic-empty-password";
    const std::string body = active
        ? std::string("auth ") + guardLocalLine + "\n" + "auth " + guardUnixLine +
              "\n" + "auth optional pam_deny.so\n"
        : "auth optional pam_deny.so\n";
    std::vector<pam::PamRule> children;
    std::string error;
    require(pam::PamConfiguration::parseRulesContent("/etc/pam.d/fic-empty-password", body,
                                                     children, error),
            error);
    for (auto& rule : children) entry.substack.push_back({std::move(rule), {}});
    return entry;
}

pam::PamEffectiveStack parseStack(const std::vector<std::string>& lines,
                                  bool neutralSubstack = false,
                                  bool activeSubstack = false) {
    pam::PamEffectiveStack stack;
    stack.service = "login";
    stack.group = pam::PamManagementGroup::Auth;
    std::vector<pam::PamRule> rules;
    std::string error;
    const std::filesystem::path source = "/etc/pam.d/common-auth";
    require(pam::PamConfiguration::parseRulesContent(source, join(lines), rules, error), error);
    for (auto& rule : rules) stack.entries.push_back({std::move(rule), {}});
    if (neutralSubstack || activeSubstack)
        stack.entries.push_back(emptyPasswordSubstack(activeSubstack));
    stack.sourceFiles.insert(source);
    return stack;
}

bool proves(const std::vector<std::string>& lines, const std::string& service,
            bool sssd = false, bool neutralSubstack = false, bool activeSubstack = false,
            std::optional<fic::platform::PamFaillockStrategy> faillock = std::nullopt) {
    std::string error;
    const auto stack = parseStack(lines, neutralSubstack, activeSubstack);
    const bool ok = pam::proveSystemMfaAuthGraph(
        stack, service, testPlatform(), "/etc/pam.d/common-auth", sssd, error, faillock);
    if (!ok) std::cerr << "unexpected proof failure: " << error << "\n";
    return ok;
}

bool rejects(const std::vector<std::string>& lines, const std::string& service,
             bool sssd = false, bool neutralSubstack = false, bool activeSubstack = false,
             std::optional<fic::platform::PamFaillockStrategy> faillock = std::nullopt) {
    std::string error;
    const auto stack = parseStack(lines, neutralSubstack, activeSubstack);
    return !pam::proveSystemMfaAuthGraph(
        stack, service, testPlatform(), "/etc/pam.d/common-auth", sssd, error, faillock);
}

bool rejectsWith(const std::vector<std::string>& lines, const std::string& service,
                 const std::string& needle, bool sssd = false,
                 bool neutralSubstack = false, bool activeSubstack = false,
                 std::optional<fic::platform::PamFaillockStrategy> faillock = std::nullopt) {
    std::string error;
    const auto stack = parseStack(lines, neutralSubstack, activeSubstack);
    const bool ok = pam::proveSystemMfaAuthGraph(
        stack, service, testPlatform(), "/etc/pam.d/common-auth", sssd, error, faillock);
    if (ok) return false;
    if (error.find(needle) == std::string::npos) {
        std::cerr << "rejection reason mismatch (expected '" << needle << "'): "
                  << error << "\n";
        return false;
    }
    return true;
}

bool rejectsStackWith(const pam::PamEffectiveStack& stack, const std::string& service,
                      const std::string& needle,
                      std::optional<fic::platform::PamFaillockStrategy> faillock = std::nullopt) {
    std::string error;
    const bool ok = pam::proveSystemMfaAuthGraph(
        stack, service, testPlatform(), "/etc/pam.d/common-auth", false, error, faillock);
    if (ok) return false;
    if (error.find(needle) == std::string::npos) {
        std::cerr << "rejection reason mismatch (expected '" << needle << "'): "
                  << error << "\n";
        return false;
    }
    return true;
}

} // namespace

namespace {

void testProfiles() {
    pam::PamSystemMfaProfileContent profiles;
    std::string error;
    require(pam::buildDebian13SystemMfaProfiles(profiles, error), error);
    require(profiles.before ==
                "Name: FIC mandatory MFA single-input gate\n"
                "Default: no\n"
                "Priority: 50000\n"
                "Auth-Type: Primary\n"
                "Auth:\n"
                "    [success=ignore auth_err=4 default=die] pam_succeed_if.so service in "
                "kde:sddm:xrdp-sesman:tigervnc:vnc quiet\n"
                "    [success=ignore perm_denied=3 default=die] pam_localuser.so\n"
                "    [success=ignore default=die] pam_succeed_if.so user !~ */* quiet\n"
                "    [success=1 ignore=ignore default=die] pam_fic_unlock_totp.so forward_pass\n"
                "    [success=ignore default=die] pam_google_authenticator.so user=root "
                "secret=/etc/security/fic-mfa/totp-${USER} noskewadj forward_pass\n",
            "before profile body drifted from the researched bytes");
    require(profiles.guard.find("Priority: -99998") != std::string::npos,
            "guard must sort before the interactive gate");
    require(profiles.guard.find("    [success=ok default=die] pam_unix.so use_first_pass\n") !=
                std::string::npos,
            "guard must reuse the exact fail-fast body");
    require(profiles.after.find("Priority: -99999") != std::string::npos,
            "interactive gate priority changed");
    require(profiles.after.find("    [success=ok default=die] pam_google_authenticator.so") !=
                std::string::npos,
            "interactive gate must require the OTP result");
    require(profiles.after.find("forward_pass") == std::string::npos,
            "interactive gate must not forward a password");
}

void testUnlockBridge() {
    namespace bridge = fic::identity::pam::unlock;
    require(bridge::controlsService("kde") && bridge::controlsService("xfce4-screensaver"),
            "both unprivileged lockers must share the bridge");
    require(!bridge::controlsService("gdm-password") && !bridge::controlsService("sddm") &&
            !bridge::controlsService("kde-fingerprint") && !bridge::controlsService("../kde"),
            "the bridge must have a fixed service scope");
    require(bridge::validOtp("012345") && bridge::validOtp("000000"), "six digit OTP syntax");
    for (const auto* invalid : {"", "12345", "1234567", "12345x", " 123456", "123456\n"})
        require(!bridge::validOtp(invalid), "malformed helper requests must fail");
    require(!bridge::callerName(0), "helper cannot choose an arbitrary root subject");
    const auto acceptsOptions = [&]<std::size_t Size>(const char* (&options)[Size]) {
        return bridge::validOptions(static_cast<int>(Size), options);
    };
    const char* forwarding[] = {"forward_pass"};
    const char* transaction[] = {"transaction"};
    const char* forwardingTransaction[] = {"transaction", "forward_pass"};
    require(bridge::validOptions(0, nullptr) && acceptsOptions(forwarding) &&
            acceptsOptions(transaction) && acceptsOptions(forwardingTransaction),
            "accept each supported bridge mode");
    const char* arbitrary[] = {"user=root"};
    const char* duplicate[] = {"forward_pass", "forward_pass"};
    const char* reversed[] = {"forward_pass", "transaction"};
    const char* extra[] = {"transaction", "forward_pass", "user=root"};
    require(!acceptsOptions(arbitrary) && !acceptsOptions(duplicate) &&
            !acceptsOptions(reversed) && !acceptsOptions(extra),
            "reject unsupported options, ordering and argument counts");
    const std::string seed(32, 'A');
    require(pam::validGoogleTotpCredential(seed + "\n\" TOTP_AUTH\n"), "existing TOTP-only format");
    for (const auto& invalid : {seed, seed + "\n", seed + "\n\" HOTP_COUNTER 0\n",
             seed + "\n\" TOTP_AUTH\n12345678\n", seed + "\n\" TOTP_AUTH\n\" GRACE_PERIOD 60\n"})
        require(!pam::validGoogleTotpCredential(invalid), "no malformed/HOTP/scratch/grace format");
    for (const auto* service : {"kde", "xfce4-screensaver", "gdm-password"}) {
        require(proves(canonicalLines(), service), std::string("interactive unlock graph: ") + service);
        require(pam::systemMfaSingleInputService(service) == bridge::singleInputService(service),
                "module input contract must match the route catalog");
    }
    auto missing = canonicalLines();
    missing.erase(std::find(missing.begin(), missing.end(), unlockLine));
    require(rejects(missing, "kde"), "an unlock graph without the bridge must not prove readiness");
    auto fallback = canonicalLines();
    *std::find(fallback.begin(), fallback.end(), unlockLine) =
        "[success=1 ignore=ignore default=ignore] pam_fic_unlock_totp.so";
    require(rejects(fallback, "kde"), "bridge failures cannot fall through");
    auto duplicated = canonicalLines();
    duplicated.push_back(unlockLine);
    require(rejects(duplicated, "xfce4-screensaver"), "duplicate OTP bridge must fail");
    auto options = canonicalLines();
    *std::find(options.begin(), options.end(), unlockLine) += " user=root";
    require(rejects(options, "kde"), "no client-selected helper options");
    auto early = canonicalLines();
    const auto at = std::find(early.begin(), early.end(), unlockLine);
    early.erase(at);
    early.insert(early.begin(), unlockLine);
    require(rejects(early, "kde"), "OTP bridge must stay after Primary");
    auto noForward = canonicalLines();
    *std::find(noForward.begin(), noForward.end(), beforeBridgeLine) = unlockLine;
    require(rejects(noForward, "kde"), "KDE must forward the original Primary token");
    auto optionalBefore = canonicalLines();
    *std::find(optionalBefore.begin(), optionalBefore.end(), beforeBridgeLine) =
        "[success=1 ignore=ignore default=ignore] pam_fic_unlock_totp.so forward_pass";
    require(rejects(optionalBefore, "kde"), "SingleInput bridge errors must fail closed");
}

void testCatalog() {
    require(pam::systemMfaServiceSelector() == "kde:sddm:xrdp-sesman:tigervnc:vnc",
            "selector must be the compiled-in single-input catalog");
    require(pam::systemMfaSingleInputService("sddm"), "sddm must be single-input");
    require(pam::systemMfaSingleInputService("xrdp-sesman"), "xrdp must be single-input");
    require(!pam::systemMfaSingleInputService("login"), "login must be interactive");
    require(!pam::systemMfaSingleInputService("gdm-password"),
            "GDM login must be interactive");
    require(!pam::systemMfaSingleInputService("sudo"), "sudo must be interactive");
    require(!pam::systemMfaRoute("unknown-service").has_value(),
            "unknown services must not be admitted by the catalog");
    require(!pam::systemMfaSingleInputService("unknown-service"),
            "unknown services must not be classified single-input");
}

void testPublication() {
    const auto publication = pam::systemMfaPublication();
    require(publication.profiles ==
                std::vector<std::string>{pam::systemMfaBeforeProfile,
                                         pam::systemMfaGuardProfile,
                                         pam::systemMfaAfterProfile},
            "publication unit must contain both branches and the guard");
    require(publication.enableArguments() ==
                std::vector<std::string>{"--enable", pam::systemMfaBeforeProfile,
                                         pam::systemMfaGuardProfile,
                                         pam::systemMfaAfterProfile},
            "enable must be one invocation");
    require(publication.disableArguments() ==
                std::vector<std::string>{"--disable", pam::systemMfaBeforeProfile,
                                         pam::systemMfaGuardProfile,
                                         pam::systemMfaAfterProfile},
            "disable must be one invocation");
}


void testGraphProof() {
    require(proves(canonicalLines(), "login"), "canonical interactive stack must prove");
    require(proves(canonicalLines(), "sddm"), "canonical single-input stack must prove");
    // The permanent FIC fic-empty-password-hook substack is part of every
    // installed system and must be admitted in both neutral and active form.
    require(proves(canonicalLines(), "login", false, true, false),
            "neutral standalone empty-password substack must be admitted");
    require(proves(canonicalLines(), "login", false, false, true),
            "active standalone empty-password substack must be admitted");

    auto missingGuard = canonicalLines();
    missingGuard.erase(missingGuard.begin() + 8);
    require(rejects(missingGuard, "login"), "missing empty-password guard must fail closed");

    auto duplicatedBefore = canonicalLines();
    const auto head = canonicalLines();
    duplicatedBefore.insert(duplicatedBefore.begin(), head.begin(), head.begin() + 5);
    require(rejects(duplicatedBefore, "login"), "duplicated before gate must fail closed");

    auto duplicatedAfter = canonicalLines();
    const auto tail = canonicalLines();
    duplicatedAfter.insert(duplicatedAfter.end(), tail.end() - 5, tail.end());
    require(rejects(duplicatedAfter, "login"), "duplicated after gate must fail closed");

    // A duplicated guard does not change the Google Authenticator rule count,
    // so it must be detected structurally.
    auto duplicatedGuard = canonicalLines();
    duplicatedGuard.insert(duplicatedGuard.end(), head.begin() + 8, head.begin() + 11);
    require(rejects(duplicatedGuard, "login"), "duplicated guard must fail closed");

    auto misplacedGuard = canonicalLines();
    std::rotate(misplacedGuard.begin() + 5, misplacedGuard.begin() + 8,
                misplacedGuard.begin() + 11);
    require(rejects(misplacedGuard, "login"), "misplaced guard must fail closed");

    auto swapped = canonicalLines();
    std::swap(swapped[0], swapped[14]);
    require(rejects(swapped, "login"), "reordered MFA branches must fail closed");

    auto doneControl = canonicalLines();
    doneControl[4] = "[success=done default=die] pam_google_authenticator.so user=root "
                     "secret=/etc/security/fic-mfa/totp-${USER} noskewadj forward_pass";
    require(rejects(doneControl, "sddm"), "success=done in the OTP gate must fail closed");

    auto noForward = canonicalLines();
    noForward[4] = "[success=ignore default=die] pam_google_authenticator.so user=root "
                   "secret=/etc/security/fic-mfa/totp-${USER} noskewadj";
    require(rejects(noForward, "sddm"),
            "single-input gate without forward_pass must fail closed");

    auto noFirstPass = canonicalLines();
    noFirstPass[5] = "[success=1 default=ignore] pam_unix.so nullok";
    require(rejects(noFirstPass, "sddm"),
            "single-input primary without a forwarded-token option must fail closed");

    // The numeric jump is admitted only when it actually lands on the
    // pam-auth-update priming pam_permit.
    auto wrongJump = canonicalLines();
    wrongJump[5] = "[success=0 default=ignore] pam_unix.so nullok try_first_pass";
    require(rejects(wrongJump, "login"), "primary success jump must land on pam_permit");
}

void testSssdDerivative() {
    require(pam::systemMfaStockSssdProfileContent().find(
                "[success=end default=ignore]\tpam_sss.so use_first_pass") !=
                std::string::npos,
            "stock SSSD profile bytes drifted");
    const auto derivative = pam::systemMfaSssdProfileContent();
    require(derivative.find("[success=end auth_err=ignore user_unknown=ignore default=die]\t"
                            "pam_sss.so use_first_pass") != std::string::npos,
            "derivative must ignore real password errors and die on provider errors");
    require(derivative.find("Account-Type: Additional") != std::string::npos &&
                derivative.find("Password-Initial:") != std::string::npos,
            "derivative must preserve the non-auth management groups");

    auto sssdStack = canonicalLines();
    sssdStack[5] = "[success=2 default=ignore] pam_unix.so nullok try_first_pass";
    sssdStack.insert(sssdStack.begin() + 6,
                     "[success=1 auth_err=ignore user_unknown=ignore default=die] "
                     "pam_sss.so use_first_pass");
    require(proves(sssdStack, "login", true), "canonical SSSD derivative route must prove");

    require(proves(sssdStack, "sddm", true),
            "single-input SSSD must authenticate with a token from the Unix primary");
    auto noToken = sssdStack;
    noToken[5] = "[success=2 default=ignore] pam_unix.so nullok use_first_pass";
    require(rejectsWith(noToken, "sddm", "requires an earlier Unix primary", true),
            "a primary that cannot obtain the domain token must be refused");
    auto untrustedClassifier = sssdStack;
    untrustedClassifier[1] += " file=/other/passwd";
    require(rejects(untrustedClassifier, "sddm", true),
            "alternative passwd source must not select the domain route");

    // The literal jump value is not pinned: the research generation with an
    // authfail barrier uses unix success=3 and sss success=2 and must be
    // admitted because both land on the priming pam_permit.
    const std::vector<std::string> otherJump{
        "optional pam_deny.so",
        beforeLine, factorLocalLine, userGuardLine, beforeBridgeLine, beforeTotpLine,
        "[success=3 default=ignore] pam_unix.so nullok try_first_pass",
        "[success=2 auth_err=ignore user_unknown=ignore default=die] "
        "pam_sss.so use_first_pass",
        "[default=die] pam_faillock.so authfail",
        "requisite pam_deny.so",
        "required pam_permit.so",
        guardLocalLine, guardUnixLine, "optional pam_deny.so",
        afterSelectorLine, factorLocalLine, userGuardLine, unlockLine, afterTotpLine,
        "required pam_faillock.so authsucc",
    };
    require(proves(otherJump, "login", true),
            "a semantically correct numeric SSSD jump must be admitted");

    auto badJump = sssdStack;
    badJump[6] = "[success=7 auth_err=ignore user_unknown=ignore default=die] "
                 "pam_sss.so use_first_pass";
    require(rejects(badJump, "login", true), "SSSD jump that leaves the stack must fail");

    auto stockControl = sssdStack;
    stockControl[6] = "[success=2 default=ignore] pam_sss.so use_first_pass";
    require(rejects(stockControl, "login", true),
            "stock SSSD control that hides provider outage must fail closed");
    auto mixedControl = sssdStack;
    mixedControl[6] = "[success=2 auth_err=ignore user_unknown=ignore default=ignore] "
                      "pam_sss.so use_first_pass";
    require(rejects(mixedControl, "login", true),
            "SSSD control without default=die must fail closed");
}

std::vector<std::string> preauthStack() {
    return {
        "required pam_faillock.so preauth",
        beforeLine, factorLocalLine, userGuardLine, beforeBridgeLine, beforeTotpLine,
        "[success=2 default=ignore] pam_unix.so nullok try_first_pass",
        "[default=die] pam_faillock.so authfail",
        "requisite pam_deny.so",
        "required pam_permit.so",
        guardLocalLine, guardUnixLine, "optional pam_deny.so",
        afterSelectorLine, factorLocalLine, userGuardLine, unlockLine, afterTotpLine,
        "optional pam_deny.so",
    };
}

std::vector<std::string> authsuccStack() {
    return {
        "optional pam_deny.so",
        beforeLine, factorLocalLine, userGuardLine, beforeBridgeLine, beforeTotpLine,
        "[success=2 default=ignore] pam_unix.so nullok try_first_pass",
        "[default=die] pam_faillock.so authfail",
        "requisite pam_deny.so",
        "required pam_permit.so",
        guardLocalLine, guardUnixLine, "optional pam_deny.so",
        afterSelectorLine, factorLocalLine, userGuardLine, unlockLine, afterTotpLine,
        "required pam_faillock.so authsucc",
    };
}

pam::PamEffectiveStack stackWithNestedAuthfail(const std::vector<std::string>& lines) {
    auto stack = parseStack(lines);
    pam::PamStackEntry nested;
    nested.rule.source = "/etc/pam.d/common-auth";
    nested.rule.group = pam::PamManagementGroup::Auth;
    nested.rule.control = "substack";
    nested.rule.includeKind = pam::PamIncludeKind::Substack;
    nested.rule.includeTarget = "foreign-accounting-stack";
    pam::PamRule child;
    child.source = "/etc/pam.d/foreign-accounting-stack";
    child.group = pam::PamManagementGroup::Auth;
    child.control = "[default=die]";
    child.module = "pam_faillock.so";
    child.arguments = {"authfail"};
    nested.substack.push_back({std::move(child), {}});
    stack.entries.push_back(std::move(nested));
    return stack;
}

pam::PamEffectiveStack parseAccountStack(const std::vector<std::string>& lines) {
    pam::PamEffectiveStack stack;
    stack.service = "login";
    stack.group = pam::PamManagementGroup::Account;
    std::vector<pam::PamRule> rules;
    std::string error;
    const std::filesystem::path source = "/etc/pam.d/common-account";
    std::string content;
    for (const auto& line : lines) content += "account " + line + "\n";
    require(pam::PamConfiguration::parseRulesContent(source, content, rules, error), error);
    for (auto& rule : rules) stack.entries.push_back({std::move(rule), {}});
    stack.sourceFiles.insert(source);
    return stack;
}

bool accountProves(const std::vector<std::string>& lines) {
    std::string error;
    const bool ok = pam::proveAccountLockoutReachability(
        parseAccountStack(lines), testPlatform(), error);
    if (!ok) std::cerr << "unexpected account proof failure: " << error << "\n";
    return ok;
}

bool accountRejects(const std::vector<std::string>& lines) {
    std::string error;
    return !pam::proveAccountLockoutReachability(
        parseAccountStack(lines), testPlatform(), error);
}

void testSystemMfaAccountGrammar() {
    using fic::platform::PamFaillockStrategy;
    const auto canonical = "required pam_faillock.so local_users_only";
    const auto incompatible = "required pam_faillock.so";
    const auto unixRule = "required pam_unix.so";
    for (const auto strategy : {PamFaillockStrategy::PreauthRequired,
                                PamFaillockStrategy::PreauthRequisite}) {
        std::string error;
        require(pam::verifySystemMfaAccountLockout(
            parseAccountStack({canonical, unixRule}), testPlatform(), strategy, error), error);
        for (const auto& rules : std::vector<std::vector<std::string>>{
                 {unixRule}, {incompatible, unixRule}, {canonical, incompatible, unixRule}}) {
            require(!pam::verifySystemMfaAccountLockout(
                        parseAccountStack(rules), testPlatform(), strategy, error) &&
                    error.find("exactly one canonical") != std::string::npos,
                    "invalid preauth account invocation accepted or incorrectly diagnosed: " + error);
        }
    }
    for (const auto strategy : {std::optional<PamFaillockStrategy>{},
                                std::optional{PamFaillockStrategy::Authsucc}}) {
        std::string error;
        require(pam::verifySystemMfaAccountLockout(
            parseAccountStack({unixRule}), testPlatform(), strategy, error), error);
        require(!pam::verifySystemMfaAccountLockout(
                    parseAccountStack({incompatible, unixRule}), testPlatform(), strategy, error) &&
                error.find("must not carry pam_faillock") != std::string::npos,
                "unexpected account invocation accepted or incorrectly diagnosed: " + error);

        auto nested = parseAccountStack({"substack other-account", unixRule});
        nested.entries.front().substack = parseAccountStack({incompatible}).entries;
        require(!pam::verifySystemMfaAccountLockout(nested, testPlatform(), strategy, error) &&
                error.find("must not carry pam_faillock") != std::string::npos,
                "unexpected account invocation accepted or incorrectly diagnosed: " + error);
    }
}

pam::PamEffectiveStack stockRouteStack(const std::string& sssControl,
                                       const std::string& denyControl) {
    return parseStack({
        "[success=3 default=ignore] pam_unix.so nullok try_first_pass",
        sssControl + " pam_sss.so use_first_pass",
        "include fic-faillock-authfail",
        denyControl + " pam_deny.so",
        "required pam_permit.so",
    });
}

pam::PamSystemMfaSssdRouteKind stockRouteKind(
    const pam::PamEffectiveStack& stack,
    const std::map<std::string, unsigned>& selection) {
    return pam::inspectSssdRouteContract(selection, stack.entries).route;
}

void testSssdStockFailurePath() {
    using Route = pam::PamSystemMfaSssdRouteKind;
    const std::map<std::string, unsigned> stockSelection{{"sss", 1}};
    const std::map<std::string, unsigned> derivativeSelection{{"fic-sss-failfast", 1}};

    // Canonical Debian 13 stock route: sss default=ignore continues to the
    // requisite deny (fail-closed) before the priming permit.
    require(stockRouteKind(stockRouteStack("[success=2 default=ignore]", "requisite"),
                           stockSelection) == Route::Stock,
            "canonical stock SSSD route must be admitted");

    auto plain = stockRouteStack("[success=1 default=ignore]", "requisite");
    plain.entries.erase(plain.entries.begin() + 2);
    require(stockRouteKind(plain, stockSelection) == Route::Stock,
            "stock route without the FIC hook must be admitted");
    for (const auto& intermediate : {
             "sufficient pam_faillock.so authsucc",
             "required pam_faillock.so authsucc",
             "[default=die] pam_faillock.so authfail",
             "optional pam_unknown.so",
             "include fic-faillock-authsucc",
             "include fic-faillock-preauth",
             "include fic-empty-password",
             "substack fic-faillock-authfail"}) {
        for (const bool derivative : {false, true}) {
            auto stack = parseStack({
                std::string(derivative ?
                    "[success=2 auth_err=ignore user_unknown=ignore default=die]" :
                    "[success=2 default=ignore]") + " pam_sss.so use_first_pass",
                intermediate, "requisite pam_deny.so", "required pam_permit.so"});
            require(stockRouteKind(stack, derivative ? derivativeSelection : stockSelection)
                        == Route::Conflict,
                    std::string("unproven SSSD intermediate must fail: ") + intermediate);
        }
    }
    auto missingDeny = stockRouteStack("[success=1 default=ignore]", "requisite");
    missingDeny.entries.erase(missingDeny.entries.begin() + 3);
    require(stockRouteKind(missingDeny, stockSelection) == Route::Conflict,
            "missing SSSD deny barrier must fail");

    // Linux-PAM resolves success=0 to ignore, never to a jump.
    require(stockRouteKind(stockRouteStack("[success=0 default=ignore]", "requisite"),
                           stockSelection) == Route::Conflict,
            "success=0 must not be admitted as the stock SSSD route");
    // `end` is only the profile-level form; effective common-auth must carry
    // the resolved numeric jump.
    require(stockRouteKind(stockRouteStack("[success=end default=ignore]", "requisite"),
                           stockSelection) == Route::Conflict,
            "success=end must not be admitted in the effective common-auth");
    // An optional deny does not stop the failure path; the permit would then
    // authenticate the wrong password.
    require(stockRouteKind(stockRouteStack("[success=2 default=ignore]", "optional"),
                           stockSelection) == Route::Conflict,
            "optional pam_deny.so must not be admitted as the failure barrier");
    // A required deny is a remembered failure, but it is not the admitted
    // Debian 13 contract and is intentionally not extended here.
    require(stockRouteKind(stockRouteStack("[success=2 default=ignore]", "required"),
                           stockSelection) == Route::Conflict,
            "required pam_deny.so is outside the admitted stock contract");

    // The standard derivative control remains a valid active route.
    require(stockRouteKind(
                stockRouteStack(
                    "[success=2 auth_err=ignore user_unknown=ignore default=die]",
                    "requisite"),
                derivativeSelection) == Route::Derivative,
            "canonical FIC derivative route must be admitted");

    // The profile-level stock body keeps the `end` form; the effective rule
    // above must be the resolved numeric form.
    require(std::string(pam::systemMfaStockSssdProfileContent())
                    .find("[success=end default=ignore]\tpam_sss.so use_first_pass") !=
                std::string::npos,
            "stock profile must keep the profile-level success=end form");
}

void testAccountLockout() {
    require(accountProves({"required pam_faillock.so",
                           "[success=1 default=ignore] pam_unix.so",
                           "requisite pam_deny.so",
                           "required pam_permit.so"}),
            "canonical account lockout stack must prove");
    require(accountRejects({"sufficient pam_permit.so",
                            "required pam_faillock.so"}),
            "early sufficient account success must not bypass the lockout rule");
    require(accountRejects({"optional pam_faillock.so",
                            "required pam_permit.so"}),
            "an ignored account lockout denial must fail closed");
    require(accountRejects({"[success=1 default=ignore] pam_unix.so",
                            "requisite pam_deny.so",
                            "required pam_permit.so"}),
            "a missing account lockout rule must fail closed");
}

void testFaillock() {
    using fic::platform::PamFaillockStrategy;
    require(proves(preauthStack(), "login"), "PreauthRequired topology must prove");
    require(proves(preauthStack(),"sshd"),"legacy SSH PAM envelope must retain the full MFA accounting proof");
    auto sshBypass=preauthStack(); sshBypass.insert(sshBypass.begin(),"sufficient pam_permit.so");
    require(!proves(sshBypass,"sshd"),"composite capability proof admitted a legacy SSH envelope bypass");
    require(proves(authsuccStack(), "login"), "Authsucc topology must prove");

    auto noPreauth = preauthStack();
    noPreauth.erase(noPreauth.begin());
    require(rejects(noPreauth, "login", false, false, false, PamFaillockStrategy::PreauthRequired),
            "successful path without preauth must fail closed");

    auto noAuthfail = preauthStack();
    noAuthfail.erase(noAuthfail.begin() + 7);
    require(rejects(noAuthfail, "login", false, false, false,
                    PamFaillockStrategy::PreauthRequired),
            "wrong password path without authfail accounting must fail closed");

    // authfail before the single-input OTP gate: a wrong OTP would be counted
    // as a wrong password.
    auto otpCounted = preauthStack();
    otpCounted.insert(otpCounted.begin(), "[default=die] pam_faillock.so authfail");
    require(rejects(otpCounted, "login", false, false, false,
                    PamFaillockStrategy::PreauthRequired),
            "authfail reachable on a TOTP failure must fail closed");

    // Premature authsucc: authsucc runs before the MFA-after gate and a late
    // mandatory failure turns the path into a failure after the reset.
    auto premature = authsuccStack();
    premature.erase(premature.end() - 1);
    premature.insert(premature.begin() + 10, "required pam_faillock.so authsucc");
    premature.push_back("required pam_deny.so");
    require(rejects(premature, "login", false, false, false,
                    PamFaillockStrategy::Authsucc),
            "authsucc reset followed by a mandatory failure must fail closed");

    // An optional authsucc ignores the lockout denial and lets a later permit
    // succeed.
    auto optionalAuthsucc = authsuccStack();
    optionalAuthsucc.back() = "optional pam_faillock.so authsucc";
    optionalAuthsucc.push_back("required pam_permit.so");
    require(rejects(optionalAuthsucc, "login", false, false, false,
                    PamFaillockStrategy::Authsucc),
            "an ignored authsucc denial must fail closed");

    // An early sufficient success before authsucc bypasses the mandatory reset.
    auto earlyPermit = authsuccStack();
    earlyPermit.insert(earlyPermit.end() - 1, "sufficient pam_permit.so");
    require(rejects(earlyPermit, "login", false, false, false,
                    PamFaillockStrategy::Authsucc),
            "an early sufficient success before authsucc must fail closed");

    // authfail present but its control does not terminate the failure.
    auto ignoredAuthfail = preauthStack();
    ignoredAuthfail[7] = "optional pam_faillock.so authfail";
    require(rejects(ignoredAuthfail, "login", false, false, false,
                    PamFaillockStrategy::PreauthRequired),
            "an authfail control that ignores the failure must fail closed");

    // A duplicated authfail must be detected even when the success jumps are
    // kept valid: the rejection must not come from a broken success branch.
    auto validBase = preauthStack();
    require(proves(validBase, "login"), "canonical preauth stack must prove");
    auto executedDuplicate = preauthStack();
    // Insert a second authfail; shift the unix jump so the success branch still
    // lands on the priming pam_permit.
    executedDuplicate[6] = "[success=3 default=ignore] pam_unix.so nullok try_first_pass";
    executedDuplicate.insert(executedDuplicate.begin() + 8,
                             "[default=die] pam_faillock.so authfail");
    require(rejectsWith(executedDuplicate, "login", "duplicated pam_faillock authfail",
                        false, false, false, PamFaillockStrategy::PreauthRequired),
            "a duplicated authfail must be rejected with the accounting diagnostic");

    // A duplicate nested inside a substack is a second executable instance.
    require(rejectsStackWith(stackWithNestedAuthfail(preauthStack()), "login",
                             "duplicated pam_faillock authfail",
                             PamFaillockStrategy::PreauthRequired),
            "a nested duplicate authfail must be rejected as a duplicate");
    // A single authfail that lives only inside a substack is not admitted.
    auto withoutTopLevelAuthfail = preauthStack();
    withoutTopLevelAuthfail.erase(withoutTopLevelAuthfail.begin() + 7);
    withoutTopLevelAuthfail[6] =
        "[success=1 default=ignore] pam_unix.so nullok try_first_pass";
    require(rejectsStackWith(stackWithNestedAuthfail(withoutTopLevelAuthfail), "login",
                             "nested", PamFaillockStrategy::PreauthRequired),
            "a nested authfail must be rejected as a nested accounting rule");

    // Duplicated accounting rules must not look like a valid barrier.
    auto duplicateAuthsucc = authsuccStack();
    duplicateAuthsucc.insert(duplicateAuthsucc.end() - 1,
                             "required pam_faillock.so authsucc");
    require(rejectsWith(duplicateAuthsucc, "login", "authsucc", false, false, false,
                        PamFaillockStrategy::Authsucc),
            "duplicated authsucc rules must fail closed");

    // The only authfail can be skipped on the wrong-password path while the
    // success jump remains valid: the proof must reject the missing per-path
    // accounting (authfailExecutions), not a structural duplicate.
    auto skippedAuthfail = preauthStack();
    require(proves(skippedAuthfail, "login"), "base preauth topology must prove");
    skippedAuthfail[6] =
        "[success=2 auth_err=1 default=ignore] pam_unix.so nullok try_first_pass";
    require(rejectsWith(skippedAuthfail, "login",
                        "wrong primary password is not accounted exactly once",
                        false, false, false, PamFaillockStrategy::PreauthRequired),
            "a control that skips the only authfail on a wrong primary must be rejected");

    // The pam_faillock(8) alternative: sufficient authsucc followed by a
    // mandatory deny is semantically safe because a denial falls through to
    // the deny rule.
    auto manpage = authsuccStack();
    manpage.back() = "sufficient pam_faillock.so authsucc";
    manpage.push_back("required pam_deny.so");
    require(proves(manpage, "login"),
            "sufficient authsucc + required deny must prove");
}

} // namespace

int main() {
    try {
        testProfiles();
        // Canonical security resources must not depend on the daemon's global
        // ru_RU locale. Custom grouping also works on minimal test images.
        struct Grouping final : std::numpunct<char> {
            char do_thousands_sep() const override { return ','; }
            std::string do_grouping() const override { return "\3"; }
        };
        struct LocaleRestore {
            std::locale previous = std::locale();
            ~LocaleRestore() { std::locale::global(previous); }
        };
        {
            LocaleRestore restore;
            std::locale::global(std::locale(std::locale::classic(), new Grouping));
            testProfiles();
        }
        testUnlockBridge();
        testCatalog();
        testPublication();
        testGraphProof();
        testSssdDerivative();
        testFaillock();
        testAccountLockout();
        testSystemMfaAccountGrammar();
        testSssdStockFailurePath();
    } catch (const std::exception& failure) {
        std::cerr << "FAIL: " << failure.what() << "\n";
        return 1;
    }
    std::cout << "PASS: system MFA topology renderer, catalog, publication, graph and faillock proofs\n";
    return 0;
}
