#include "modules/identity_access/pam/PamUnlockEnvelopeRenderer.h"

#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamTrustedFile.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
#include "platform/PlatformProfile.h"

#include <algorithm>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam {
namespace {

constexpr char proxyModule[] = "pam_fic_unlock_totp.so";
constexpr char proxyControl[] = "[success=ok default=die]";

// Control flags are compared semantically: brackets and whitespace are not
// part of the meaning (`[a=b c=d]` == `a=b c=d`), and the parser may return
// either form.
std::string normalizedControl(const std::string& control) {
    std::string value;
    for (const char character : control) {
        if (character == ' ' || character == '\t' || character == '[' ||
            character == ']')
            continue;
        value.push_back(character);
    }
    return value;
}

bool isPrimaryProvider(const std::string& module) {
    return module == "pam_unix.so" || module == "pam_sss.so" ||
           module == "pam_sss_gss.so" || module == "pam_google_authenticator.so" ||
           module == proxyModule;
}

bool isSharedChainInclude(const PamRule& rule) {
    if (rule.includeKind == PamIncludeKind::None) return false;
    const auto& target = rule.includeTarget;
    return target == "common-auth" || target == "common-account" ||
           target == "common-password" || target == "common-session" ||
           target.rfind("common-", 0) == 0;
}

// Physical rules of one service body, with includes NOT resolved: the renderer
// rewrites exactly the lines of this file, and the verifier must see the include
// directives themselves instead of their expansion.
bool readPhysicalRules(const std::filesystem::path& pamDirectory,
                       const std::string& service, const std::string& body,
                       std::vector<PamRule>& rules, std::string& error) {
    std::string lines = body;
    if (!lines.empty() && lines.back() != '\n') lines.push_back('\n');
    std::vector<PamRule> parsed;
    if (!PamConfiguration::parseRulesContent(pamDirectory / service, lines, parsed,
                                             error))
        return false;
    rules.clear();
    for (auto& rule : parsed)
        if (rule.group == PamManagementGroup::Auth) rules.push_back(std::move(rule));
    return true;
}

bool sameRule(const PamRule& left, const PamRule& right) {
    return normalizedControl(left.control) == normalizedControl(right.control) &&
           left.module == right.module && left.arguments == right.arguments &&
           left.includeKind == right.includeKind &&
           left.includeTarget == right.includeTarget;
}

} // namespace

const std::vector<UnlockEnvelopeRoute>& unlockEnvelopeRoutes() {
    static const std::vector<UnlockEnvelopeRoute> routes = {
        {unlockEnvelopeKde, true},
        {unlockEnvelopeXfce, false},
    };
    return routes;
}

UnlockEnvelopeRenderResult renderUnlockOuterEnvelope(const UnlockEnvelopeRoute& route,
                                                     const std::string& currentBody,
                                                     const std::filesystem::path& pamDirectory) {
    UnlockEnvelopeRenderResult result;
    std::vector<PamRule> rules;
    std::string error;
    if (!readPhysicalRules(pamDirectory, route.service, currentBody, rules, error)) {
        result.detail = "current envelope cannot be parsed: " + error;
        return result;
    }
    // Physical lines to drop: every outer Primary/OTP rule, the FIC proxy itself
    // and every include of the shared chain. Everything else keeps its place.
    // Only the physical lines of THIS service are rewritten: collectRules also
    // reports the rules of included files with their own line numbers.
    std::vector<std::size_t> drop;
    for (const auto& rule : rules) {
        if (rule.source.filename() != route.service) continue;
        if (isPrimaryProvider(rule.module) || isSharedChainInclude(rule))
            drop.push_back(rule.line);
    }
    if (drop.empty()) {
        result.detail = "current envelope has no shared chain to replace";
        return result;
    }
    std::sort(drop.begin(), drop.end());
    const std::string proxy =
        std::string("auth ") + proxyControl + ' ' + proxyModule +
        (route.singleInput ? " forward_pass" : "") + '\n';

    std::istringstream input(currentBody);
    std::string line;
    std::size_t number = 0;
    bool inserted = false;
    std::ostringstream output;
    while (std::getline(input, line)) {
        ++number;
        if (std::binary_search(drop.begin(), drop.end(), number)) {
            if (!inserted) {
                output << proxy;
                inserted = true;
            }
            continue;
        }
        output << line << '\n';
    }
    if (!inserted) {
        result.detail = "shared chain position was not found";
        return result;
    }
    result.body = output.str();
    result.ok = true;
    return result;
}

UnlockEnvelopeVerification verifyUnlockOuterEnvelope(
    const UnlockEnvelopeRoute& route, const std::string& currentBody,
    const std::string& renderedBody, const MfaAuthGraphPaths& paths,
    const std::filesystem::path& pamDirectory,
    const MfaAuthGraphOptions& options) {
    UnlockEnvelopeVerification result;
    std::vector<PamRule> rendered;
    std::vector<PamRule> current;
    std::string error;
    if (!readPhysicalRules(pamDirectory, route.service, renderedBody, rendered, error)) {
        result.detail = "rendered envelope cannot be parsed: " + error;
        return result;
    }
    if (!readPhysicalRules(pamDirectory, route.service, currentBody, current, error)) {
        result.detail = "current envelope cannot be parsed: " + error;
        return result;
    }
    // 1. Exactly one mandatory proxy, with the route's input flavour.
    std::size_t proxies = 0;
    for (const auto& rule : rendered) {
        if (rule.source.filename() != route.service) continue;
        if (rule.module != proxyModule) continue;
        ++proxies;
        if (normalizedControl(rule.control) != normalizedControl(proxyControl)) {
            result.detail = "the FIC proxy is not fail-closed";
            return result;
        }
        const bool forward = !rule.arguments.empty() &&
                             rule.arguments.front() == "forward_pass";
        if (forward != route.singleInput ||
            rule.arguments.size() != (route.singleInput ? 1U : 0U)) {
            result.detail = "the FIC proxy does not match the route input flavour";
            return result;
        }
    }
    if (proxies != 1) {
        result.detail = "the outer envelope must carry exactly one FIC proxy";
        return result;
    }
    // 2. No second Primary, no second OTP, no shared-chain include.
    for (const auto& rule : rendered) {
        if (rule.source.filename() != route.service) continue;
        if (rule.module == proxyModule) continue;
        if (isPrimaryProvider(rule.module)) {
            result.detail = "the outer envelope still runs " + rule.module;
            return result;
        }
        if (isSharedChainInclude(rule)) {
            result.detail = "the outer envelope still includes the shared chain";
            return result;
        }
    }
    // 3. Every non-Primary auth rule of the current body survives.
    for (const auto& rule : current) {
        if (rule.source.filename() != route.service) continue;
        if (isPrimaryProvider(rule.module) || isSharedChainInclude(rule)) continue;
        const bool kept = std::any_of(rendered.begin(), rendered.end(),
                                      [&](const PamRule& candidate) {
                                          return sameRule(rule, candidate);
                                      });
        if (!kept) {
            result.detail = "the rendered envelope dropped " + rule.module;
            return result;
        }
    }
    // 4. The fixed private envelopes carry their approved bodies.
    struct Expected {
        const std::filesystem::path* directory;
        const char* name;
        const char* body;
    };
    const Expected expected[] = {
        {&paths.unlockEnvelopes, unlockEnvelopeKde, unlockFullEnvelopeBody},
        {&paths.unlockEnvelopes, unlockEnvelopeXfce, unlockFullEnvelopeBody},
        {&paths.unlockPasswordEnvelopes, unlockEnvelopeKde, unlockPasswordEnvelopeBody},
        {&paths.unlockPasswordEnvelopes, unlockEnvelopeXfce, unlockPasswordEnvelopeBody},
    };
    for (const auto& entry : expected) {
        std::string readError;
        const auto file = *entry.directory / entry.name;
        auto read = options.enforceRootOwnership
                        ? ::fic::identity::pam::readTrustedPamFile(
                              file, 0644, mfaAuthGraphFileMaxBytes, readError)
                        : ::fic::core::SecureStateReadResult{};
        if (!options.enforceRootOwnership) {
            ::fic::core::SecureStateFileExpectation expectation;
            expectation.owner = ::geteuid();
            expectation.group = ::getegid();
            expectation.exactMode = 0644;
            expectation.forbiddenMode = 0022;
            expectation.parentOwner = ::geteuid();
            expectation.requireSingleLink = true;
            read = ::fic::core::readSecureFileBounded(file, expectation,
                                                      mfaAuthGraphFileMaxBytes);
        }
        if (read.status != ::fic::core::SecureStateReadStatus::Proven ||
            read.content != entry.body) {
            result.detail = std::string("private envelope is not the approved body: ") +
                            entry.name;
            return result;
        }
    }
    result.ok = true;
    return result;
}

} // namespace fic::identity::pam
