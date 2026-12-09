#include "modules/identity_access/pam/PamUnlockEnvelopeRenderer.h"

#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamTrustedFile.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
#include "modules/identity_access/pam/PamRootDmCatalog.h"
#include <algorithm>
#include <charconv>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam {
namespace {
constexpr char proxyControl[] = "[success=ok default=die]";
constexpr char proxyModule[] = "pam_fic_unlock_totp.so";

std::string normalized(const std::string &value) {
    std::string result;
    for (char ch : value)
        if (ch != ' ' && ch != '\t' && ch != '[' && ch != ']')
            result += ch;
    return result;
}
bool wallet(const PamRule &rule) {
    return normalized(rule.control) == "optional" && rule.arguments.empty() &&
           (rule.module == "pam_kwallet5.so" || rule.module == "pam_kwallet6.so" ||
            rule.module == "pam_gnome_keyring.so");
}
bool gate(const PamRule &rule) {
    const auto control = normalized(rule.control);
    if (control != "required" && control != "requisite")
        return false;
    return (rule.module == "pam_nologin.so" && rule.arguments.empty()) ||
           (rule.module == "pam_succeed_if.so" &&
            (rule.arguments == std::vector<std::string>{"user", "!=", "root", "quiet"} ||
             rule.arguments == std::vector<std::string>{"user", "!=", "root", "quiet_success"}));
}
bool shared(const PamRule &rule) {
    return (rule.includeKind == PamIncludeKind::IncludeAll ||
            rule.includeKind == PamIncludeKind::Include) &&
           (rule.includeTarget == "common-auth" || rule.includeTarget == "/etc/pam.d/common-auth");
}
std::string proxy(const UnlockEnvelopeRoute &route) {
    return std::string("auth ") + proxyControl + " " + proxyModule + " transaction" +
           (route.singleInput ? " forward_pass" : "") + '\n';
}
::fic::core::SecureStateReadResult readPrivate(const std::filesystem::path &file,
                                               const MfaAuthGraphOptions &options,
                                               std::string &error) {
    if (options.enforceRootOwnership)
        return readTrustedPamFile(file, 0644, mfaAuthGraphFileMaxBytes, error);
    ::fic::core::SecureStateFileExpectation expectation;
    expectation.owner = ::geteuid();
    expectation.group = ::getegid();
    expectation.exactMode = 0644;
    expectation.forbiddenMode = 0022;
    expectation.parentOwner = ::geteuid();
    expectation.requireSingleLink = true;
    return ::fic::core::readSecureFileBounded(file, expectation, mfaAuthGraphFileMaxBytes);
}
UnlockEnvelopeRenderResult renderRoot(const UnlockEnvelopeRoute& route,
                                      const std::string& body,const std::filesystem::path& directory) {
    UnlockEnvelopeRenderResult result;
    std::vector<PamRule> rules;
    if(!PamConfiguration::parseRulesContent(directory/route.service,body,rules,result.detail))return result;
    unsigned common=0,session=0;std::size_t first=0,last=0,sessionLine=0;
    fic::platform::PamPlatformConfig platform;platform.configDirectories={directory.string()};
    PamConfiguration configuration(platform);
    for(const char* name:{"common-account","common-password","common-session"}) {
        std::vector<PamRule> auth;
        if(!configuration.collectRules(name,PamManagementGroup::Auth,auth,result.detail)||!auth.empty()) {
            result.detail="non-auth root DM include contributes authentication rules";return result;
        }
    }
    for(const auto& rule:rules) {
        if(rule.includeKind==PamIncludeKind::IncludeAll &&
           (rule.includeTarget=="common-account"||rule.includeTarget=="common-password"))continue;
        if(rule.includeKind==PamIncludeKind::IncludeAll&&rule.includeTarget=="common-session") {
            ++session;sessionLine=rule.line;continue;
        }
        if(rule.group!=PamManagementGroup::Auth)continue;
        if(!first)first=rule.line;
        last=rule.line;
        if(shared(rule))++common;
        else if(!gate(rule)&&!wallet(rule)) {
            result.detail="unsupported root DM auth rule: "+rule.module;return result;
        }
    }
    if(common!=1||session!=1) {
        result.detail="root DM requires one common-auth and one common-session attachment";return result;
    }
    if(!configuration.projectService(route.service,body,result.detail))return result;
    std::vector<PamRule> sessions;
    if(!configuration.collectRules(route.service,PamManagementGroup::Session,sessions,result.detail))return result;
    unsigned systemd=0;
    const std::vector<std::string> sessionModules={"pam_env.so","pam_selinux.so","pam_keyinit.so",
        "pam_limits.so","pam_loginuid.so","pam_permit.so","pam_deny.so","pam_umask.so",
        "pam_unix.so","pam_sss.so","pam_systemd.so","pam_gnome_keyring.so",
        "pam_kwallet5.so","pam_kwallet6.so"};
    for(std::size_t index=0;index<sessions.size();++index) {
        const auto& rule=sessions[index];
        const auto control=normalized(rule.control);
        const bool simple=control=="required"||control=="requisite"||control=="optional";
        const bool selinux=rule.module=="pam_selinux.so"&&
            control=="success=okignore=ignoremodule_unknown=ignoredefault=bad";
        // The stock pam-auth-update priming jump skips exactly its deny, never
        // pam_systemd or the lifecycle hook. No arbitrary jump/done/reset path.
        const bool priming=rule.source==directory/"common-session"&&rule.module=="pam_permit.so"&&
            rule.arguments.empty()&&control=="default=1"&&index+2<sessions.size()&&
            sessions[index+1].source==rule.source&&sessions[index+1].module=="pam_deny.so"&&
            normalized(sessions[index+1].control)=="requisite"&&sessions[index+1].arguments.empty()&&
            sessions[index+2].source==rule.source&&sessions[index+2].module=="pam_permit.so"&&
            normalized(sessions[index+2].control)=="required"&&sessions[index+2].arguments.empty();
        if(rule.includeKind!=PamIncludeKind::None ||
           std::find(sessionModules.begin(),sessionModules.end(),rule.module)==sessionModules.end()||
           (!simple&&!selinux&&!priming)) {
            result.detail="unsupported root DM session control/module: "+rule.module;return result;
        }
        if(rule.module==rootDmModule) {result.detail="unexpected existing root DM hook";return result;}
        if(rule.module=="pam_systemd.so") {
            if(rule.source!=directory/"common-session" ||
               (normalized(rule.control)!="optional"&&normalized(rule.control)!="required")) {
                result.detail="unsupported pam_systemd attachment";return result;
            }
            ++systemd;
        }
    }
    if(systemd!=1) {result.detail="root DM session requires one actual common-session pam_systemd";return result;}
    std::istringstream input(body);std::ostringstream output;std::string line;std::size_t number=0;
    while(std::getline(input,line)) {
        ++number;
        if(number==first)output<<"auth required pam_fic_mfa_session.so role=begin\n";
        output<<line<<'\n';
        if (number == last)
            output << "auth [success=1 perm_denied=ignore default=die] pam_localuser.so\n"
                      "auth required pam_fic_mfa_session.so role=domain\n"
                      "auth required pam_fic_mfa_session.so role=auth-tail\n";
        if(number==sessionLine)output<<"session optional pam_fic_mfa_session.so role=session\n";
    }
    result.body=output.str();result.fullBody=result.body;result.passwordBody=result.body;
    result.ok=true;return result;
}
} // namespace
const std::vector<UnlockEnvelopeRoute> &unlockEnvelopeRoutes() {
    static const std::vector<UnlockEnvelopeRoute> routes = {{unlockEnvelopeKde, true},
                                                            {unlockEnvelopeXfce, false},
        {"sddm",false,true},{"lightdm",false,true},{"gdm-password",false,true}};
    return routes;
}
UnlockEnvelopeRenderResult renderUnlockOuterEnvelope(const UnlockEnvelopeRoute &route,
                                                     const std::string &currentBody,
                                                     const std::filesystem::path &pamDirectory) {
    UnlockEnvelopeRenderResult result;
    const auto known = std::find_if(
        unlockEnvelopeRoutes().begin(), unlockEnvelopeRoutes().end(), [&](const auto &entry) {
            return entry.service == route.service && entry.singleInput == route.singleInput && entry.rootDm == route.rootDm;
        });
    if (known == unlockEnvelopeRoutes().end() || currentBody.size() > 2048 ||
        currentBody.find("\\\n") != std::string::npos) {
        result.detail = "unsupported unlock service or physical body";
        return result;
    }
    if(route.rootDm)return renderRoot(route,currentBody,pamDirectory);
    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(pamDirectory / route.service, currentBody, rules,
                                             result.detail))
        return result;
    std::vector<std::size_t> delegated;
    std::ostringstream full;
    unsigned includes = 0;
    for (const auto &rule : rules) {
        if (rule.group != PamManagementGroup::Auth)
            continue;
        if (rule.includeKind == PamIncludeKind::IncludeAll &&
            (rule.includeTarget == "common-account" || rule.includeTarget == "common-password" ||
             rule.includeTarget == "common-session" ||
             rule.includeTarget == "common-session-noninteractive")) {
            fic::platform::PamPlatformConfig platform;
            platform.configDirectories = {pamDirectory.string()};
            PamConfiguration configuration(platform);
            std::vector<PamRule> auth;
            if (!configuration.collectRules(rule.includeTarget, PamManagementGroup::Auth, auth,
                                            result.detail) ||
                !auth.empty()) {
                result.detail = "non-auth include contributes unapproved authentication rules: " +
                                rule.includeTarget;
                return result;
            }
            continue;
        }
        if (shared(rule)) {
            if (++includes != 1) {
                result.detail = "duplicate common-auth attachment";
                return result;
            }
            delegated.push_back(rule.line);
            full << "@include /etc/pam.d/common-auth\n";
        } else if (wallet(rule)) {
            if (includes != 1) {
                result.detail = "wallet before Primary is outside supported routes";
                return result;
            }
        } else if (gate(rule)) {
            delegated.push_back(rule.line);
            // Preserve order and control of each mandatory service rule INSIDE
            // the trusted transaction, before or after the common chain.
            full << "auth " << rule.control << ' ' << rule.module;
            for (const auto &argument : rule.arguments)
                full << ' ' << argument;
            full << '\n';
        } else {
            result.detail = "unsupported unlock authentication rule: " + rule.module;
            return result;
        }
    }
    if (includes != 1) {
        result.detail = "expected one live common-auth attachment";
        return result;
    }
    const auto mandatory = full.str();
    result.fullBody = fullUnlockEnvelope(mandatory);
    result.passwordBody = passwordUnlockEnvelope(mandatory);
    std::istringstream input(currentBody);
    std::ostringstream output;
    std::string line;
    std::size_t number = 0;
    bool inserted = false;
    while (std::getline(input, line)) {
        if (std::find(delegated.begin(), delegated.end(), ++number) != delegated.end()) {
            if (!inserted) {
                output << proxy(route);
                inserted = true;
            }
        } else
            output << line << '\n';
    }
    result.body = output.str();
    result.ok = true;
    return result;
}
UnlockEnvelopeRenderResult renderOwnedUnlockOuterEnvelope(const UnlockEnvelopeRoute &route,
                                                          const std::string &original,
                                                          const std::filesystem::path &pamDirectory,
                                                          std::uint64_t owner,
                                                          bool createdOverride) {
    auto result = renderUnlockOuterEnvelope(route, original, pamDirectory);
    if (!result.ok)
        return result;
    if (owner == 0) {
        result.ok = false;
        result.detail = "missing System mutation owner";
        return result;
    }
    constexpr char digits[] = "0123456789abcdef";
    std::string hex;
    for (unsigned char ch : original) {
        hex += digits[ch >> 4];
        hex += digits[ch & 15];
    }
    result.body = "# FIC unlock system=" + std::to_string(owner) +
                  "\n# origin=" + (createdOverride ? "vendor" : "existing") +
                  "\n# original=" + hex + '\n' + result.body;
    if (result.body.size() > mfaAuthGraphFileMaxBytes) {
        result.ok = false;
        result.detail = "oversized outer projection";
    }
    return result;
}
bool inspectOwnedUnlockOuterEnvelope(const UnlockEnvelopeRoute &route, const std::string &body,
                                     const std::filesystem::path &pamDirectory,
                                     std::uint64_t &owner, std::string &original,
                                     std::string &error, bool *createdOverride) {
    owner = 0;
    original = body;
    if (createdOverride)
        *createdOverride = false;
    const std::string prefix = "# FIC unlock system=";
    if (body.rfind(prefix, 0) != 0) {
        if (body.find("# FIC unlock") != std::string::npos) {
            error = "unrecognized unlock ownership witness";
            return false;
        }
        return true;
    }
    const auto end = body.find('\n');
    const auto number = body.substr(prefix.size(), end - prefix.size());
    const auto parsed = std::from_chars(number.data(), number.data() + number.size(), owner);
    if (end == std::string::npos || parsed.ec != std::errc{} ||
        parsed.ptr != number.data() + number.size() || owner == 0) {
        error = "invalid System unlock owner";
        return false;
    }
    const auto originEnd = body.find('\n', end + 1);
    if (originEnd == std::string::npos) {
        error = "missing unlock origin";
        return false;
    }
    const auto origin = body.substr(end + 1, originEnd - end - 1);
    const bool created = origin == "# origin=vendor";
    if ((!created && origin != "# origin=existing") ||
        (created && route.service != unlockEnvelopeKde)) {
        error = "invalid unlock creation provenance";
        return false;
    }
    if (createdOverride)
        *createdOverride = created;
    const std::string saved = "# original=";
    const auto next = body.find('\n', originEnd + 1);
    if (next == std::string::npos || body.compare(originEnd + 1, saved.size(), saved) != 0) {
        error = "missing unlock original projection";
        return false;
    }
    const auto hex = body.substr(originEnd + 1 + saved.size(), next - originEnd - 1 - saved.size());
    if (hex.empty() || hex.size() > 4096 || hex.size() % 2) {
        error = "invalid original projection size";
        return false;
    }
    const auto digit = [](char ch) -> int {
        return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
    };
    original.clear();
    for (std::size_t n = 0; n < hex.size(); n += 2) {
        const int hi = digit(hex[n]), lo = digit(hex[n + 1]);
        if (hi < 0 || lo < 0) {
            error = "invalid original projection encoding";
            return false;
        }
        original += static_cast<char>((hi << 4) | lo);
    }
    const auto expected =
        renderOwnedUnlockOuterEnvelope(route, original, pamDirectory, owner, created);
    if (!expected.ok || body != expected.body) {
        error = "unlock projection drift: " + expected.detail;
        return false;
    }
    return true;
}
bool proveUnlockEnvelopeGraphs(const UnlockEnvelopeRoute &route, const std::string &original,
                               const std::filesystem::path &pamDirectory, std::string &error) {
    const auto expected = renderUnlockOuterEnvelope(route, original, pamDirectory);
    if (!expected.ok) {
        error = expected.detail;
        return false;
    }
    // Expand the ONE explicitly admitted absolute include using the existing
    // configuration reader. This models Debian's absolute include without
    // teaching the generic reader to accept arbitrary absolute service names.
    fic::platform::PamPlatformConfig platform;
    platform.configDirectories = {pamDirectory.string()};
    PamConfiguration configuration(platform);
    PamEffectiveStack common;
    if (!configuration.buildEffectiveStack("common-auth", PamManagementGroup::Auth, common, error))
        return false;
    const bool sssd =
        std::any_of(common.entries.begin(), common.entries.end(),
                    [](const auto &entry) { return entry.rule.module == "pam_sss.so"; });
    for (bool passwordOnly : {false, true}) {
        if(route.rootDm&&passwordOnly&&route.service!="gdm-password")continue;
        std::vector<PamRule> rules;
        auto body = passwordOnly ? expected.passwordBody : expected.fullBody;
        // The generic parser deliberately rejects absolute service names. The
        // exact fixed target has already been checked above; project that one
        // include to the previously read common stack, never to a host fallback.
        const std::string absolute = "@include /etc/pam.d/common-auth";
        const auto attachment = body.find(absolute);
        if (!route.rootDm && attachment == std::string::npos) {
            error = "missing fixed absolute include";
            return false;
        }
        if(attachment!=std::string::npos)body.replace(attachment, absolute.size(), "@include common-auth");
        const auto source = pamDirectory / route.service;
        if (!PamConfiguration::parseRulesContent(source, body, rules, error))
            return false;
        PamEffectiveStack effective;
        effective.service = route.service;
        effective.group = PamManagementGroup::Auth;
        effective.sourceFiles = common.sourceFiles;
        effective.sourceFiles.insert(source);
        for (const auto &rule : rules) {
            if (shared(rule))
                effective.entries.insert(effective.entries.end(), common.entries.begin(),
                                         common.entries.end());
            else if (rule.group==PamManagementGroup::Auth && rule.includeKind==PamIncludeKind::None &&
                     rule.module != unlockEnvelopeStageModule && rule.module != rootDmModule &&
                     rule.module != "pam_localuser.so")
                effective.entries.push_back({rule, {}});
            // The renderer supplies the exact skip head and subject-specific
            // completion tail. Analyze only the shared credential graph and
            // the service gates here; completion uses same-handle evidence.
        }
        if (!proveSystemMfaAuthGraph(effective, route.service, platform,
                                     pamDirectory / "common-auth", sssd, error, std::nullopt,
                                     passwordOnly))
            return false;
    }
    return true;
}
UnlockEnvelopeVerification verifyUnlockOuterEnvelope(const UnlockEnvelopeRoute &route,
                                                     const std::string &currentBody,
                                                     const std::string &renderedBody,
                                                     const MfaAuthGraphPaths &paths,
                                                     const std::filesystem::path &pamDirectory,
                                                     const MfaAuthGraphOptions &options) {
    UnlockEnvelopeVerification result;
    const auto expected = renderUnlockOuterEnvelope(route, currentBody, pamDirectory);
    if (!expected.ok) {
        result.detail = expected.detail;
        return result;
    }
    // Exact bounded projection proves controls, multiplicity, ordering, wallet
    // and all non-auth sections, including absence of an external Primary.
    std::uint64_t owner = 0;
    std::string original, error;
    if (!inspectOwnedUnlockOuterEnvelope(route, renderedBody, pamDirectory, owner, original,
                                         error) ||
        (owner ? original != currentBody : renderedBody != expected.body)) {
        result.detail = "outer envelope differs from the admitted route projection: " + error;
        return result;
    }
    if(!route.rootDm)for (const auto &entry : std::vector<std::pair<std::filesystem::path, std::string>>{
             {paths.unlockEnvelopes / route.service, expected.fullBody},
             {paths.unlockPasswordEnvelopes / route.service, expected.passwordBody}}) {
        std::string error;
        const auto read = readPrivate(entry.first, options, error);
        if (read.status != ::fic::core::SecureStateReadStatus::Proven ||
            read.content != entry.second) {
            result.detail =
                "private envelope does not preserve the admitted mandatory auth rules: " +
                entry.first.string();
            return result;
        }
    }
    if (!proveUnlockEnvelopeGraphs(route, currentBody, pamDirectory, result.detail))
        return result;
    result.ok = true;
    return result;
}
} // namespace fic::identity::pam
