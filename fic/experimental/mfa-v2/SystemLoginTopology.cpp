#include "SystemLoginTopology.h"

#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>

#include <algorithm>
#include <map>
#include <sstream>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
using Path = std::filesystem::path;
using Strategy = fic::platform::PamFaillockStrategy;
using Rules = std::vector<std::pair<const char*, std::string>>;
constexpr char unixStock[] = "auth [success=1 default=ignore] pam_unix.so nullok\n";
constexpr char authfail[] = "auth [default=die] pam_faillock.so authfail local_users_only\n";
constexpr char authsucc[] = "auth required pam_faillock.so authsucc local_users_only\n";
constexpr char accountReset[] = "account required pam_faillock.so local_users_only\n";
constexpr char authEnd[] = "auth requisite pam_deny.so\nauth required pam_permit.so\n";

std::optional<std::string> trustedBytes(const Path& path, std::uintmax_t limit) {
    std::string detail;
    const int fd = fic::core::openRootControlledDirectory(path.parent_path(), detail);
    if (fd < 0) return {};
    close(fd);
    fic::core::SecureStateFileExpectation expect;
    expect.owner = expect.group = 0;
    expect.forbiddenMode = 07022;
    expect.requireSingleLink = true;
    auto read = fic::core::readSecureFileBounded(path, expect, limit);
    if (read.status != fic::core::SecureStateReadStatus::Proven) return {};
    return std::move(read.content);
}

bool supportedIdentity(const std::string& config, bool mixed) {
    std::istringstream input(config);
    std::map<std::string, unsigned> seen;
    for (std::string line; std::getline(input, line);) {
        if (const auto comment = line.find('#'); comment != std::string::npos)
            line.erase(comment);
        std::istringstream fields(line);
        std::string database;
        if (!std::getline(fields, database, ':')) continue;
        while (!database.empty() && (database.back() == ' ' || database.back() == '\t'))
            database.pop_back();
        const auto start = database.find_first_not_of(" \t");
        if (start == std::string::npos) continue;
        database.erase(0, start);
        if (database != "passwd" && database != "shadow") continue;
        std::vector<std::string> backends;
        for (std::string backend; fields >> backend;) backends.push_back(std::move(backend));
        if (++seen[database] != 1)
            return false;
        const std::vector<std::string> local{"files"}, domain{"files", "sss"};
        if (database == "passwd" ? backends != (mixed ? domain : local) :
            backends != local && (!mixed || backends != domain))
            return false;
    }
    return seen["passwd"] == 1 && seen["shadow"] == 1;
}

bool match(const PamEffectiveStack& stack, const Path& directory,
           const Rules& definitions) {
    std::vector<PamRule> expected;
    std::string detail;
    for (const auto& [file, rules] : definitions) {
        std::vector<PamRule> parsed;
        if (!PamConfiguration::parseRulesContent(directory / file, rules, parsed, detail)) return false;
        expected.insert(expected.end(), parsed.begin(), parsed.end());
    }
    if (expected.size() != stack.entries.size()) return false;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const auto& actual = stack.entries[i].rule;
        const auto& wanted = expected[i];
        if (actual.source != wanted.source || actual.control != wanted.control ||
            actual.module != wanted.module || actual.arguments != wanted.arguments ||
            actual.includeKind != PamIncludeKind::None) return false;
    }
    return true;
}

bool sameService(const Path& path, const std::string& candidate, const std::string& expected) {
    std::vector<PamRule> actual, wanted;
    std::string error;
    if (!PamConfiguration::parseRulesContent(path, candidate, actual, error) ||
        !PamConfiguration::parseRulesContent(path, expected, wanted, error) ||
        actual.size() != wanted.size()) return false;
    return std::equal(actual.begin(), actual.end(), wanted.begin(), [](const PamRule& a, const PamRule& b) {
        return a.group == b.group && a.control == b.control && a.module == b.module &&
            a.arguments == b.arguments && a.includeKind == b.includeKind && a.includeTarget == b.includeTarget;
    });
}

struct LoginBaseline {
    std::optional<Strategy> strategy;
    bool sssd = false;
    bool guard = false;

    bool resetsInAccount() const {
        return strategy && strategy != Strategy::Authsucc;
    }
};

std::optional<std::string> projectGuard(PamConfiguration& config, const Path& directory,
                                       const std::string& auth, std::string& error) {
    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(directory / "common-auth", auth, rules, error)) return {};
    if (std::none_of(rules.begin(), rules.end(), [](const PamRule& rule) {
        return rule.includeTarget == emptyPasswordSlot;
    })) return std::string{};
    const auto guard = trustedBytes(directory / emptyPasswordSlot, 65536);
    if (!guard) return {};
    const std::string_view text(*guard);
    const auto newline = text.find('\n');
    const auto header = text.substr(0, newline);
    constexpr std::string_view prefix = emptyPasswordActivePrefix;
    if (*guard != emptyPasswordNeutral) {
        if (newline == text.npos || header.substr(0, prefix.size()) != prefix ||
            text.substr(newline + 1) != emptyPasswordGuardRules) return {};
        const auto id = header.substr(prefix.size());
        if (id.empty() || id.front() == '0' || id.find_first_not_of("0123456789") != id.npos)
            return {};
    }
    if (!config.projectService(emptyPasswordSlot, *guard, error)) return {};
    return guard;
}

std::optional<LoginBaseline> baseline(PamEffectiveStack shared, const Path& directory,
                                      const std::string& guardBytes) {
    const bool guard = !guardBytes.empty() && guardBytes != emptyPasswordNeutral;
    if (!guardBytes.empty()) {
        if (shared.entries.empty() || shared.sourceFiles.erase(directory/emptyPasswordSlot) != 1) return {};
        const auto& entry = shared.entries.back();
        if (!entry.isSubstack() || entry.rule.source != directory/"common-auth" ||
            entry.rule.includeTarget != emptyPasswordSlot) return {};
        shared.entries.pop_back();
    }
    if (shared.sourceFiles != std::set<Path>{directory/"common-auth"}) return {};
    if (match(shared, directory, {{"common-auth", std::string(unixStock) + authEnd}}))
        return LoginBaseline{std::nullopt, false, guard};
    if (match(shared, directory, {{"common-auth",
              "auth [success=2 default=ignore] pam_unix.so nullok\n"
              "auth [success=1 default=ignore] pam_sss.so use_first_pass\n" + std::string(authEnd)}}))
        return LoginBaseline{std::nullopt, true, guard};
    for (const auto strategy : {Strategy::PreauthRequired, Strategy::PreauthRequisite, Strategy::Authsucc}) {
        const auto prefix = strategy == Strategy::PreauthRequired
            ? "auth required pam_faillock.so preauth local_users_only\n"
            : strategy == Strategy::PreauthRequisite
            ? "auth requisite pam_faillock.so preauth local_users_only\n"
            : "";
        // A preceding Primary profile selects the non-initial Unix branch
        // of Debian's profile, which adds try_first_pass.
        const auto unixRule = strategy == Strategy::Authsucc
            ? "auth [success=2 default=ignore] pam_unix.so nullok\n"
            : "auth [success=2 default=ignore] pam_unix.so nullok try_first_pass\n";
        const auto suffix = strategy == Strategy::Authsucc ? authsucc : "";
        if (match(shared, directory, {{"common-auth",
                    std::string(prefix) + unixRule + authfail + authEnd + suffix}}))
            return LoginBaseline{strategy, false, guard};
        const auto mixedUnix = strategy == Strategy::Authsucc
            ? "auth [success=3 default=ignore] pam_unix.so nullok\n"
            : "auth [success=3 default=ignore] pam_unix.so nullok try_first_pass\n";
        if (match(shared, directory, {{"common-auth", std::string(prefix) + mixedUnix +
                    "auth [success=2 default=ignore] pam_sss.so use_first_pass\n" +
                    authfail + authEnd + suffix}}))
            return LoginBaseline{strategy, true, guard};
    }
    return {};
}

std::string factorRules(const LoginBaseline& input) {
    if (!input.strategy && !input.sssd && !input.guard) return loginFactorRules();
    // Even the required baseline needs a strict preauth gate before
    // prompting or accepting a Grant. An account-phase reset is too late
    // to enforce eligibility and must remain after successful auth.
    std::string local;
    if (input.strategy) {
        local += "auth [success=ok default=die] pam_faillock.so preauth local_users_only\n"
                 "auth [success=2 auth_err=ignore default=die] pam_unix.so\n";
        local += authfail;
        local += "auth requisite pam_deny.so\n";
    } else {
        local += "auth [success=ok default=die] pam_unix.so\n";
    }
    if (input.guard) local += emptyPasswordGuardRules;
    local += "auth [success=ok default=die] pam_fic_factor.so\n";
    if (input.strategy == Strategy::Authsucc) local += authsucc;
    if (!input.sssd) return "auth [success=ignore default=die] pam_localuser.so\n" + local;
    const auto skip = std::count(local.begin(), local.end(), '\n') + 1;
    return "auth [success=ignore perm_denied=" + std::to_string(skip) +
           " default=die] pam_localuser.so\n" + local +
           "auth [success=1 default=die] pam_permit.so\n"
           "auth [success=ok default=die] pam_sss.so forward_pass\n";
}
} // namespace

const char* loginFactorRules() {
    return "auth [success=ignore default=die] pam_localuser.so\n"
           "auth [success=ok default=die] pam_unix.so\n"
           "auth [success=ok default=die] pam_fic_factor.so\n";
}

std::optional<std::string> projectSystemLoginAuth(const fic::platform::PlatformProfile& platform) {
    if (platform.pam.configDirectories.empty()) return {};
    const auto& directory = platform.pam.configDirectories.front();
    const auto source = directory / "common-auth";
    const auto bytes = trustedBytes(source, 65536);
    if (!bytes) return {};
    PamConfiguration config(platform.pam);
    PamEffectiveStack shared;
    std::string error;
    const auto guard = projectGuard(config,directory,*bytes,error);
    if (!guard) return {};
    if (!config.projectService("common-auth", *bytes, error) ||
        !config.buildEffectiveStack("common-auth", PamManagementGroup::Auth, shared, error)) return {};
    const auto stock = baseline(std::move(shared), directory, *guard);
    return stock ? std::optional(factorRules(*stock)) : std::nullopt;
}

std::string proveSystemPrivilegeAuth(const fic::platform::PlatformProfile& platform,
                                     const std::string& service, const std::string& candidate,
                                     std::string& error) {
    error = "unsupported privilege service";
    if (platform.pam.configDirectories.empty() || platform.pam.moduleDirectories.size() != 1) return {};
    const bool su = service == "su";
    const bool polkit = service == "polkit-1";
    if (!su && !polkit && service != "sudo" && service != "sudo-i") return {};
    const auto& directory = platform.pam.configDirectories.front();
    const auto path = directory / service;
    PamConfiguration config(platform.pam);
    std::string material;
    const auto project = [&](const std::string& name) {
        const auto bytes = trustedBytes(directory / name, 65536);
        if (!bytes) {
            error = "untrusted shared PAM input";
            return false;
        }
        if (!config.projectService(name, *bytes, error)) return false;
        material += fic::core::ContentDigest::sha256Hex(*bytes);
        return true;
    };
    if (!project("common-auth") || !project("common-account")) return {};
    const auto commonAuth = trustedBytes(directory/"common-auth",65536);
    if (!commonAuth) return {};
    const auto guard = projectGuard(config,directory,*commonAuth,error);
    if (!guard) return {};
    if (!guard->empty()) material += fic::core::ContentDigest::sha256Hex(*guard);
    PamEffectiveStack shared;
    if (!config.buildEffectiveStack("common-auth", PamManagementGroup::Auth, shared, error)) return {};
    const auto stock = baseline(std::move(shared), directory, *guard);
    if (!stock) {
        error = "unproven privilege auth baseline";
        return {};
    }

    const std::string session = (service == "sudo" || polkit)
        ? "common-session-noninteractive" : "common-session";
    const std::string leading = su ?
        "auth sufficient pam_rootok.so\n"
        "session required pam_env.so readenv=1\n"
        "session required pam_env.so readenv=1 envfile=/etc/default/locale\n"
        "session optional pam_mail.so nopen\n" : "";
    const std::string rules = factorRules(*stock);
    const std::string expected = polkit ?
        rules + "@include common-account\n@include common-password\n"
                "session required pam_env.so readenv=1 user_readenv=0\n"
                "session required pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0\n"
                "@include common-session-noninteractive\n" :
        leading + "session required pam_limits.so\n" + rules +
        "@include common-account\n@include " + session + "\n";
    if (!sameService(path, candidate, expected)) {
        error = "unsupported privilege service template";
        return {};
    }
    if (!project(session) ||
        (polkit && !project("common-password")) ||
        !config.projectService(service, candidate, error)) return {};
    if (su) {
        error = "unproven su-l service or pam_rootok module";
        const auto alias = trustedBytes(directory / "su-l", 65536);
        if (!alias || !sameService(directory / "su-l", *alias,
              "auth include su\naccount include su\npassword include su\n"
              "session optional pam_keyinit.so force revoke\nsession include su\n") ||
            !config.projectService("su-l", *alias, error)) return {};
        material += fic::core::ContentDigest::sha256Hex(*alias);
        std::error_code ec;
        const auto moduleDirectory = std::filesystem::canonical(platform.pam.moduleDirectories.front(), ec);
        if (ec) return {};
        const auto rootok = trustedBytes(moduleDirectory / "pam_rootok.so", 16 * 1024 * 1024);
        if (!rootok) {
            error = "untrusted pam_rootok module";
            return {};
        }
        material += fic::core::ContentDigest::sha256Hex(*rootok);
    }
    for (const auto& client : su ? std::vector<std::string>{"su", "su-l"} :
                                  std::vector<std::string>{service}) {
        PamEffectiveStack auth, account;
        if (!config.buildEffectiveStack(client, PamManagementGroup::Auth, auth, error) ||
            !config.buildEffectiveStack(client, PamManagementGroup::Account, account, error)) return {};
        if (!match(auth, directory, {{service.c_str(),
                std::string(su ? "auth sufficient pam_rootok.so\n" : "") + rules}})) {
            error = "unsupported effective privilege auth stack";
            return {};
        }
        if (!proveSystemMfaV2AuthenticationPaths(auth, platform.pam, path, stock->sssd, error, stock->strategy) ||
            (stock->resetsInAccount() && !proveAccountLockoutReachability(account, platform.pam, error))) return {};
    }
    return fic::core::ContentDigest::sha256Hex(service + candidate + material);
}

std::optional<SystemLoginTopology> verifySystemLoginTopology(
    const fic::platform::PlatformProfile& platform, const Path& nsswitch, std::string& error, const std::string* projectedLogin) {
    const auto fail = [&](const char* reason) -> std::optional<SystemLoginTopology> {
        error = reason;
        return {};
    };
    if (geteuid() != 0 || platform.id != "debian-13" ||
        platform.pam.configDirectories.empty() || platform.pam.moduleDirectories.size() != 1)
        return fail("unsupported System login platform");
    const auto& directory = platform.pam.configDirectories.front();
    const auto nss = trustedBytes(nsswitch, 65536);
    if (!nss) return fail("untrusted NSS configuration");

    PamConfiguration config(platform.pam);
    std::map<Path, std::string> inputs{{nsswitch, *nss}};
    const auto capture = [&](const Path& path, std::uintmax_t size) {
        auto bytes = trustedBytes(path, size);
        if (!bytes) return false;
        auto [it, inserted] = inputs.try_emplace(path, *bytes);
        return inserted || it->second == *bytes;
    };
    // Resolve the effective graph from the exact bytes included in the proof.
    // Additional source files do not belong to this closed login topology.
    std::set<Path> sources;
    for (const auto* name : {"login", "common-auth", "common-account", "common-session", "common-password"}) {
        const auto path = directory / name;
        if (!capture(path, 65536)) return fail("untrusted PAM source");
        if (projectedLogin && path == directory / "login") inputs.at(path) = *projectedLogin;
        if (!config.projectService(name, inputs.at(path), error)) return {};
        sources.insert(path);
    }
    const auto guard = projectGuard(config,directory,inputs.at(directory/"common-auth"),error);
    if (!guard) return fail("unproven independent empty-password guard");
    if (!guard->empty()) inputs.emplace(directory/emptyPasswordSlot,*guard);
    PamEffectiveStack auth, account, session, password;
    if (!config.buildEffectiveStack("login", PamManagementGroup::Auth, auth, error) ||
        !config.buildEffectiveStack("login", PamManagementGroup::Account, account, error) ||
        !config.buildEffectiveStack("login", PamManagementGroup::Session, session, error) ||
        !config.buildEffectiveStack("login", PamManagementGroup::Password, password, error)) return {};
    const bool inlineFactor = !auth.sourceFiles.count(directory / "common-auth");
    if (inlineFactor) sources.erase(directory / "common-auth");
    for (const auto* stack : {&auth, &account, &session, &password})
        if (stack->sourceFiles != sources) return fail("unsupported login include domain");
    const auto* factorSource = inlineFactor ? "login" : "common-auth";
    LoginBaseline stock;
    if (inlineFactor) {
        PamEffectiveStack shared;
        if (!config.buildEffectiveStack("common-auth", PamManagementGroup::Auth, shared, error))
            return fail("unproven shared auth source");
        const auto checked = baseline(std::move(shared), directory, *guard);
        if (!checked) return fail("unsupported shared auth baseline");
        stock = *checked;
    }
    if (!supportedIdentity(*nss, stock.sssd)) return fail("unproven passwd and shadow sources");
    if (!match(auth, directory, {
            {"login", "auth optional pam_faildelay.so delay=3000000\n"
                      "auth requisite pam_nologin.so\n"},
            {factorSource, factorRules(stock)},
            {"login", "auth optional pam_group.so\n"}}))
        return fail("unsupported effective login auth stack");
    if (stock.strategy && !capture(nsswitch.parent_path() / "security/faillock.conf", 65536))
        return fail("untrusted faillock configuration");
    if (!match(account, directory, {
            {"common-account", std::string(stock.resetsInAccount() ? accountReset : "") +
                               "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
                               "account requisite pam_deny.so\n"
                               "account required pam_permit.so\n" +
                               (stock.sssd ? "account sufficient pam_localuser.so\n"
                                "account [default=bad success=ok user_unknown=ignore] pam_sss.so\n" : "")}}))
        return fail("unsupported effective login account stack");
    if (!match(session, directory, {
            {"login", "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
                      "session required pam_loginuid.so\n"
                      "session optional pam_motd.so motd=/run/motd.dynamic\n"
                      "session optional pam_motd.so noupdate\n"
                      "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
                      "session required pam_env.so readenv=1\n"
                      "session required pam_env.so readenv=1 envfile=/etc/default/locale\n"
                      "session required pam_limits.so\n"
                      "session optional pam_mail.so standard\n"
                      "session optional pam_keyinit.so force revoke\n"},
            {"common-session", "session [default=1] pam_permit.so\n"
                               "session requisite pam_deny.so\n"
                               "session required pam_permit.so\n"
                               "session optional pam_umask.so\n"
                               "session required pam_unix.so\n" +
                               std::string(stock.sssd ? "session optional pam_sss.so\n" : "")}}))
        return fail("unsupported effective login session stack");
    if (!match(password, directory, {
            {"common-password", std::string(stock.sssd
                ? "password [success=2 default=ignore] pam_unix.so obscure yescrypt\n"
                  "password sufficient pam_sss.so use_authtok\n"
                : "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n") +
                "password requisite pam_deny.so\npassword required pam_permit.so\n"}}))
        return fail("unsupported effective login password stack");
    if (stock.resetsInAccount() && !proveAccountLockoutReachability(account, platform.pam, error))
        return {};
    if (!proveSystemMfaV2AuthenticationPaths(auth, platform.pam, directory / factorSource, stock.sssd, error,
                                            stock.strategy))
        return {};

    std::error_code ec;
    const auto moduleDirectory = std::filesystem::canonical(platform.pam.moduleDirectories.front(), ec);
    if (ec) return fail("unprovable PAM module directory");
    for (const auto* stack : {&auth, &account, &session, &password}) {
        for (const auto& entry : stack->entries) {
            const auto module = moduleDirectory / entry.rule.module;
            if (!inputs.count(module) && !capture(module, 16 * 1024 * 1024))
                return fail("untrusted PAM module");
        }
    }
    std::string material = "FIC Debian 13 System login v2\n";
    for (const auto& [path, bytes] : inputs) {
        const auto name = path.string();
        const auto hash = fic::core::ContentDigest::sha256Hex(bytes);
        if (hash.empty()) return fail("cannot fingerprint PAM input");
        material += std::to_string(name.size()) + ":" + name + hash;
    }
    auto digest = fic::core::ContentDigest::sha256Hex(material);
    if (digest.empty()) return fail("cannot fingerprint login graph");
    error.clear();
    return SystemLoginTopology{std::move(digest), inlineFactor};
}

} // namespace fic::identity::pam::mfa_v2
