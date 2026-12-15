#include "SystemLoginTopology.h"

#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>

#include <map>
#include <sstream>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
using Path = std::filesystem::path;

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

bool filesIdentity(const std::string& config) {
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
        std::string source, extra;
        if (++seen[database] != 1 || !(fields >> source) || source != "files" || (fields >> extra))
            return false;
    }
    return seen["passwd"] == 1 && seen["shadow"] == 1;
}

bool match(const PamEffectiveStack& stack, const Path& directory,
           const std::vector<std::pair<const char*, const char*>>& definitions) {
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
} // namespace

const char* loginFactorRules() {
    return "auth [success=ignore default=die] pam_localuser.so\n"
           "auth [success=ok default=die] pam_unix.so\n"
           "auth [success=ok default=die] pam_fic_factor.so\n";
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
    if (!nss || !filesIdentity(*nss)) return fail("unproven files-only passwd and shadow sources");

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
    if (!match(auth, directory, {
            {"login", "auth optional pam_faildelay.so delay=3000000\n"
                      "auth requisite pam_nologin.so\n"},
            {factorSource, loginFactorRules()},
            {"login", "auth optional pam_group.so\n"}}))
        return fail("unsupported effective login auth stack");
    if (inlineFactor) {
        PamEffectiveStack shared;
        if (!config.buildEffectiveStack("common-auth", PamManagementGroup::Auth, shared, error) ||
            !match(shared, directory, {
                {"common-auth", "auth [success=1 default=ignore] pam_unix.so nullok\n"
                                "auth requisite pam_deny.so\n"
                                "auth required pam_permit.so\n"}}))
            return fail("unsupported shared auth baseline");
    }
    if (!match(account, directory, {
            {"common-account", "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
                               "account requisite pam_deny.so\n"
                               "account required pam_permit.so\n"}}))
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
                               "session required pam_unix.so\n"}}))
        return fail("unsupported effective login session stack");
    if (!match(password, directory, {
            {"common-password", "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n"
                                "password requisite pam_deny.so\n"
                                "password required pam_permit.so\n"}}))
        return fail("unsupported effective login password stack");
    if (!proveSystemMfaV2AuthenticationPaths(auth, platform.pam, directory / factorSource, false, error))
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
