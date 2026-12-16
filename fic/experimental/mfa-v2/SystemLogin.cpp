#include "SystemLogin.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <algorithm>
#include <array>
#include <nlohmann/json.hpp>
#include <syslog.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2::admin {
namespace {
using Path = std::filesystem::path;
using Json = nlohmann::json;
using fic::core::SecureStateReadStatus;

const Path login = "/etc/pam.d/login";
const Path nss = "/etc/nsswitch.conf";
const Path vendorPolkit = "/usr/lib/pam.d/polkit-1";
const std::array<std::string_view, 5> routes{"login", "su", "sudo", "sudo-i", "polkit-1"};

Path serviceFile(const std::string& service) {
    return login.parent_path() / service;
}

std::vector<std::string> installedRoutes() {
    std::vector<std::string> result{"login"};
    if (std::filesystem::exists("/usr/bin/su")) result.emplace_back("su");
    if (std::filesystem::exists("/usr/bin/sudo")) {
        result.emplace_back("sudo");
        result.emplace_back("sudo-i");
    }
    if (std::filesystem::exists("/usr/libexec/polkit-agent-helper-1")) result.emplace_back("polkit-1");
    return result;
}

fic::platform::PlatformProfile platform() {
    auto profile = fic::platform::makeBuildPlatformProfile();
    profile.pam.configDirectories = {login.parent_path()};
    profile.pam.moduleDirectories = {"/usr/lib/" FIC_SYSTEM_MULTIARCH "/security"};
    return profile;
}

fic::core::SecureStateReadResult readFile(const Path& path, bool secret = false) {
    std::string detail;
    const int dir = fic::core::openRootControlledDirectory(path.parent_path(), detail);
    if (dir < 0) return {};
    close(dir);
    fic::core::SecureStateFileExpectation expectation;
    expectation.owner = expectation.group = 0;
    expectation.exactMode = secret ? 0600 : 0644;
    expectation.requireSingleLink = true;
    return fic::core::readSecureFileBounded(path, expectation, 65536);
}

std::optional<std::string> project(const std::string& source, std::string_view rules) {
    // Preserve every byte outside the single canonical common-auth include.
    // The topology verifier separately admits the effective stock common-auth.
    const std::string include = "\n@include common-auth\n";
    auto offset = source.find(include);
    if (offset == source.npos || source.find(include, offset + 1) != source.npos)
        return {};
    auto candidate = source;
    candidate.replace(offset + 1, include.size() - 1, rules);
    return candidate;
}

std::optional<std::string> project(const std::string& source) {
    const auto rules = projectSystemLoginAuth(platform());
    return rules ? project(source, *rules) : std::nullopt;
}

std::string prove(const std::string& service, const std::string& candidate, std::string& detail,
                  const std::string* earlierFaillockConfig = nullptr) {
    if (service != "login") return proveSystemPrivilegeAuth(platform(), service, candidate, detail);
    auto topology = verifySystemLoginTopology(platform(), nss, detail, &candidate, earlierFaillockConfig);
    return topology && topology->loginOnly ? topology->digest : std::string{};
}

Path witness(const Path& root, std::uint64_t id, const std::string& service) {
    return root / ("system-login-" + std::to_string(id) + (service == "login" ? "" : "-" + service));
}

Path scopeFile(const Path& root, std::uint64_t id) {
    return root / ("system-scope-" + std::to_string(id));
}

std::uint64_t persistentInode(const AtomicTargetState& state) {
    // In the trusted PAM directory, durable ownership binds the inode and
    // exact bytes. The kernel may assign a different st_dev after reboot.
    // AtomicFileWriter still compares the complete current target state.
    return state.identity.inode;
}

std::optional<Json> loadWitness(const Path& path) {
    const auto file = readFile(path, true);
    if (file.status != SecureStateReadStatus::Proven) return {};
    auto record = Json::parse(file.content, nullptr, false);
    if (!record.is_object() || !record.contains("original") || !record["original"].is_string() ||
        !record.contains("source") || !record["source"].is_number_unsigned() ||
        !record.contains("target") || !record["target"].is_number_unsigned()) return {};
    if (record.contains("published") && !record["published"].is_string()) return {};
    return record;
}

std::optional<std::string> publishedBytes(const Json& receipt) {
    if (receipt.contains("published")) return receipt.at("published").get<std::string>();
    return project(receipt.at("original").get<std::string>(), loginFactorRules());
}

bool saveWitness(const Path& path, const Json& value) {
    const auto current = readFile(path, true);
    AtomicWriteOptions options;
    options.fileOwner = options.fileGroup = 0;
    options.fileMode = 0600;
    options.rejectSymlink = true;
    if (current.status == SecureStateReadStatus::Missing)
        options.createIfMissing = options.exclusiveCreate = true;
    else if (current.status == SecureStateReadStatus::Proven)
        options.expectedTargetState = current.targetState;
    else return false;
    return AtomicFileWriter::write(path, value.dump(), options);
}

std::optional<std::vector<std::string>> scope(const Path& root, std::uint64_t id) {
    const auto file = readFile(scopeFile(root,id), true);
    if (file.status == SecureStateReadStatus::Missing) {
        // Only the original login-only format was written without a scope.
        // Missing scope must never forget partially published routes.
        for (auto name : routes) {
            if (name == "login") continue;
            if (readFile(witness(root,id,std::string(name)),true).status != SecureStateReadStatus::Missing)
                return {};
        }
        return std::vector<std::string>{"login"};
    }
    if (file.status != SecureStateReadStatus::Proven) return {};
    const auto json = Json::parse(file.content, nullptr, false);
    if (!json.is_array() || json.empty() || json.size() > routes.size() || json.front() != "login")
        return {};
    std::vector<std::string> scope;
    for (const auto& entry : json) {
        if (!entry.is_string()) return {};
        const auto name = entry.get<std::string>();
        if (!std::count(routes.begin(), routes.end(), name) ||
            std::count(scope.begin(), scope.end(), name)) return {};
        scope.push_back(name);
    }
    return scope;
}

bool activateService(const Path& root, std::uint64_t id, const std::string& service) {
    const auto target = serviceFile(service);
    const auto receipt = witness(root,id,service);
    const auto current = readFile(target);
    const bool create = current.status == SecureStateReadStatus::Missing && service == "polkit-1";
    const auto original = create ? readFile(vendorPolkit) : current;
    if (original.status != SecureStateReadStatus::Proven) return false;
    const auto prior = loadWitness(receipt);
    std::string detail;
    if (!create && prior && publishedBytes(*prior) == current.content) {
        return prior->at("target") == persistentInode(current.targetState) &&
            !prove(service,current.content,detail).empty() &&
            AtomicFileWriter::ensureTargetDurableIfCurrentState(target,current.targetState);
    }
    const auto candidate = project(original.content);
    const auto source = create ? 0 : persistentInode(current.targetState);
    if (!candidate || prove(service,*candidate,detail).empty()) return false;
    if (prior && (prior->at("original") != original.content || publishedBytes(*prior) != candidate ||
                  prior->at("source") != source)) return false;
    if (!prior && readFile(receipt,true).status != SecureStateReadStatus::Missing) return false;
    AtomicWriteOptions options;
    if (create) {
        options.createIfMissing = options.exclusiveCreate = true;
        options.fileOwner = options.fileGroup = 0;
        options.fileMode = 0644;
    } else {
        options.expectedTargetState = current.targetState;
    }
    options.rejectSymlink = true;
    options.beforePublish = [&](const AtomicTargetState& prepared, std::string&) {
        return saveWitness(receipt, {{"original",original.content}, {"published",*candidate},
                                     {"source",source},
                                     {"target",persistentInode(prepared)}});
    };
    return AtomicFileWriter::write(target,*candidate,options);
}

bool deactivateService(const Path& root, std::uint64_t id, const std::string& service) {
    const auto target = serviceFile(service);
    const auto path = witness(root,id,service);
    const auto receipt = readFile(path,true);
    const auto current = readFile(target);
    const auto prior = loadWitness(path);
    const bool created = service == "polkit-1" && prior && prior->at("source") == 0;
    if (service == "polkit-1" && current.status == SecureStateReadStatus::Missing &&
        (created || receipt.status == SecureStateReadStatus::Missing))
        return AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(target);
    if (current.status != SecureStateReadStatus::Proven) return false;
    if (receipt.status == SecureStateReadStatus::Missing)
        return project(current.content, loginFactorRules()).has_value();
    if (!prior) return false;
    const auto before = prior->at("original").get<std::string>();
    if (!created && current.content == before)
        return AtomicFileWriter::ensureTargetDurableIfCurrentState(target,current.targetState);
    const auto candidate = publishedBytes(*prior);
    if (!candidate || *candidate != current.content ||
        prior->at("target") != persistentInode(current.targetState)) return false;
    if (created) {
        AtomicRemoveResult removed;
        return AtomicFileWriter::removeIfCurrentState(target,current.targetState,nullptr,&removed) &&
            removed.removed && removed.durabilityConfirmed;
    }
    AtomicWriteOptions options;
    options.expectedTargetState = current.targetState;
    options.rejectSymlink = true;
    if (!AtomicFileWriter::write(target,before,options)) return false;
    const auto restored = readFile(target);
    return restored.status == SecureStateReadStatus::Proven && restored.content == before;
}
}

const PolicyRef SystemLogin::policy{"IDENTITY_ACCESS","PAM","mfa_v2_system_login"};

bool SystemLogin::owns(const rollback::MutationRecord& owner) {
    const auto* undo = std::get_if<rollback::UndoDisablePamCapability>(&owner.undo.payload);
    return owner.policy == policy && owner.resource == "capability/mfa_v2_system_login" &&
        owner.undo.backend == rollback::MutationBackend::Pam && undo &&
        undo->capability == "mfa_v2_system_login" &&
        undo->topology == rollback::PamTopologyKind::ExperimentalSystemLogin &&
        undo->activationIdentifiers == std::vector<std::string>{"fic-mfa-v2-login"};
}

bool SystemLogin::preflight() {
    for (const auto& service : installedRoutes()) {
        auto current = readFile(serviceFile(service));
        if (current.status == SecureStateReadStatus::Missing && service == "polkit-1")
            current = readFile(vendorPolkit);
        if (current.status != SecureStateReadStatus::Proven) return false;
        const auto candidate = project(current.content);
        std::string detail = "missing canonical common-auth include or unsupported baseline";
        if (!candidate || prove(service,*candidate,detail).empty()) {
            syslog(LOG_NOTICE, "FIC System MFA v2 preflight %s: %s", service.c_str(), detail.c_str());
            return false;
        }
    }
    return true;
}

std::optional<SystemLoginTopology> SystemLogin::currentLogin() {
    std::string detail;
    return verifySystemLoginTopology(platform(),nss,detail);
}

std::string SystemLogin::graph(const Path& root, std::uint64_t id, const std::string* earlierFaillockConfig) {
    const auto services = scope(root,id);
    if (!services) return {};
    std::string graph;
    for (const auto& service : *services) {
        const auto target = serviceFile(service);
        const auto previous = loadWitness(witness(root,id,service));
        const auto current = readFile(target);
        if (!previous || current.status != SecureStateReadStatus::Proven ||
            previous->at("target") != persistentInode(current.targetState) ||
            publishedBytes(*previous) != current.content ||
            !AtomicFileWriter::ensureTargetDurableIfCurrentState(target,current.targetState)) return {};
        std::string detail;
        const auto digest = prove(service,current.content,detail,earlierFaillockConfig);
        if (digest.empty()) return {};
        graph += digest;
    }
    return graph;
}

bool SystemLogin::enabled(const Path& root, std::uint64_t id) {
    return !graph(root,id).empty();
}

bool SystemLogin::activate(const Path& root, std::uint64_t id) {
    const auto plan = scopeFile(root,id);
    if (readFile(plan,true).status == SecureStateReadStatus::Missing &&
        readFile(witness(root,id,"login"),true).status == SecureStateReadStatus::Missing) {
        if (!preflight() || !saveWitness(plan,installedRoutes())) return false;
    }
    const auto services = scope(root,id);
    if (!services) return false;
    for (const auto& service : *services)
        if (!activateService(root,id,service)) return false;
    return enabled(root,id);
}

bool SystemLogin::deactivate(const Path& root, std::uint64_t id) {
    const auto services = scope(root,id);
    if (!services) return false;
    for (auto service = services->rbegin(); service != services->rend(); ++service)
        if (!deactivateService(root,id,*service)) return false;
    return true;
}

bool SystemLogin::covers(const Path& root, std::uint64_t id, const std::string& service) {
    const auto services = scope(root,id);
    return services && std::count(services->begin(), services->end(), service == "su-l" ? "su" : service);
}
} // namespace fic::identity::pam::mfa_v2::admin
