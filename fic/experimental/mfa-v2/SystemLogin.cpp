#include "SystemLogin.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <nlohmann/json.hpp>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2::admin {
namespace {
using Path = std::filesystem::path;
using Json = nlohmann::json;
using fic::core::SecureStateReadStatus;

const Path login = "/etc/pam.d/login";
const Path nss = "/etc/nsswitch.conf";

fic::platform::PlatformProfile platform() {
    fic::platform::PlatformProfile profile;
    profile.id = "debian-13";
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

std::optional<std::string> project(const std::string& source) {
    // Preserve every byte outside the single canonical common-auth include.
    // The topology verifier separately admits the effective stock common-auth.
    const std::string include = "\n@include common-auth\n";
    auto offset = source.find(include);
    if (offset == source.npos || source.find(include, offset + 1) != source.npos)
        return {};
    auto candidate = source;
    candidate.replace(offset + 1, include.size() - 1, loginFactorRules());
    return candidate;
}

std::string prove(const std::string* candidate = nullptr) {
    std::string detail;
    auto topology = verifySystemLoginTopology(platform(), nss, detail, candidate);
    return topology && topology->loginOnly ? topology->digest : std::string{};
}

Path witness(const Path& root, std::uint64_t id) {
    return root / ("system-login-" + std::to_string(id));
}

std::uint64_t persistentInode(const AtomicTargetState& state) {
    // In the trusted PAM directory, durable ownership binds the inode and
    // exact bytes. The kernel may assign a different st_dev after reboot.
    // AtomicFileWriter still compares the complete current target state.
    return state.identity.inode;
}

std::optional<Json> loadWitness(const Path& root, std::uint64_t id) {
    const auto file = readFile(witness(root,id), true);
    if (file.status != SecureStateReadStatus::Proven) return {};
    auto record = Json::parse(file.content, nullptr, false);
    if (!record.is_object() || !record.contains("original") || !record["original"].is_string() ||
        !record.contains("source") || !record["source"].is_number_unsigned() ||
        !record.contains("target") || !record["target"].is_number_unsigned()) return {};
    return record;
}

bool saveWitness(const Path& root, std::uint64_t id, const Json& value) {
    const auto path = witness(root,id);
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
    const auto current = readFile(login);
    if (current.status != SecureStateReadStatus::Proven) return false;
    const auto candidate = project(current.content);
    return candidate && !prove(&*candidate).empty();
}

std::string SystemLogin::graph(const Path& root, std::uint64_t id) {
    const auto previous = loadWitness(root,id);
    const auto current = readFile(login);
    if (!previous || current.status != SecureStateReadStatus::Proven ||
        previous->at("target") != persistentInode(current.targetState)) return {};
    const auto candidate = project(previous->at("original").get<std::string>());
    if (!candidate || *candidate != current.content) return {};
    if (!AtomicFileWriter::ensureTargetDurableIfCurrentState(login, current.targetState)) return {};
    return prove();
}

bool SystemLogin::enabled(const Path& root, std::uint64_t id) {
    return !graph(root,id).empty();
}

bool SystemLogin::activate(const Path& root, std::uint64_t id) {
    if (enabled(root,id)) return true;
    const auto current = readFile(login);
    if (current.status != SecureStateReadStatus::Proven) return false;
    auto candidate = project(current.content);
    if (!candidate || prove(&*candidate).empty()) return false;
    const auto prior = loadWitness(root,id);
    if (prior && (prior->at("original") != current.content ||
                  prior->at("source") != persistentInode(current.targetState))) return false;
    if (!prior && readFile(witness(root,id), true).status != SecureStateReadStatus::Missing) return false;

    AtomicWriteOptions options;
    options.expectedTargetState = current.targetState;
    options.rejectSymlink = true;
    options.beforePublish = [&](const AtomicTargetState& target, std::string&) {
        return saveWitness(root,id, {{"original",current.content}, {"source",persistentInode(current.targetState)},
                                     {"target",persistentInode(target)}});
    };
    return AtomicFileWriter::write(login,*candidate,options) && enabled(root,id);
}

bool SystemLogin::deactivate(const Path& root, std::uint64_t id) {
    const auto receipt = readFile(witness(root,id), true);
    const auto current = readFile(login);
    if (current.status != SecureStateReadStatus::Proven) return false;
    // No inode receipt means activation never reached rename.
    if (receipt.status == SecureStateReadStatus::Missing) return project(current.content).has_value();
    const auto prior = loadWitness(root,id);
    if (!prior) return false;
    const auto before = prior->at("original").get<std::string>();
    if (current.content == before)
        return AtomicFileWriter::ensureTargetDurableIfCurrentState(login,current.targetState);
    const auto candidate = project(before);
    if (!candidate || *candidate != current.content ||
        prior->at("target") != persistentInode(current.targetState)) return false;
    AtomicWriteOptions options;
    options.expectedTargetState = current.targetState;
    options.rejectSymlink = true;
    if (!AtomicFileWriter::write(login,before,options)) return false;
    const auto restored = readFile(login);
    return restored.status == SecureStateReadStatus::Proven && restored.content == before;
}
} // namespace fic::identity::pam::mfa_v2::admin
