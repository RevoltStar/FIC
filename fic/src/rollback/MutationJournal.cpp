#include "rollback/MutationJournal.h"
#include "rollback/AltGroupResources.h"
#include "rollback/SssdJournalPayload.h"
#include "rollback/SssdDisableProof.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/integrity/ContentDigest.h>
#include <modules/dac/sudo/SudoersDisabledWrapper.h>
#include <modules/dac/sudo/SudoersScopedDefaultsTransaction.h>
#include <modules/identity_access/pam/PamProviderManagedBlock.h>
#include <modules/identity_access/shared/login_defs/IdentityLoginDefsPolicySpec.h>
#include <modules/oss/grub/GrubManagedBlock.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <limits>
#include <stdexcept>
#include <map>
#include <set>
#include <system_error>
#include <utility>

#include <sys/types.h>

namespace fic::rollback {

bool validateSudoGlobalDefaultPayload(const UndoReleaseSudoGlobalDefault& payload,
                                      std::string& error) {
    if ((payload.addedSeparator && (payload.separatorPrefixDigest.size() != 64 ||
         !std::all_of(payload.separatorPrefixDigest.begin(), payload.separatorPrefixDigest.end(),
                      [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))) ||
        (!payload.addedSeparator && !payload.separatorPrefixDigest.empty())) {
        error = "Invalid SUDO include separator provenance";
        return false;
    }
    const auto validLine = [&](const std::string& line) {
        if (payload.key == "exempt_group") return line == "Defaults !exempt_group";
        if (payload.key == "env_reset")
            return line == "Defaults " + payload.key || line == "Defaults !" + payload.key;
        const std::string prefix = "Defaults " + payload.key + "=";
        if (line.compare(0, prefix.size(), prefix) != 0 || line.size() == prefix.size()) return false;
        const std::string value = line.substr(prefix.size());
        if (payload.key == "passwd_tries" || payload.key == "timestamp_timeout")
            return std::all_of(value.begin(), value.end(), [](unsigned char c) { return c >= '0' && c <= '9'; });
        if (payload.key != "secure_path") return false;
        // No additional assignment, scoped selector, comment or continuation
        // may be smuggled into an ownership proof. Native syntax and the
        // policy's secure-path validator still run independently.
        return value.find_first_of("\r\n,=#\\") == std::string::npos &&
            value.find('\0') == std::string::npos;
    };
    if (!fic::sudoers::isCanonicalSudoWrapperId(payload.containerId) ||
        !validLine(payload.appliedLine) ||
        (!payload.previousLine.empty() && !validLine(payload.previousLine))) {
        error = "Invalid SUDO global ownership payload";
        return false;
    }
    return true;
}

bool validateSudoAuthenticationPayload(const UndoReleaseSudoAuthentication& payload, std::string& error) {
    auto validate = [&](const auto& proofs) {
        std::set<std::string> ids;
        for (const auto& proof : proofs) {
            if (!fic::sudoers::isCanonicalSudoWrapperId(proof.wrapperId) ||
                !fic::sudoers::isCanonicalSudoProofPath(proof.canonicalPath) ||
                !fic::core::ContentDigest::isCanonicalSha256Hex(proof.originalDigest) ||
                !fic::core::ContentDigest::isCanonicalSha256Hex(proof.replacementDigest) ||
                !ids.insert(proof.wrapperId).second) return false;
        }
        return true;
    };
    if (payload.targetProofs.empty() || !validate(payload.previousProofs) || !validate(payload.targetProofs)) {
        error = "Invalid SUDO authentication ownership proofs"; return false;
    }
    for (const auto& proof : payload.previousProofs)
        if (std::find(payload.targetProofs.begin(), payload.targetProofs.end(), proof) == payload.targetProofs.end()) {
            error = "Authentication refresh would orphan previous ownership"; return false;
        }
    return true;
}

bool validateSudoGlobalRecord(const MutationRecord& record, std::string& error) {
    if (const auto* auth = std::get_if<UndoReleaseSudoAuthentication>(&record.undo.payload)) {
        if (record.undo.backend != MutationBackend::Sudo || record.policy.moduleName != "DAC" ||
            record.policy.submoduleName != "SudoEdit" || record.policy.policyName != fic::sudoers::kAuthenticationPolicy ||
            record.resource != fic::sudoers::kAuthenticationResource) {
            error = "SUDO authentication record identity mismatch"; return false;
        }
        return validateSudoAuthenticationPayload(*auth, error);
    }
    const auto* payload = std::get_if<UndoReleaseSudoGlobalDefault>(&record.undo.payload);
    if (!payload) return true;
    const std::map<std::string, std::string> policies{
        {"env_reset", "sudo_env_reset"}, {"passwd_tries", "sudo_passwd_tries"},
        {"secure_path", "sudo_securepath"}, {"timestamp_timeout", "sudo_timeout"},
        {"exempt_group", "sudo_exempt_group_disable"}};
    const auto route = policies.find(payload->key);
    if (route == policies.end() || record.undo.backend != MutationBackend::Sudo ||
        record.policy.moduleName != "DAC" || record.policy.submoduleName != "SudoEdit" ||
        record.policy.policyName != route->second || record.resource != payload->key) {
        error = "SUDO global record identity does not match ownership";
        return false;
    }
    return validateSudoGlobalDefaultPayload(*payload, error);
}

// Write/read parity validators for the SUDO scoped-Defaults payload: the writer
// must never persist a record the loader would reject.
bool validateSudoScopedDefaultsProof(
    const SudoScopedDefaultsWrapperProof& proof, std::string& error) {
    if (proof.wrapperId.empty()) {
        error = "SUDO scoped wrapper proof requires a non-empty wrapper id";
        return false;
    }
    if (!fic::sudoers::isCanonicalSudoWrapperId(proof.wrapperId)) {
        error = "SUDO scoped wrapper id has a non-canonical form: '" +
            proof.wrapperId + "'";
        return false;
    }
    if (!fic::sudoers::isCanonicalSudoProofPath(proof.canonicalPath)) {
        error = "SUDO scoped wrapper proof requires a canonical absolute path, "
                "got: '" + proof.canonicalPath + "'";
        return false;
    }
    if (!fic::core::ContentDigest::isCanonicalSha256Hex(proof.payloadDigest)) {
        error = "SUDO scoped wrapper proof requires a canonical sha256 payload "
                "digest, got: '" + proof.payloadDigest + "'";
        return false;
    }
    return true;
}

bool validateProofSetUnique(
    const std::vector<SudoScopedDefaultsWrapperProof>& proofs,
    const char* label,
    std::string& error) {
    std::set<std::string> seen;
    for (const SudoScopedDefaultsWrapperProof& proof : proofs) {
        if (!validateSudoScopedDefaultsProof(proof, error)) {
            return false;
        }
        if (!seen.insert(proof.wrapperId).second) {
            error = std::string(label) + " contains a duplicate wrapper id: '" +
                proof.wrapperId + "'";
            return false;
        }
    }
    return true;
}

bool validateSudoScopedDefaultsUndoPayload(
    const UndoReleaseSudoScopedDefaults& payload, std::string& error) {
    if (payload.policyName != fic::sudoers::kScopedDefaultsPolicyName) {
        error = "SUDO scoped defaults payload policy mismatch: expected '" +
            std::string(fic::sudoers::kScopedDefaultsPolicyName) + "', got '" +
            payload.policyName + "'";
        return false;
    }
    if (!validateProofSetUnique(payload.previousProofs, "previous_proofs",
                                error) ||
        !validateProofSetUnique(payload.targetProofs, "target_proofs", error)) {
        return false;
    }
    // A refresh GROWS the ownership set: every wrapper FIC owned BEFORE the
    // transition (previous) must still be owned AFTER it (target). A previous
    // proof missing from the target set would silently orphan a live wrapper,
    // so it is refused rather than guessed.
    std::map<std::string, std::pair<std::string, std::string>> targetById;
    for (const SudoScopedDefaultsWrapperProof& proof : payload.targetProofs) {
        targetById.emplace(
            proof.wrapperId,
            std::make_pair(proof.canonicalPath, proof.payloadDigest));
    }
    for (const SudoScopedDefaultsWrapperProof& proof : payload.previousProofs) {
        const auto found = targetById.find(proof.wrapperId);
        if (found == targetById.end()) {
            error = "wrapper id '" + proof.wrapperId +
                "' is claimed as previously owned but is absent from the "
                "target proofs; FIC would orphan a live wrapper (fail closed)";
            return false;
        }
        if (found->second !=
            std::make_pair(proof.canonicalPath, proof.payloadDigest)) {
            error = "wrapper id '" + proof.wrapperId +
                "' carries a different path or digest in previous and target "
                "proofs (fail closed)";
            return false;
        }
    }
    // A record that claims ownership must actually prove at least one wrapper;
    // an empty target set cannot legitimately coexist with non-empty previous.
    if (payload.previousProofs.empty() && payload.targetProofs.empty()) {
        error = "SUDO scoped-defaults record must prove at least one wrapper "
                "(fail closed)";
        return false;
    }
    return true;
}

// True when both sides of a refresh transition are identical: an unresolved
// Prepared record may only be re-prepared with the EXACT same transition.
bool sameSudoScopedDefaultsTransition(
    const UndoReleaseSudoScopedDefaults& left,
    const UndoReleaseSudoScopedDefaults& right) {
    return left.policyName == right.policyName &&
        left.previousProofs == right.previousProofs &&
        left.targetProofs == right.targetProofs;
}
namespace {

using nlohmann::json;

// PAM managed-block grammar helpers (identity/suppression tokens, canonical
// bodies) live in fic::identity::pam.
using fic::identity::pam::isValidPamProviderSuppressionId;

std::int64_t currentEpochSeconds() {
    return static_cast<std::int64_t>(::time(nullptr));
}

// Test-only seam storage (see setLoadAfterCaptureHookForTests(),
// setBeforeVirginJournalInstallHookForTests() and
// setBeforeFinalJournalProofHookForTests()).
std::function<void()>& loadAfterCaptureHook() {
    static std::function<void()> hook;
    return hook;
}

std::function<void()>& beforeVirginJournalInstallHook() {
    static std::function<void()> hook;
    return hook;
}

std::function<void()>& beforeFinalJournalProofHook() {
    static std::function<void()> hook;
    return hook;
}

std::function<bool(MutationId, MutationStatus, std::string&)>& statusHook() {
    static std::function<bool(MutationId, MutationStatus, std::string&)> hook;
    return hook;
}

bool validScopeCheckpoint(const ScopeTransitionCheckpoint& checkpoint,
                          std::string& error) {
    const std::set<std::string> known{"FLY", "GNOME", "KDE", "XFCE", "LXQT", "SDDM", "GDM", "LIGHTDM"};
    const auto valid = [&](const std::vector<std::string>& scope) {
        return std::is_sorted(scope.begin(), scope.end()) &&
            std::adjacent_find(scope.begin(), scope.end()) == scope.end() &&
            std::all_of(scope.begin(), scope.end(),
                        [&](const auto& name) { return known.count(name) != 0; });
    };
    if (!valid(checkpoint.committedScope) || !valid(checkpoint.targetScope) ||
        (checkpoint.phase != "pending" && checkpoint.phase != "failed" &&
         checkpoint.phase != "partial" && checkpoint.phase != "committed") ||
        (checkpoint.phase == "committed" && checkpoint.targetScope.empty())) {
        error = "invalid canonical graphical scope checkpoint";
        return false;
    }
    return true;
}

bool validScopeRecord(const MutationRecord& record, std::string& error) {
    const auto* checkpoint = std::get_if<ScopeTransitionCheckpoint>(&record.undo.payload);
    const bool dm = record.resource == "scope/dm";
    const PolicyRef expected{"OSS", dm ? "DisplayManager" : "DesktopEnvironment",
        dm ? "controlled_display_managers" : "controlled_desktop_environments"};
    const std::set<std::string> known = dm ? std::set<std::string>{"SDDM", "GDM", "LIGHTDM"}
        : std::set<std::string>{"FLY", "GNOME", "KDE", "XFCE", "LXQT"};
    if (record.undo.backend != MutationBackend::Scope || !checkpoint || record.policy != expected ||
        record.resource != (dm ? "scope/dm" : "scope/de") || !validScopeCheckpoint(*checkpoint, error) ||
        !std::all_of(checkpoint->committedScope.begin(), checkpoint->committedScope.end(), [&](const auto& x){return known.count(x);}) ||
        !std::all_of(checkpoint->targetScope.begin(), checkpoint->targetScope.end(), [&](const auto& x){return known.count(x);}) ||
        (record.status == MutationStatus::Applied && checkpoint->phase != "committed")) {
        error = "invalid graphical scope checkpoint identity or payload: " + error; return false;
    }
    return true;
}

bool validDmRecord(const MutationRecord& record, std::string& error) {
    const auto* p = std::get_if<UndoRemoveDisplayManagerBlock>(&record.undo.payload);
    if (!p || record.undo.backend != MutationBackend::DisplayManager ||
        record.policy != PolicyRef{"OSS", "DisplayManager", "disable_autologin"} ||
        (p->manager != "SDDM" && p->manager != "GDM" && p->manager != "LIGHTDM") ||
        record.resource != "DM/" + p->manager + "/autologin" || p->route != 0 ||
        (p->phase != "ensure" && p->phase != "release") ||
        (p->separator != "" && p->separator != "\n") ||
        (p->createdFile && !p->separator.empty()) ||
        (!p->createdFile && (p->creationDevice || p->creationInode)) ||
        (record.status == MutationStatus::Applied && p->createdFile && !p->creationInode) ||
        (p->manager != "LIGHTDM" && !p->seats.empty()) ||
        (p->manager == "LIGHTDM" && (p->seats.empty() || p->seats.size() > 128 ||
            !std::binary_search(p->seats.begin(),p->seats.end(),std::string("Seat:*")) ||
            !std::is_sorted(p->seats.begin(), p->seats.end()) ||
            std::adjacent_find(p->seats.begin(), p->seats.end()) != p->seats.end())) ||
        (record.status == MutationStatus::Applied && (!p->hadApplied || p->phase != "ensure"))) {
        error = "invalid DM block ownership identity/lifecycle"; return false;
    }
    for (const auto& seat : p->seats) {
        if ((seat != "SeatDefaults" && seat.compare(0, 5, "Seat:") != 0) || seat.size() > 128 ||
            seat.find_first_of("\r\n[]\0", 0, 5) != std::string::npos ||
            !std::all_of(seat.begin(), seat.end(), [](unsigned char c){return c >= 32 && c < 127;})) {
            error = "invalid DM seat route"; return false;
        }
    }
    return true;
}

bool validDesktopRecord(const MutationRecord& record, std::string& error) {
    if (const auto* artifact = std::get_if<UndoOwnDesktopArtifact>(&record.undo.payload)) {
        const std::set<std::string> kinds{"dconf-directory", "database-directory", "profile-directory", "source-directory", "locks-directory", "keyfile", "lockfile",
            "profile", "profile-entry", "session-group", "screensaver-group", "lockdown-group", "cache"};
        const bool directory = artifact->kind.find("-directory") != std::string::npos;
        if (record.undo.backend != MutationBackend::Desktop ||
            record.policy != PolicyRef{"OSS", "DesktopEnvironment", "screenlock_timeout"} ||
            !kinds.count(artifact->kind) || record.resource != "GNOME/artifact/" + artifact->kind ||
            (artifact->phase != "ensure" && artifact->phase != "release") ||
            (!directory && (artifact->device || artifact->inode)) ||
            (directory && artifact->hadApplied && !artifact->inode) ||
            (record.status == MutationStatus::Applied && (!artifact->hadApplied || artifact->phase != "ensure"))) {
            error = "invalid GNOME artifact creation identity/lifecycle"; return false;
        }
        return true;
    }
    const auto* scalar = std::get_if<UndoRestoreDesktopScalar>(&record.undo.payload);
    if (!scalar) { error = "missing desktop scalar payload"; return false; }
    const std::set<std::string> gnomeBooleans{
        "/org/gnome/desktop/screensaver/lock-enabled",
        "/org/gnome/desktop/lockdown/disable-lock-screen"};
    const std::set<std::string> gnomeIntegers{
        "/org/gnome/desktop/session/idle-delay",
        "/org/gnome/desktop/screensaver/lock-delay"};
    const bool fly = scalar->desktop == "FLY" &&
        scalar->setting == "themerc/Variables/ScreenSaverDelay";
    const bool gnome = scalar->desktop == "GNOME" &&
        (gnomeBooleans.count(scalar->setting) || gnomeIntegers.count(scalar->setting));
    const std::string key = fly ? "ScreenSaverDelay" :
        scalar->setting.substr(scalar->setting.find_last_of('/') + 1);
    const auto rawLine = [](const std::string& line, std::string& raw) {
        if (line.size() > 4096 || line.find('\0') != std::string::npos) return false;
        raw = line;
        if (!raw.empty() && raw.back() == '\n') raw.pop_back();
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();
        return raw.find_first_of("\r\n") == std::string::npos;
    };
    const auto validLine = [&](const std::string& line, bool applied) {
        std::string raw;
        if (!rawLine(line, raw)) return false;
        if (!applied) {
            const auto equals = raw.find('=');
            if (equals == std::string::npos) return false;
            std::string left = raw.substr(0, equals);
            const auto begin = left.find_first_not_of(" \t");
            const auto end = left.find_last_not_of(" \t");
            return begin != std::string::npos &&
                left.substr(begin, end - begin + 1) == key;
        }
        const std::string prefix = key + "=";
        if (line != raw + "\n" || raw.compare(0, prefix.size(), prefix) != 0) return false;
        std::string value = raw.substr(prefix.size());
        if (gnomeBooleans.count(scalar->setting)) return value == "true" || value == "false";
        if (gnome) {
            if (value.compare(0, 7, "uint32 ") != 0) return false;
            value.erase(0, 7);
        }
        if (value.empty() || value.size() > (fly ? 4U : 10U) ||
            !std::all_of(value.begin(), value.end(), [](unsigned char c) {
                return c >= '0' && c <= '9';
            })) return false;
        const auto number = std::stoull(value);
        return value == std::to_string(number) && (fly
            ? number >= 60 && number <= 1200 && number % 60 == 0
            : number <= 0xffffffffULL);
    };
    const auto validLock = [&] {
        if (fly) return !scalar->originalLockLine;
        if (!scalar->originalLockLine) return true;
        std::string raw;
        return rawLine(*scalar->originalLockLine, raw) && raw == scalar->setting;
    };
    const auto validOwner = [](const PolicyRef& owner) {
        return owner.moduleName == "OSS" && owner.submoduleName == "DesktopEnvironment" &&
            (owner.policyName == "screenlock_timeout" ||
             owner.policyName == "disable_kde_lock_screen_media_controls");
    };
    if (record.undo.backend != MutationBackend::Desktop || !scalar ||
        record.policy != PolicyRef{"OSS", "DesktopEnvironment", "screenlock_timeout"} ||
        (!fly && !gnome) ||
        record.resource != (fly ? "FLY/" + scalar->setting : "GNOME" + scalar->setting) ||
        !validLock() ||
        (fly && (!scalar->compiledBeforeDigest.empty() || !scalar->compiledTargetDigest.empty())) ||
        (gnome && (!fic::core::ContentDigest::isCanonicalSha256Hex(scalar->compiledBeforeDigest) ||
                   !fic::core::ContentDigest::isCanonicalSha256Hex(scalar->compiledTargetDigest))) ||
        (scalar->phase != "ensure" && scalar->phase != "release") ||
        (scalar->phase == "ensure" && scalar->owners.empty()) ||
        (scalar->phase == "release" && !scalar->owners.empty()) ||
        !std::is_sorted(scalar->owners.begin(), scalar->owners.end()) ||
        std::adjacent_find(scalar->owners.begin(), scalar->owners.end()) != scalar->owners.end() ||
        !std::all_of(scalar->owners.begin(), scalar->owners.end(), validOwner) ||
        !validLine(scalar->appliedLine, true) ||
        (scalar->originalLine && !validLine(*scalar->originalLine, false)) ||
        (scalar->previousAppliedLine && !validLine(*scalar->previousAppliedLine, true)) ||
        (record.status == MutationStatus::Applied &&
         (!scalar->hadApplied || scalar->phase != "ensure"))) {
        error = "invalid desktop scalar identity, owners, phase or inverse delta";
        return false;
    }
    return true;
}

json serializeSshIncluded(const SshIncludedWrappers& files) {
    return {{"version",1u},{"files",files}};
}
SshIncludedWrappers deserializeSshIncluded(const json& j) {
    if(!j.is_object()||j.size()!=2||!j.at("version").is_number_unsigned()||j.at("version")!=1u||!j.at("files").is_object())
        throw std::runtime_error("unsupported SSH per-file ownership contract");
    return j.at("files").get<SshIncludedWrappers>();
}
json serializeSshProjection(const SshOwnedProjection& p) {
    json j={{"value",p.value},{"disabled_ids",p.disabledIds},{"ownership_version",p.ownershipVersion},
        {"wrapper_fingerprints",p.wrapperFingerprints}};
    if(!p.includedWrappers.empty())j["included_wrappers"]=serializeSshIncluded(p.includedWrappers);
    return j;
}
bool validSshProjection(const SshOwnedProjection& p,std::string& error) {
    // Schema 2 had no projection-specific size limit. Preserve its reader
    // contract rather than imposing a new limit on historical permissions.
    if(p.value.empty()||p.ownershipVersion>1||
       (p.ownershipVersion==0&&!p.wrapperFingerprints.empty())) {
        error="invalid SSH ownership projection";return false;
    }
    if(p.ownershipVersion==1) {
        if(p.value.size()>4096||p.value.find_first_of("\r\n\0",0,3)!=std::string::npos) {
            error="invalid SSH versioned value";return false;
        }
        std::set<std::string> ids;
        for(const auto& id:p.disabledIds) {
            const auto h=p.wrapperFingerprints.find(id);
            if(id.empty()||id.size()>256||!ids.insert(id).second||h==p.wrapperFingerprints.end()||
               !fic::core::ContentDigest::isCanonicalSha256Hex(h->second)) {
                error="SSH creation-bound wrapper proof incomplete/duplicated";return false;
            }
        }
        if(ids.size()!=p.wrapperFingerprints.size()){error="extra SSH wrapper fingerprint";return false;}
    }
    if(p.includedWrappers.size()>256||(!p.includedWrappers.empty()&&p.ownershipVersion!=1)) {
        error="invalid SSH included ownership bounds/version";return false;
    }
    std::set<std::string> allIds(p.disabledIds.begin(),p.disabledIds.end());
    std::size_t count=allIds.size();
    for(const auto& [path,wrappers]:p.includedWrappers) {
        const std::filesystem::path file(path);
        if(path.empty()||path[0]!='/'||path!=file.lexically_normal().string()||file.filename().empty()||
           path.find_first_not_of("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+")!=std::string::npos||wrappers.empty()) {
            error="invalid SSH included wrapper path/set";return false;
        }
        for(const auto& [id,sha]:wrappers)if(id.empty()||id.size()>256||!allIds.insert(id).second||
            !fic::core::ContentDigest::isCanonicalSha256Hex(sha)||++count>65536) {
            error="invalid/duplicate SSH per-file creation proof";return false;
        }
    }
    return true;
}
SshOwnedProjection deserializeSshProjection(const json& j) {
    if(!j.is_object()||!j.at("ownership_version").is_number_unsigned()||j.at("ownership_version")>1||
       !j.at("wrapper_fingerprints").is_object()||!j.at("disabled_ids").is_array())
        throw std::runtime_error("invalid SSH projection types/version");
    SshOwnedProjection p{j.at("value").get<std::string>(),j.at("disabled_ids").get<std::vector<std::string>>(),
        j.at("ownership_version").get<std::uint32_t>(),j.at("wrapper_fingerprints").get<std::map<std::string,std::string>>()};
    if(j.contains("included_wrappers"))p.includedWrappers=deserializeSshIncluded(j.at("included_wrappers"));
    return p;
}
const char* sshPhaseName(SshTransitionPhase phase) {
    switch(phase) {
    case SshTransitionPhase::Prepared:return "prepared";
    case SshTransitionPhase::Published:return "published";
    case SshTransitionPhase::DurablePublished:return "durable_published";
    case SshTransitionPhase::RuntimeVerified:return "runtime_verified";
    case SshTransitionPhase::Completed:return "completed";
    case SshTransitionPhase::OfflineVerified:return "offline_verified";
    case SshTransitionPhase::ReleasedAwaitingDisable:return "released_awaiting_disable";
    }
    return "unknown";
}
json serializeSshPublication(const SshPublicationProof& p) {
    return {{"device",p.device},{"inode",p.inode},{"mode",p.mode},{"owner",p.owner},{"group",p.group},{"sha256",p.sha256},{"durable",p.durable}};
}
SshPublicationProof deserializeSshPublication(const json& j) {
    for(const auto* key:{"device","inode","mode","owner","group"})
        if(!j.at(key).is_number_unsigned())throw std::runtime_error("invalid SSH file receipt type");
    if(j.at("mode")>07777||j.at("owner")>UINT32_MAX||j.at("group")>UINT32_MAX||!j.at("durable").is_boolean())
        throw std::runtime_error("invalid SSH file receipt metadata");
    return {j.at("device"),j.at("inode"),j.at("mode"),j.at("owner"),j.at("group"),j.at("sha256"),j.at("durable")};
}
constexpr const char* sshMfaPhases[] = {
    "preparing_enable", "applied", "preparing_release", "ssh_released",
    "awaiting_disable", "released"
};
json serializeSshMfaPamFile(const SshMfaPamFile& file) {
    return {{"target_sha256", file.targetSha256},
            {"receipt", file.receipt ? serializeSshPublication(*file.receipt) : json(nullptr)}};
}
SshMfaPamFile deserializeSshMfaPamFile(const json& file) {
    SshMfaPamFile result;
    result.targetSha256 = file.at("target_sha256");
    if (!file.at("receipt").is_null()) result.receipt = deserializeSshPublication(file.at("receipt"));
    return result;
}

bool validSshMfaRecord(const MutationRecord& record, const UndoReleaseSshMfa& mfa,
                       std::string& error) {
    const auto sha = fic::core::ContentDigest::isCanonicalSha256Hex;
    const auto validReceipt = [&](const auto& receipt, const std::string& target) {
        return !receipt || (receipt->inode && receipt->owner == 0 &&
            (receipt->mode & 0022) == 0 && receipt->mode <= 07777 && receipt->sha256 == target);
    };
    const auto validPam = [&](const SshMfaPamFile& file) {
        return sha(file.targetSha256) && validReceipt(file.receipt, file.targetSha256) &&
            (!file.receipt || (file.receipt->mode == 0644 && file.receipt->group == 0));
    };
    const bool pamDurable = mfa.service.receipt && mfa.service.receipt->durable &&
        mfa.authSlot.receipt && mfa.authSlot.receipt->durable;
    const bool sshDurable = mfa.sshPublication && mfa.sshPublication->durable;
    const auto fact = [&](const char* key, const char* expected) {
        const auto found = mfa.runtimeFacts.find(key);
        return found != mfa.runtimeFacts.end() && found->second == expected;
    };
    const auto present = [&](const char* key) {
        const auto found = mfa.runtimeFacts.find(key);
        return found != mfa.runtimeFacts.end() && !found->second.empty();
    };
    const bool runtimeVerified = fact("unit", "ssh.service") && fact("inputs", "Proven") &&
        fact("semantics", "Proven") && fact("persistent", "Proven") && fact("status", "Success") &&
        fact("readiness", "true") && present("InvocationID") && present("MainPID");
    bool stageValid = false;
    switch (mfa.phase) {
    case SshMfaPhase::PreparingEnable:
        stageValid = record.status == MutationStatus::Prepared && (!mfa.sshPublication || pamDurable) &&
            (!mfa.service.receipt || (mfa.authSlot.receipt && mfa.authSlot.receipt->durable)) &&
            mfa.runtimeFacts.empty();
        break;
    case SshMfaPhase::Applied:
        stageValid = record.status == MutationStatus::Applied && pamDurable && sshDurable &&
            runtimeVerified && present("mfa_reference") && sha(mfa.runtimeFacts.at("mfa_reference"));
        if (mfa.experimentalGeneration && mfa.sssd)
            stageValid = stageValid && present("mixed_identity_profile") &&
                sha(mfa.runtimeFacts.at("mixed_identity_profile"));
        break;
    case SshMfaPhase::PreparingRelease:
        stageValid = record.status == MutationStatus::Prepared && pamDurable && mfa.runtimeFacts.empty();
        break;
    case SshMfaPhase::SshReleased:
    case SshMfaPhase::AwaitingDisable:
        stageValid = record.status == MutationStatus::Prepared && pamDurable && sshDurable &&
            runtimeVerified && !mfa.runtimeFacts.count("mfa_reference");
        break;
    case SshMfaPhase::Released:
        stageValid = record.status == MutationStatus::RolledBack && pamDurable && sshDurable &&
            runtimeVerified && !mfa.runtimeFacts.count("mfa_reference");
        break;
    }
    if (!stageValid || record.undo.backend != MutationBackend::Ssh ||
        record.policy != PolicyRef{"NET", "SshEdit", sshMfaPolicy} || record.resource != sshMfaResource ||
        (!mfa.faillock.empty() && mfa.faillock != "preauth_required" && mfa.faillock != "preauth_requisite") ||
        !validPam(mfa.service) || !validPam(mfa.authSlot) || mfa.runtimeFacts.size() > 32 ||
        !sha(mfa.beforeSshSha256) || !sha(mfa.targetSshSha256) ||
        mfa.beforeSshSha256 == mfa.targetSshSha256 || !validReceipt(mfa.sshPublication, mfa.targetSshSha256)) {
        error = "invalid Debian 13 SSH MFA journal ownership or phase";
        return false;
    }
    return true;
}

json serializeSshTransition(const SshOwnershipTransition& t) {
    json publication=nullptr;
    if(t.publication) {const auto& p=*t.publication;publication={{"device",p.device},{"inode",p.inode},
        {"mode",p.mode},{"owner",p.owner},{"group",p.group},{"sha256",p.sha256},{"durable",p.durable}};}
    json encoded={{"version",t.version},{"intent",t.intent==SshTransitionIntent::Refresh?"refresh":"release"},{"sequence",t.sequence},{"phase",sshPhaseName(t.phase)},
        {"previous",serializeSshProjection(t.previous)},{"target",t.intent==SshTransitionIntent::Release?json(nullptr):serializeSshProjection(t.target)},
        {"before_sha256",t.beforeSha256},{"target_sha256",t.targetSha256},
        {"publication",publication},{"runtime_facts",t.runtimeFacts}};
    if(t.intent==SshTransitionIntent::Release) {
        encoded["file_replacement"]=t.fileReplacement;
        encoded["predecessor_status"]=mutationStatusToString(t.predecessorStatus);
        encoded["predecessor_error"]=t.predecessorError;
    }
    if(t.version==3) {
        encoded["initial"]=t.initial;encoded["files"]=json::object();
        for(const auto& [path,file]:t.files)encoded["files"][path]={{"before",serializeSshPublication(file.before)},
            {"target_sha256",file.targetSha256},{"replacement",file.replacement},{"attempted",file.attempted},
            {"publication",file.publication?serializeSshPublication(*file.publication):json(nullptr)}};
    }
    return encoded;
}
bool deserializeSshTransition(const json& j,SshOwnershipTransition& t,std::string& error) {
    if(!j.is_object()||!j.at("version").is_number_unsigned()||!j.at("sequence").is_number_unsigned()) {
        error="invalid SSH operation contract";return false;
    }
    if(j.at("intent")=="refresh"&&j.at("version")==1) {t.intent=SshTransitionIntent::Refresh;t.version=1;}
    else if(j.at("intent")=="release"&&(j.at("version")==2||j.at("version")==3)) {
        t.intent=SshTransitionIntent::Release;t.version=j.at("version").get<std::uint32_t>();
        if(!j.at("file_replacement").is_boolean()||!j.at("target").is_null()||
           !mutationStatusFromString(j.at("predecessor_status").get<std::string>(),t.predecessorStatus)) {
            error="invalid SSH release contract";return false;
        }
        t.fileReplacement=j.at("file_replacement").get<bool>();t.predecessorError=j.at("predecessor_error").get<std::string>();
    } else if(j.at("intent")=="refresh"&&j.at("version")==3) {t.intent=SshTransitionIntent::Refresh;t.version=3;}
    else {error="unsupported SSH operation contract";return false;}
    if(t.version!=3&&(j.contains("initial")||j.contains("files"))) {error="multi-file facts without version 3";return false;}
    if(t.version==3) {
        if(!j.at("initial").is_boolean()||!j.at("files").is_object())throw std::runtime_error("invalid SSH multi-file plan");
        t.initial=j.at("initial").get<bool>();
        for(const auto& [path,f]:j.at("files").items()) {
            if(!f.at("replacement").is_boolean()||!f.at("attempted").is_boolean())throw std::runtime_error("invalid SSH publication state");
            SshPlannedFilePublication file;file.before=deserializeSshPublication(f.at("before"));
            file.targetSha256=f.at("target_sha256");file.replacement=f.at("replacement");file.attempted=f.at("attempted");
            if(!f.at("publication").is_null())file.publication=deserializeSshPublication(f.at("publication"));
            t.files.emplace(path,std::move(file));
        }
    }
    t.sequence=j.at("sequence").get<std::uint64_t>();
    bool found=false;
    for(auto phase:{SshTransitionPhase::Prepared,SshTransitionPhase::Published,SshTransitionPhase::DurablePublished,
                   SshTransitionPhase::RuntimeVerified,SshTransitionPhase::Completed,SshTransitionPhase::OfflineVerified,SshTransitionPhase::ReleasedAwaitingDisable})
        if(j.at("phase")==sshPhaseName(phase)){t.phase=phase;found=true;}
    if(!found){error="unknown SSH operation phase";return false;}
    t.previous=deserializeSshProjection(j.at("previous"));
    if(t.intent==SshTransitionIntent::Refresh)t.target=deserializeSshProjection(j.at("target"));
    t.beforeSha256=j.at("before_sha256").get<std::string>();t.targetSha256=j.at("target_sha256").get<std::string>();
    t.runtimeFacts=j.at("runtime_facts").get<std::map<std::string,std::string>>();
    const auto& p=j.at("publication");
    if(!p.is_null()) {
        for(const auto* key:{"device","inode","mode","owner","group"})
            if(!p.at(key).is_number_unsigned()){error="invalid SSH publication identity";return false;}
        if(p.at("mode")>07777||p.at("owner")>std::numeric_limits<std::uint32_t>::max()||p.at("group")>std::numeric_limits<std::uint32_t>::max()||!p.at("durable").is_boolean()){error="invalid SSH publication durability";return false;}
        t.publication=SshPublicationProof{p.at("device").get<std::uint64_t>(),p.at("inode").get<std::uint64_t>(),
            p.at("mode").get<std::uint32_t>(),p.at("owner").get<std::uint32_t>(),p.at("group").get<std::uint32_t>(),
            p.at("sha256").get<std::string>(),p.at("durable").get<bool>()};
    }
    return true;
}
bool sysctlSameBytesMetadata(const AtomicTargetState& a,const AtomicTargetState& b) {
    return a.content==b.content&&a.mode==b.mode&&a.owner==b.owner&&a.group==b.group;
}
json sysctlSnapshot(const std::optional<AtomicTargetState>& state) {
    if(!state)return nullptr;
    const auto& s=*state;
    return {{"device",s.identity.device},{"inode",s.identity.inode},{"mode",s.mode},{"owner",s.owner},{"group",s.group},{"content",s.content}};
}
bool readSysctlSnapshot(const json& j,std::optional<AtomicTargetState>& state,std::string& error) {
    state.reset();if(j.is_null())return true;
    for(const auto* name:{"device","inode","mode","owner","group"})if(!j.at(name).is_number_unsigned()){error="invalid SYSCTL release snapshot metadata";return false;}
    if(j.at("mode")>07777||j.at("owner")>UINT32_MAX||j.at("group")>UINT32_MAX||!j.at("content").is_string()||j.at("content").get_ref<const std::string&>().size()>1024*1024){error="invalid SYSCTL release snapshot bounds";return false;}
    AtomicTargetState s;s.identity={j.at("device").get<dev_t>(),j.at("inode").get<ino_t>()};
    s.mode=j.at("mode");s.owner=j.at("owner");s.group=j.at("group");s.content=j.at("content");state=std::move(s);return true;
}
namespace alt = fic::identity::alt_groups;

json serializeAltGroupState(const std::optional<AtomicTargetState>& state) {
    auto fields = sysctlSnapshot(state);
    if (state) fields["content"] = alt::hexEncode(state->content);
    return fields;
}

bool readAltGroupState(json fields, std::optional<AtomicTargetState>& state,
                       std::string& error) {
    if (!fields.is_null()) {
        const auto& encoded = fields.at("content").get_ref<const std::string&>();
        if (encoded.size() > 2 * 1024 * 1024) {
            error = "ALT group configuration snapshot is too large";
            return false;
        }
        auto bytes = alt::hexDecode(encoded);
        if (!bytes) {
            error = "Invalid ALT group configuration snapshot";
            return false;
        }
        fields["content"] = std::move(*bytes);
    }
    return readSysctlSnapshot(fields, state, error);
}
bool validSysctlRecord(const MutationRecord& record,std::string& error) {
    const auto* p=std::get_if<UndoRemoveManagedSetting>(&record.undo.payload);
    if(record.undo.backend==MutationBackend::Sysctl&&!p){error="SYSCTL undo payload unavailable";return false;}
    if(!p||!p->sysctl)return true;
    const auto& x=*p->sysctl;
    if(x.release) {
        const auto& r=*x.release;
        if(r.version!=1||x.pending||record.status!=MutationStatus::Prepared||
           (r.previousLegacy&&(x.containerCreated||x.legacyContainerOrigin!=record.id))||
           (r.before&&!r.before->identity.inode)||
           (r.target&&(!r.before||r.target->identity.inode||r.target->identity.device||
                       r.target->mode!=r.before->mode||r.target->owner!=r.before->owner||r.target->group!=r.before->group))||
           (r.prepared&&(!r.target||!r.prepared->identity.inode||!sysctlSameBytesMetadata(*r.prepared,*r.target)))) {
            error="invalid SYSCTL release intent/receipt";return false;
        }
    }
    if(record.undo.backend!=MutationBackend::Sysctl||record.policy.moduleName!="SYSCTL"||record.resource!=p->key||x.version!=1||
       (x.containerCreated&&x.legacyContainerOrigin)||
       (!x.containerCreated&&x.containerIdentity)||
       (x.containerCreated&&(!x.pending||x.hadApplied)&&!x.containerIdentity)||
       (x.containerIdentity&&!x.containerIdentity->inode)||
       (x.pending&&(record.status!=MutationStatus::Prepared||x.targetValue.empty()||(x.hadApplied&&!record.id)))||
       (!x.pending&&((record.status==MutationStatus::Prepared&&!x.release)||x.hadApplied||x.previousLegacy||x.attempted||!x.targetValue.empty()))||
       (x.previousLegacy&&(!x.hadApplied||x.legacyContainerOrigin!=record.id))||
       p->appliedValue.find_first_of("\r\n")!=std::string::npos||p->appliedValue.find('\0')!=std::string::npos||
       x.targetValue.find_first_of("\r\n")!=std::string::npos||x.targetValue.find('\0')!=std::string::npos) {
        error="invalid SYSCTL typed ownership/status";return false;
    }
    return true;
}

bool validSshRecord(const MutationRecord& record,std::string& error) {
    if (const auto* mfa = std::get_if<UndoReleaseSshMfa>(&record.undo.payload))
        return validSshMfaRecord(record, *mfa, error);
    if(record.undo.backend!=MutationBackend::Ssh)return true;
    const auto* p=std::get_if<UndoRemoveSshManagedPolicy>(&record.undo.payload);
    if(!p||!validSshProjection(sshOwnedProjection(*p),error))return false;
    if(!p->includedWrappers.empty()&&(p->policyName!="ssh_port"||p->directive!="Port")) {error="per-file SSH ownership is Port-only";return false;}
    const bool identity=record.policy.moduleName=="NET"&&record.policy.submoduleName=="SshEdit"&&
        record.policy.policyName==p->policyName&&record.resource.rfind("ssh:/",0)==0;
    if(p->ownershipVersion==1&&!identity){error="invalid SSH versioned ownership identity";return false;}
    if(!p->transition)return true;
    const auto& t=*p->transition;
    const bool release=t.intent==SshTransitionIntent::Release;
    if((!release&&t.intent!=SshTransitionIntent::Refresh)||!identity||
       std::string(sshPhaseName(t.phase))=="unknown"||(t.version!=3&&t.version!=(release?2u:1u))||
       !t.sequence||t.sequence!=p->operationSequence||
       (!(t.version==3&&t.initial)&&!validSshProjection(t.previous,error))||
       !fic::core::ContentDigest::isCanonicalSha256Hex(t.beforeSha256)||
       !fic::core::ContentDigest::isCanonicalSha256Hex(t.targetSha256)||t.runtimeFacts.size()>32) {
        error="invalid SSH ownership transition/provenance";return false;
    }
    if(release) {
        if(!t.target.value.empty()||!t.target.disabledIds.empty()||t.target.ownershipVersion||!t.target.wrapperFingerprints.empty()||!t.target.includedWrappers.empty()||
           (t.predecessorStatus!=MutationStatus::Applied&&t.predecessorStatus!=MutationStatus::RollbackFailed)||
           (!t.fileReplacement&&t.beforeSha256!=t.targetSha256)||
           (t.fileReplacement&&t.beforeSha256==t.targetSha256)) {
            error="invalid SSH release previous/absent-target/publication contract";return false;
        }
    } else {
        if(!validSshProjection(t.target,error)||t.target.ownershipVersion!=1||
           (t.previous.ownershipVersion==0&&!t.previous.disabledIds.empty())||(t.version!=3&&t.beforeSha256==t.targetSha256)||
           !t.fileReplacement||t.predecessorStatus!=MutationStatus::Applied||!t.predecessorError.empty()||
           t.phase==SshTransitionPhase::OfflineVerified||t.phase==SshTransitionPhase::ReleasedAwaitingDisable) {
            error="invalid SSH refresh contract";return false;
        }
        for(const auto& [path,wrappers]:t.previous.includedWrappers)for(const auto& [id,sha]:wrappers) {
            auto f=t.target.includedWrappers.find(path);
            if(f==t.target.includedWrappers.end()||!f->second.count(id)||f->second.at(id)!=sha){error="SSH refresh lost included wrapper authority";return false;}
        }
        for(const auto& id:t.previous.disabledIds)
            if(std::find(t.target.disabledIds.begin(),t.target.disabledIds.end(),id)==t.target.disabledIds.end()||
               t.previous.wrapperFingerprints.at(id)!=t.target.wrapperFingerprints.at(id)) {
                error="SSH refresh lost prior wrapper authority";return false;
            }
    }
    if(t.version==3) {
        if(p->policyName!="ssh_port"||p->directive!="Port"||t.files.empty()||t.files.size()>257||
           (t.initial&&(release||t.sequence!=1||!t.previous.value.empty()||!t.previous.disabledIds.empty()||
               t.previous.ownershipVersion||!t.previous.wrapperFingerprints.empty()||!t.previous.includedWrappers.empty()))) {error="invalid SSH multi-file operation identity";return false;}
        const auto split=record.resource.rfind(':');const auto main=record.resource.substr(4,split-4);
        const auto root=t.files.find(main);
        if(root==t.files.end()||root->second.before.sha256!=t.beforeSha256||root->second.targetSha256!=t.targetSha256) {
            error="SSH multi-file plan is not bound to its main resource";return false;
        }
        bool changed=false;
        for(const auto& [path,f]:t.files) {
            const std::filesystem::path file(path);
            const auto& b=f.before;
            if(!file.is_absolute()||path!=file.lexically_normal().string()||!b.inode||b.mode>07777||b.owner!=0||(b.mode&0022)||
               !fic::core::ContentDigest::isCanonicalSha256Hex(b.sha256)||!fic::core::ContentDigest::isCanonicalSha256Hex(f.targetSha256)||
               f.replacement!=(b.sha256!=f.targetSha256)) {error="invalid SSH planned file precondition";return false;}
            changed|=f.replacement;
            if(f.publication) {
                const auto& v=*f.publication;
                if(!f.attempted||!v.inode||v.sha256!=f.targetSha256||v.mode!=b.mode||v.owner!=b.owner||v.group!=b.group) {
                    error="invalid SSH per-file publication receipt";return false;
                }
            }
            if(t.phase!=SshTransitionPhase::Prepared&&(!f.publication||!f.publication->durable)) {
                error="SSH operation advanced before every file was durable";return false;
            }
        }
        if(!release&&!changed){error="empty SSH multi-file mutation";return false;}
    } else if(!t.files.empty()||t.initial) {error="multi-file facts require explicit operation version";return false;}
    for(const auto& [key,value]:t.runtimeFacts)
        if(key.empty()||key.size()>128||value.size()>4096||value.find('\0')!=std::string::npos) {
            error="invalid SSH runtime fact";return false;
        }
    if((t.phase==SshTransitionPhase::Prepared)!=!t.publication){error="SSH publication phase/facts mismatch";return false;}
    if(t.publication) {
        const auto& pub=*t.publication;
        if(!pub.inode||pub.mode>07777||pub.sha256!=t.targetSha256||
           (t.phase==SshTransitionPhase::Published?pub.durable:!pub.durable)||
           (release&&(pub.owner!=0||(pub.mode&0022)))) {
            error="SSH publication identity/durability unproven";return false;
        }
    }
    if(t.phase==SshTransitionPhase::RuntimeVerified||t.phase==SshTransitionPhase::OfflineVerified||
       t.phase==SshTransitionPhase::ReleasedAwaitingDisable||t.phase==SshTransitionPhase::Completed) {
        for(const auto* key:{"inputs","semantics","persistent"}) {
            const auto fact=t.runtimeFacts.find(key);
            if(fact==t.runtimeFacts.end()||fact->second!="Proven"){error="SSH verified activation facts incomplete";return false;}
        }
        const bool offline=release&&t.runtimeFacts.count("offline")&&t.runtimeFacts.at("offline")=="true";
        const auto fact=[&](const char* key){const auto it=t.runtimeFacts.find(key);return it==t.runtimeFacts.end()?std::string():it->second;};
        if(fact("unit").empty()||fact("MainPID").empty()||
           (offline?(fact("MainPID")!="0"||fact("readiness")!="false"):
               (fact("InvocationID").empty()||fact("readiness")!="true"))) {
            error="SSH runtime/offline proof missing";return false;
        }
        if(release&&(fact("status")!="Success"||
           (t.phase==SshTransitionPhase::OfflineVerified&&!offline)||
           (t.phase==SshTransitionPhase::RuntimeVerified&&offline)||
           (!offline&&(fact("MainPID")=="0"||fact("MainPID").find_first_not_of("0123456789")!=std::string::npos||
               fact("InvocationID").size()!=32||fact("InvocationID").find_first_not_of("0123456789abcdef")!=std::string::npos)))) {
            error="SSH release proof kind/identity inconsistent";return false;
        }
    }
    const auto& expected=!release&&(t.phase==SshTransitionPhase::Completed||t.initial)?t.target:t.previous;
    const bool status=t.phase==SshTransitionPhase::Completed?
        (release?record.status==MutationStatus::RolledBack:record.status!=MutationStatus::Prepared):record.status==MutationStatus::Prepared;
    if(serializeSshProjection(sshOwnedProjection(*p))!=serializeSshProjection(expected)||!status) {
        error="SSH current permission/transition phase mismatch";return false;
    }
    return true;
}

bool validPamSuppressionRecord(const MutationRecord& record, std::string& error) {
    const auto* payload = std::get_if<UndoRestorePamSuppression>(&record.undo.payload);
    const PolicyRef policy{"IDENTITY_ACCESS", "PAM", "disable_nopasswdlogin"};
    if (record.undo.backend != MutationBackend::PamSuppression && !payload &&
        record.policy != policy) return true;
    static const std::set<std::string> services = {
        "gdm-password", "gdm-fingerprint", "gdm-smartcard", "lightdm",
        "sddm", "plasmalogin", "emptty"};
    if (record.undo.backend != MutationBackend::PamSuppression || !payload ||
        record.policy != policy || !services.count(payload->service) ||
        record.resource != payload->service || payload->original.empty() ||
        payload->original.size() > 8192 || payload->nextAnchor.empty() ||
        payload->previousAnchor.size() > 8192 || payload->nextAnchor.size() > 8192 ||
        payload->original.find(char(0)) != std::string::npos ||
        payload->previousAnchor.find(char(0)) != std::string::npos ||
        payload->nextAnchor.find(char(0)) != std::string::npos ||
        (payload->releasing && record.status == MutationStatus::Applied)) {
        error = "Invalid PAM suppression ownership record";
        return false;
    }
    return true;
}

json serializeUndoAction(const UndoAction& action) {
    json value;
    value["action"] = undoActionTypeName(action);
    // The undo payload must be self-describing: deserializeUndoAction requires
    // the backend inside the undo object to validate payload/backend
    // consistency on load (fail closed).
    value["backend"] = mutationBackendToString(action.backend);
    if (const auto* suppression = std::get_if<UndoRestorePamSuppression>(&action.payload)) {
        value["service"] = suppression->service;
        value["original"] = suppression->original;
        value["previous_anchor"] = suppression->previousAnchor;
        value["next_anchor"] = suppression->nextAnchor;
        value["releasing"] = suppression->releasing;
    } else if (const auto* config = std::get_if<UndoAltGroupConfig>(&action.payload)) {
        value["original"] = serializeAltGroupState(config->original);
        value["before"] = serializeAltGroupState(config->before);
        value["published"] = serializeAltGroupState(config->published);
        value["releasing"] = config->releasing;
        if (!config->beforeOwned) value["before_owned"] = false;
    } else if (const auto* role = std::get_if<UndoAltRoleFile>(&action.payload)) {
        value["device"] = role->device;
        value["file_inode"] = role->fileInode;
        value["link_inode"] = role->linkInode;
        value["releasing"] = role->releasing;
    } else if (const auto* dm = std::get_if<UndoRemoveDisplayManagerBlock>(&action.payload)) {
        value["manager"] = dm->manager; value["route"] = dm->route; value["seats"] = dm->seats;
        value["created_file"] = dm->createdFile; value["separator"] = dm->separator;
        value["creation_device"] = dm->creationDevice; value["creation_inode"] = dm->creationInode;
        value["had_applied"] = dm->hadApplied; value["phase"] = dm->phase;
    } else if (const auto* artifact = std::get_if<UndoOwnDesktopArtifact>(&action.payload)) {
        value["kind"] = artifact->kind; value["phase"] = artifact->phase;
        value["had_applied"] = artifact->hadApplied;
        value["device"] = artifact->device; value["inode"] = artifact->inode;
    } else if (const auto* checkpoint = std::get_if<ScopeTransitionCheckpoint>(&action.payload)) {
        value["committed_scope"] = checkpoint->committedScope;
        value["target_scope"] = checkpoint->targetScope;
        value["phase"] = checkpoint->phase;
    } else if (const auto* scalar = std::get_if<UndoRestoreDesktopScalar>(&action.payload)) {
        value["desktop"] = scalar->desktop;
        value["setting"] = scalar->setting;
        value["original_line"] = scalar->originalLine ? json(*scalar->originalLine) : json(nullptr);
        value["applied_line"] = scalar->appliedLine;
        value["previous_applied_line"] = scalar->previousAppliedLine ? json(*scalar->previousAppliedLine) : json(nullptr);
        value["owners"] = json::array();
        for (const auto& owner : scalar->owners)
            value["owners"].push_back({{"module", owner.moduleName},
                {"submodule", owner.submoduleName}, {"policy", owner.policyName}});
        value["had_applied"] = scalar->hadApplied;
        value["phase"] = scalar->phase;
        value["original_lock_line"] = scalar->originalLockLine ? json(*scalar->originalLockLine) : json(nullptr);
        value["compiled_before_digest"] = scalar->compiledBeforeDigest;
        value["compiled_target_digest"] = scalar->compiledTargetDigest;
    } else if (const auto* global = std::get_if<UndoReleaseSudoGlobalDefault>(&action.payload)) {
        value["key"] = global->key;
        value["applied_line"] = global->appliedLine;
        value["previous_line"] = global->previousLine;
        value["container_id"] = global->containerId;
        value["added_separator"] = global->addedSeparator;
        value["separator_prefix_digest"] = global->separatorPrefixDigest;
    } else if (const auto* setting =
            std::get_if<UndoRemoveManagedSetting>(&action.payload)) {
        value["key"] = setting->key;
        value["applied_value"] = setting->appliedValue;
        if(setting->sysctl) {
            const auto& x=*setting->sysctl;
            value["sysctl"]={{"version",x.version},{"container_created",x.containerCreated},
                {"legacy_container_origin",x.legacyContainerOrigin},{"pending",x.pending},
                {"had_applied",x.hadApplied},{"previous_legacy",x.previousLegacy},{"attempted",x.attempted},{"target_value",x.targetValue}};
            value["sysctl"]["container_identity"]=x.containerIdentity?json{{"device",x.containerIdentity->device},{"inode",x.containerIdentity->inode}}:json(nullptr);
            if(x.release){const auto& r=*x.release;value["sysctl"]["release"]={{"version",r.version},{"previous_legacy",r.previousLegacy},
                {"before",sysctlSnapshot(r.before)},{"target",sysctlSnapshot(r.target)},{"prepared",sysctlSnapshot(r.prepared)}};}

        }
    } else if (const auto* auth = std::get_if<UndoReleaseSudoAuthentication>(&action.payload)) {
        auto proofs = [](const auto& source) {
            json result = json::array();
            for (const auto& proof : source) result.push_back({
                {"wrapper_id", proof.wrapperId}, {"canonical_path", proof.canonicalPath},
                {"original_digest", proof.originalDigest}, {"replacement_digest", proof.replacementDigest}});
            return result;
        };
        value["previous_proofs"] = proofs(auth->previousProofs);
        value["target_proofs"] = proofs(auth->targetProofs);
    } else if (const auto* scopedDefaults =
                   std::get_if<UndoReleaseSudoScopedDefaults>(&action.payload)) {
        value["policy"] = scopedDefaults->policyName;
        const auto proofs = [](const auto& source) {
            json result = json::array();
            for (const SudoScopedDefaultsWrapperProof& proof : source) {
                result.push_back({{"wrapper_id", proof.wrapperId},
                                  {"canonical_path", proof.canonicalPath},
                                  {"payload_digest", proof.payloadDigest}});
            }
            return result;
        };
        value["previous_proofs"] = proofs(scopedDefaults->previousProofs);
        value["target_proofs"] = proofs(scopedDefaults->targetProofs);
    } else if (const auto* mfa = std::get_if<UndoReleaseSshMfa>(&action.payload)) {
        value["phase"] = sshMfaPhases[static_cast<std::size_t>(mfa->phase)];
        value["sssd"] = mfa->sssd;
        if (mfa->experimentalGeneration) value["experimental_generation"] = mfa->experimentalGeneration;
        value["faillock"] = mfa->faillock;
        value["service"] = serializeSshMfaPamFile(mfa->service);
        value["auth_slot"] = serializeSshMfaPamFile(mfa->authSlot);
        value["before_ssh_sha256"] = mfa->beforeSshSha256;
        value["target_ssh_sha256"] = mfa->targetSshSha256;
        value["ssh_publication"] = mfa->sshPublication ? serializeSshPublication(*mfa->sshPublication) : json(nullptr);
        value["runtime_facts"] = mfa->runtimeFacts;
    } else if (const auto* sshPolicy =
                   std::get_if<UndoRemoveSshManagedPolicy>(&action.payload)) {
        value["policy"] = sshPolicy->policyName;
        value["directive"] = sshPolicy->directive;
        value["applied_value"] = sshPolicy->appliedValue;
        json disabledIds = json::array();
        for (const std::string& id : sshPolicy->disabledMutationIds) {
            disabledIds.push_back(id);
        }
        value["disabled_mutation_ids"] = std::move(disabledIds);
        if(sshPolicy->ownershipVersion||sshPolicy->operationSequence||sshPolicy->transition) {
            value["ownership_version"]=sshPolicy->ownershipVersion;
            value["wrapper_fingerprints"]=sshPolicy->wrapperFingerprints;
            value["operation_sequence"]=sshPolicy->operationSequence;
        }
        if(!sshPolicy->includedWrappers.empty())value["included_wrappers"]=serializeSshIncluded(sshPolicy->includedWrappers);
        if(sshPolicy->transition)value["transition"]=serializeSshTransition(*sshPolicy->transition);
    } else if (const auto* userCreation = std::get_if<
                   UndoRemoveUserCreationManagedPolicy>(&action.payload)) {
        value["policy"] = userCreation->policyName;
        value["config_kind"] = userCreation->configKind ==
                UserCreationConfigKind::UseraddDefaults ? "useradd_defaults"
            : "adduser";
        value["config_path"] = userCreation->configPath;
        const auto assignments = [](const auto& source) {
            json result = json::array();
            for (const auto& item : source)
                result.push_back({{"key", item.key}, {"line", item.appliedLine}});
            return result;
        };
        value["applied_assignments"] = assignments(
            userCreation->appliedAssignments);
        value["previous_applied_assignments"] = assignments(
            userCreation->previousAppliedAssignments);
    } else if (const auto* firewallPolicy =
                   std::get_if<UndoRemoveFirewallPolicy>(&action.payload)) {
        value["policy"] = firewallPolicy->policyName;
    } else if (const auto* grubSetting =
                   std::get_if<UndoRemoveGrubManagedSetting>(&action.payload)) {
        value["key"] = grubSetting->key;
        value["applied_value"] = grubSetting->appliedValue;
    } else if (const auto* sssdSetting = std::get_if<
                   UndoRemoveSssdManagedSetting>(&action.payload)) {
        value["section"] = sssdSetting->section;
        value["option"] = sssdSetting->option;
        value["applied_value"] = sssdSetting->appliedValue;
    } else if (const auto* sssd = std::get_if<SssdJournalOwnership>(&action.payload)) {
        value["ownership"] = sssd_payload::encode(*sssd);
    } else if (const auto* kerberosScalar = std::get_if<
                   UndoRestoreKerberosScalar>(&action.payload)) {
        value["section"] = kerberosScalar->section;
        value["relation"] = kerberosScalar->relation;
        value["applied_value"] = kerberosScalar->appliedValue;
        value["before_kind"] = kerberosScalar->beforeKind ==
                KerberosBeforeKind::Present
            ? "present"
            : "missing";
        value["before_raw_line"] = kerberosScalar->beforeRawLine;
        value["section_existed_before"] = kerberosScalar->sectionExistedBefore;
    } else if (const auto* pam =
                   std::get_if<UndoDisablePamCapability>(&action.payload)) {
        value["capability"] = pam->capability;
        value["topology"] = pam->topology == PamTopologyKind::PamAuthUpdate
            ? "pam_auth_update" : pam->topology == PamTopologyKind::AltTcbJournalBoundV1
                ? "alt_tcb_journal_bound_v1"
                : pam->topology == PamTopologyKind::ExperimentalSystemLogin
                    ? "experimental_system_login" : "alt_tcb_managed";
        value["activation_identifiers"] = pam->activationIdentifiers;
        value["had_applied_provenance"] = pam->hadAppliedProvenance;
        value["previous_strategy"] = pam->previousStrategy
            ? nlohmann::json(*pam->previousStrategy)
            : nlohmann::json(nullptr);
        value["target_strategy"] = pam->targetStrategy
            ? nlohmann::json(*pam->targetStrategy)
            : nlohmann::json(nullptr);
        value["previous_error"] = pam->previousError;
    } else if (const auto* pamEntry = std::get_if<
                   UndoRemovePamProviderManagedEntry>(&action.payload)) {
        value["policy"] = pamEntry->policyName;
        value["provider"] = pamEntry->providerName;
        value["config_path"] = pamEntry->configPath;
        value["managed_key"] = pamEntry->managedKey;
        value["applied_body"] = pamEntry->appliedBody;
        // Always written (write/read parity): the loader requires the field
        // and fails closed when it is missing. Empty string = fresh create.
        value["previous_applied_body"] = pamEntry->previousAppliedBody;
        value["placement"] =
            pamEntry->placement ==
                    PamProviderBlockPlacementContract::Beginning
                ? "beginning"
                : "end";
    } else if (const auto* pamFlag = std::get_if<
                   UndoRemovePamProviderManagedFlag>(&action.payload)) {
        value["policy"] = pamFlag->policyName;
        value["provider"] = pamFlag->providerName;
        value["config_path"] = pamFlag->configPath;
        value["managed_key"] = pamFlag->managedKey;
        value["applied_enabled"] = pamFlag->appliedEnabled;
        // Write/read parity: ALWAYS written. "none" = fresh transition;
        // "enabled"/"disabled" = the previous FIC-owned state of a refresh.
        value["previous_applied_enabled"] =
            !pamFlag->previousAppliedEnabled.has_value()
            ? "none"
            : (*pamFlag->previousAppliedEnabled ? "enabled" : "disabled");
        value["placement"] =
            pamFlag->placement == PamProviderBlockPlacementContract::Beginning
                ? "beginning"
                : "end";
        value["suppression_ids"] = pamFlag->suppressionIds;
        value["previous_suppression_ids"] = pamFlag->previousSuppressionIds;
    } else if (const auto* pamContainer = std::get_if<
                   UndoOwnPamProviderContainer>(&action.payload)) {
        value["provider"] = pamContainer->providerName;
        value["config_path"] = pamContainer->configPath;
    } else if (const auto* loginDefs = std::get_if<
                   UndoRemoveIdentityLoginDefsManagedPolicy>(
                   &action.payload)) {
        value["policy"] = loginDefs->policyName;
        value["config_path"] = loginDefs->configPath;
        value["key"] = loginDefs->key;
        value["applied_line"] = loginDefs->appliedLine;
        // Always written (write/read parity): the loader requires the field
        // and fails closed when it is missing. Empty string = fresh create.
        value["previous_applied_line"] = loginDefs->previousAppliedLine;
    }
    return value;
}

// Shared GRUB undo-payload validation. Used by BOTH the write path
// (MutationJournal::prepareMutation) and the read path
// (deserializeUndoAction) so that the writer can never persist a record
// the loader would reject. An empty appliedValue is VALID: an applied
// policy value of "" (e.g. grub_cmdline_linux="") is a legitimate
// durable state. Only the managed-key identity and the absence of
// CR, LF and NUL in the applied value are enforced.
bool validateGrubUndoPayload(const UndoRemoveGrubManagedSetting& payload,
                             std::string& error) {
    if (payload.key.empty()) {
        error = "remove_grub_managed_setting undo requires a managed key";
        return false;
    }
    if (!isGrubManagedKey(payload.key)) {
        error = "remove_grub_managed_setting undo requires a FIC "
                "supported GRUB key, got: " +
            payload.key;
        return false;
    }
    if (payload.appliedValue.find_first_of("\r\n") != std::string::npos ||
        payload.appliedValue.find('\0') != std::string::npos) {
        error = "remove_grub_managed_setting undo applied value must not "
                "contain CR, LF or NUL";
        return false;
    }
    return true;
}

// Shared SSSD undo-payload validation. Used by BOTH the write path
// (MutationJournal::prepareMutation) and the read path
// (deserializeUndoAction) so that the writer can never persist a record
// the loader would reject. Section/option follow the SSSD configuration
// syntax rules; the applied value must be free of CR, LF and NUL.
bool validateSssdUndoPayload(const UndoRemoveSssdManagedSetting& payload,
                             std::string& error) {
    if (payload.section.empty() ||
        payload.section.find_first_of("[]\r\n") != std::string::npos) {
        error = "remove_sssd_managed_setting undo requires a valid SSSD "
                "section";
        return false;
    }
    const auto validOptionCharacter = [](unsigned char character) {
        return std::isalnum(character) != 0 || character == '_' ||
            character == '-';
    };
    if (payload.option.empty() ||
        !std::all_of(payload.option.begin(), payload.option.end(),
                     validOptionCharacter)) {
        error = "remove_sssd_managed_setting undo requires a valid SSSD "
                "option name";
        return false;
    }
    if (payload.appliedValue.find_first_of("\r\n") != std::string::npos ||
        payload.appliedValue.find('\0') != std::string::npos) {
        error = "remove_sssd_managed_setting undo applied value must not "
                "contain CR, LF or NUL";
        return false;
    }
    return true;
}

bool validatePamUndoPayload(const UndoDisablePamCapability& payload,
                            std::string& error) {
    const auto validStrategy = [](const std::optional<std::string>& value) {
        return !value || *value == "preauth_required" ||
            *value == "preauth_requisite" || *value == "authsucc";
    };
    if (!validStrategy(payload.previousStrategy) ||
        !validStrategy(payload.targetStrategy) ||
        (payload.previousStrategy &&
         (!payload.hadAppliedProvenance || !payload.targetStrategy ||
          payload.previousStrategy == payload.targetStrategy)) ||
        (payload.hadAppliedProvenance && payload.targetStrategy &&
         !payload.previousStrategy) ||
        ((payload.previousStrategy || payload.targetStrategy) &&
         payload.capability != "enable_authentication_lockout") ||
        (!payload.hadAppliedProvenance && !payload.previousError.empty())) {
        error = "invalid PAM strategy transition provenance";
        return false;
    }
    if (payload.topology != PamTopologyKind::PamAuthUpdate &&
        payload.topology != PamTopologyKind::AltTcbManaged &&
        payload.topology != PamTopologyKind::AltTcbJournalBoundV1 &&
        payload.topology != PamTopologyKind::ExperimentalSystemLogin) {
        error = "disable_pam_capability has an unknown topology kind";
        return false;
    }
    if (payload.capability == "deny_empty_password_login") {
        if (payload.topology != PamTopologyKind::PamAuthUpdate ||
            payload.activationIdentifiers != std::vector<std::string>{"fic-empty-password-hook"} ||
            payload.hadAppliedProvenance) {
            error = "invalid empty-password PAM slot undo domain";
            return false;
        }
        return true;
    }
    if (payload.capability == "mfa_v2_system_login") {
        if (payload.topology == PamTopologyKind::ExperimentalSystemLogin &&
            payload.activationIdentifiers == std::vector<std::string>{"fic-mfa-v2-login"} &&
            !payload.hadAppliedProvenance) return true;
        error = "invalid experimental System login undo domain";
        return false;
    }
    if (payload.topology == PamTopologyKind::ExperimentalSystemLogin) {
        error = "experimental topology is reserved for System login v2";
        return false;
    }
    if (payload.capability == "mfa_required") {
        const std::vector<std::string> core{"fic-mfa-before",
                                            "fic-mfa-empty-password-guard",
                                            "fic-mfa-after"};
        std::vector<std::string> withSssd = core;
        withSssd.push_back("fic-sss-failfast");
        if (payload.topology != PamTopologyKind::PamAuthUpdate ||
            (payload.activationIdentifiers != core &&
             payload.activationIdentifiers != withSssd) ||
            payload.hadAppliedProvenance || payload.previousStrategy ||
            payload.targetStrategy) {
            error = "invalid system MFA PAM undo domain";
            return false;
        }
        return true;
    }
    if (payload.capability != "enable_authentication_lockout" &&
        payload.capability != "enable_password_history" &&
        payload.capability != "enable_password_quality") {
        error = "disable_pam_capability requires a supported capability";
        return false;
    }
    if (payload.topology == PamTopologyKind::PamAuthUpdate &&
        payload.activationIdentifiers.empty()) {
        error = "pam_auth_update undo requires activation identifiers";
        return false;
    }
    if (payload.topology != PamTopologyKind::PamAuthUpdate &&
        !payload.activationIdentifiers.empty()) {
        error = "ALT PAM undo must not contain activation identifiers";
        return false;
    }
    std::set<std::string> unique;
    for (const std::string& id : payload.activationIdentifiers) {
        if (id.empty() || id[0] == '-' ||
            !std::all_of(id.begin(), id.end(), [](unsigned char c) {
                return std::isalnum(c) != 0 || c == '-' || c == '_';
            }) || !unique.insert(id).second) {
            error = "invalid or duplicate PAM activation identifier";
            return false;
        }
    }
    return true;
}

// Shared PAM provider managed-entry undo-payload validation (write + read
// parity). Used by BOTH the write path (MutationJournal::prepareMutation)
// and the read path (deserializeUndoAction) so that the writer can never
// persist a record the loader would reject. The payload must describe a
// provable FIC-owned entry: identity tokens follow the physical marker
// grammar, the applied body is the exact canonical serialization of the
// managed key, and no field may carry CR/LF/NUL.
bool validatePamProviderManagedEntryUndoPayload(
    const UndoRemovePamProviderManagedEntry& payload,
    std::string& error) {
    const auto validToken = [](const std::string& token) {
        return isValidPamProviderIdentityToken(token);
    };
    if (!validToken(payload.policyName)) {
        error = "remove_pam_provider_managed_entry undo requires a valid "
                "FIC policy identity token";
        return false;
    }
    if (!validToken(payload.providerName)) {
        error = "remove_pam_provider_managed_entry undo requires a valid "
                "PAM provider identity token";
        return false;
    }
    if (payload.configPath.empty() || payload.configPath.front() != '/' ||
        payload.configPath.find_first_of("\r\n") != std::string::npos ||
        payload.configPath.find('\0') != std::string::npos) {
        error = "remove_pam_provider_managed_entry undo requires an "
                "absolute config path free of CR/LF/NUL";
        return false;
    }
    if (!isValidPamProviderManagedKey(payload.managedKey)) {
        error = "remove_pam_provider_managed_entry undo requires a valid "
                "managed key";
        return false;
    }
    // EXACT key match via the shared canonical validator — never a prefix
    // compare: "deny_extra = 5" must never validate against managedKey
    // "deny" (the write path must never persist what the loader/ownership
    // proof would reject).
    std::string appliedKey;
    std::string appliedValue;
    if (!parseCanonicalPamProviderEntryBody(payload.appliedBody, appliedKey,
                                            appliedValue, payload.providerName) ||
        appliedKey != payload.managedKey) {
        error = "remove_pam_provider_managed_entry undo requires a "
                "canonical applied body of exactly the managed key";
        return false;
    }
    // Durable previous→target transition of an in-place refresh: either a
    // fresh create (empty previous body) or the exact previous canonical
    // body of the SAME managed key, different from the new applied body.
    if (!payload.previousAppliedBody.empty()) {
        std::string previousKey;
        std::string previousValue;
        if (!parseCanonicalPamProviderEntryBody(
                payload.previousAppliedBody, previousKey, previousValue, payload.providerName) ||
            previousKey != payload.managedKey ||
            payload.previousAppliedBody == payload.appliedBody) {
            error = "remove_pam_provider_managed_entry undo requires an "
                    "empty (fresh create) or canonical previous applied "
                    "body of the same managed key, different from the "
                    "applied body";
            return false;
        }
    }
    switch (payload.placement) {
        case PamProviderBlockPlacementContract::Beginning:
        case PamProviderBlockPlacementContract::End:
            return true;
    }
    error = "remove_pam_provider_managed_entry undo has an unknown "
            "placement contract";
    return false;
}

// Shared PAM provider container-ownership undo-payload validation (write +
// read parity). The container provenance record proves that FIC created the
// previously absent primary configuration file; it carries only the
// provider identity and the absolute config path.
bool validatePamProviderContainerUndoPayload(
    const UndoOwnPamProviderContainer& payload,
    std::string& error) {
    if (!isValidPamProviderIdentityToken(payload.providerName)) {
        error = "own_pam_provider_container undo requires a valid PAM "
                "provider identity token";
        return false;
    }
    if (payload.configPath.empty() || payload.configPath.front() != '/' ||
        payload.configPath.find_first_of("\r\n") != std::string::npos ||
        payload.configPath.find('\0') != std::string::npos) {
        error = "own_pam_provider_container undo requires an absolute "
                "config path free of CR/LF/NUL";
        return false;
    }
    return true;
}

// Shared PAM provider set-only FLAG undo-payload validation (write + read
// parity, Step 7E §30). The payload is PROVENANCE, never a backup: only
// identity tokens, the managed key, the bool states, the placement and the
// canonical suppression id permission sets are carried. No foreign line,
// no historical config content, no whole-file snapshot is representable.
bool validatePamProviderManagedFlagUndoPayload(
    const UndoRemovePamProviderManagedFlag& payload,
    std::string& error) {
    if (!isValidPamProviderIdentityToken(payload.policyName) ||
        !isValidPamProviderIdentityToken(payload.providerName)) {
        error = "remove_pam_provider_managed_flag undo requires valid "
                "policy and provider identity tokens";
        return false;
    }
    if (!isValidPamProviderManagedKey(payload.managedKey)) {
        error = "remove_pam_provider_managed_flag undo requires a valid "
                "managed key";
        return false;
    }
    if (payload.configPath.empty() || payload.configPath.front() != '/' ||
        payload.configPath.find_first_of("\r\n") != std::string::npos ||
        payload.configPath.find('\0') != std::string::npos) {
        error = "remove_pam_provider_managed_flag undo requires an absolute "
                "config path free of CR/LF/NUL";
        return false;
    }
    const auto validateSuppressionSet =
        [&](const std::vector<std::string>& ids, const char* fieldName) {
            std::set<std::string> unique;
            for (const std::string& id : ids) {
                if (!isValidPamProviderSuppressionId(id)) {
                    error = std::string(
                                "remove_pam_provider_managed_flag undo "
                                "requires canonical suppression ids in ") +
                        fieldName + ", got: " + id;
                    return false;
                }
                if (!unique.insert(id).second) {
                    error = std::string(
                                "remove_pam_provider_managed_flag undo has "
                                "a duplicate suppression id in ") +
                        fieldName + ": " + id;
                    return false;
                }
            }
            return true;
        };
    if (!validateSuppressionSet(payload.suppressionIds,
                                "suppression_ids")) {
        return false;
    }
    if (!validateSuppressionSet(payload.previousSuppressionIds,
                                "previous_suppression_ids")) {
        return false;
    }
    // An ENABLED flag state never owns suppression wrappers: a non-empty
    // set with an enabled state is a logical contradiction.
    if (payload.appliedEnabled && !payload.suppressionIds.empty()) {
        error = "remove_pam_provider_managed_flag undo has an enabled "
                "target with a non-empty suppression id set";
        return false;
    }
    if (payload.previousAppliedEnabled.has_value() &&
        *payload.previousAppliedEnabled &&
        !payload.previousSuppressionIds.empty()) {
        error = "remove_pam_provider_managed_flag undo has an enabled "
                "previous state with a non-empty previous suppression id "
                "set";
        return false;
    }
    // A fresh transition (no previous FIC-owned state) must not carry
    // previous provenance.
    if (!payload.previousAppliedEnabled.has_value() &&
        !payload.previousSuppressionIds.empty()) {
        error = "remove_pam_provider_managed_flag undo has a fresh "
                "transition with a non-empty previous suppression id set";
        return false;
    }
    switch (payload.placement) {
        case PamProviderBlockPlacementContract::Beginning:
        case PamProviderBlockPlacementContract::End:
            return true;
    }
    error = "remove_pam_provider_managed_flag undo has an unknown "
            "placement contract";
    return false;
}

// Exact identity of one unresolved PAM provider managed-entry transition.
// A Prepared record may only be re-prepared as the EXACT same idempotent
// transition; any difference (new target body, changed placement, provider,
// managed key, previous state or policy identity) would silently replace
// durable crash-recovery provenance of a possibly already executed physical
// write. The comparison is explicit and type-safe instead of relying on
// the generic refresh path; the (policy, backend, resource) lookup already
// pins resource identity, and the remaining payload fields are compared
// here in full.
bool samePamProviderPreparedTransition(
    const UndoRemovePamProviderManagedEntry& existing,
    const UndoRemovePamProviderManagedEntry& incoming) {
    return existing.policyName == incoming.policyName &&
           existing.providerName == incoming.providerName &&
           existing.configPath == incoming.configPath &&
           existing.managedKey == incoming.managedKey &&
           existing.previousAppliedBody == incoming.previousAppliedBody &&
           existing.appliedBody == incoming.appliedBody &&
           existing.placement == incoming.placement;
}

// Exact identity of one unresolved PAM provider managed-FLAG transition
// (Step 7E §31): policy, provider, config path, managed key, target and
// previous bool states, placement and BOTH suppression id sets must match
// exactly for an idempotent Prepared retry.
bool samePamProviderPreparedFlagTransition(
    const UndoRemovePamProviderManagedFlag& existing,
    const UndoRemovePamProviderManagedFlag& incoming) {
    return existing.policyName == incoming.policyName &&
           existing.providerName == incoming.providerName &&
           existing.configPath == incoming.configPath &&
           existing.managedKey == incoming.managedKey &&
           existing.appliedEnabled == incoming.appliedEnabled &&
           existing.previousAppliedEnabled ==
               incoming.previousAppliedEnabled &&
           existing.placement == incoming.placement &&
           existing.suppressionIds == incoming.suppressionIds &&
           existing.previousSuppressionIds ==
               incoming.previousSuppressionIds;
}

// Step 7E: rollback authority over the suppression ids of ONE PAM provider
// managed-flag record. This is the SINGLE status-aware authority model,
// shared by the load-side cross-record collision check AND by
// prepareMutation() on the write path (write/read semantic parity: the
// writer refuses exactly those cross-record authority collisions that the
// loader would reject for the resulting active statuses — do NOT
// reintroduce a second, status-blind authority computation here).
//
// Status → authority (Prepared is an UNRESOLVED transition: the physical
// state may sit on either durable side, so both are potential authority):
//   * Prepared       — suppressionIds ∪ previousSuppressionIds;
//   * Applied        — suppressionIds (the previous state has been
//                      physically replaced; its ids are historical
//                      provenance, never authority);
//   * RollbackFailed — suppressionIds (the target is still the durable
//                      owned state; previous ids are historical);
//   * resolved statuses (RolledBack / Detached, i.e. !isActive()) — none:
//                      complete mutation history never conflicts.
std::vector<std::string> preparedPamFlagSuppressionAuthority(
    const UndoRemovePamProviderManagedFlag& flag) {
    std::vector<std::string> authority = flag.suppressionIds;
    authority.insert(authority.end(),
        flag.previousSuppressionIds.begin(),
        flag.previousSuppressionIds.end());
    return authority;
}

// Authority of an EXISTING record, evaluated by its ACTUAL status. For a
// Prepared record this equals preparedPamFlagSuppressionAuthority(); for
// an Applied/RollbackFailed record the previous set is already historical
// provenance. An incoming prepare must NOT be evaluated through this
// helper with a guessed status: prepareMutation persists the incoming
// transition as Prepared, so model its authority with
// preparedPamFlagSuppressionAuthority() (its FUTURE Prepared state).
// Shared with the PAM provider package preflight (single authority model,
// see the declaration in MutationJournal.h).

bool validKerberosSectionName(const std::string& section) {
    return !section.empty() &&
        section.find_first_of("[]*#;\r\n") == std::string::npos;
}

bool validKerberosRelationName(const std::string& relation) {
    return !relation.empty() &&
        relation.find_first_of("=*#;[]\r\n{} \t") == std::string::npos;
}

bool lineFreeOfControlCharacters(const std::string& line) {
    return line.find_first_of("\r\n") == std::string::npos &&
        line.find('\0') == std::string::npos;
}

bool validateUserCreationUndoPayload(
    const UndoRemoveUserCreationManagedPolicy& payload, std::string& error) {
    const std::map<std::string,
        std::pair<UserCreationConfigKind, std::vector<std::string>>> known = {
        {"user_home_base_directory", {UserCreationConfigKind::UseraddDefaults, {"HOME"}}},
        {"user_skeleton_directory", {UserCreationConfigKind::UseraddDefaults, {"SKEL"}}},
        {"user_default_shell", {UserCreationConfigKind::UseraddDefaults, {"SHELL"}}},
        {"user_default_primary_group", {UserCreationConfigKind::UseraddDefaults, {"GROUP"}}}
    };
    if (payload.policyName.empty() || payload.configPath.empty() ||
        !std::filesystem::path(payload.configPath).is_absolute()) {
        error = "USER_CREATION undo requires known policy and absolute path";
        return false;
    }
    std::vector<std::string> allowed;
    const auto found = known.find(payload.policyName);
    if (found != known.end()) {
        if (found->second.first != payload.configKind) {
            error = "USER_CREATION policy/config kind mismatch";
            return false;
        }
        allowed = found->second.second;
    } else if (payload.policyName == "user_default_supplementary_groups") {
        allowed = payload.configKind == UserCreationConfigKind::Adduser
            ? std::vector<std::string>{"ADD_EXTRA_GROUPS", "EXTRA_GROUPS"}
            : payload.configKind == UserCreationConfigKind::UseraddDefaults
                ? std::vector<std::string>{"GROUPS"} : std::vector<std::string>{};
    } else {
        error = "unknown USER_CREATION policy in undo";
        return false;
    }
    const auto validate = [&](const auto& assignments, bool allowEmpty) {
        if (!allowEmpty && assignments.empty()) return false;
        if (assignments.empty()) return allowEmpty;
        std::set<std::string> keys;
        for (const auto& assignment : assignments) {
            if (std::find(allowed.begin(), allowed.end(), assignment.key) ==
                    allowed.end() ||
                !keys.insert(assignment.key).second ||
                assignment.appliedLine.empty() ||
                !lineFreeOfControlCharacters(assignment.appliedLine)) return false;
            const std::string prefix = assignment.key + "=";
            if (assignment.appliedLine.rfind(prefix, 0) != 0) return false;
        }
        if (payload.policyName != "user_default_supplementary_groups")
            return keys == std::set<std::string>(allowed.begin(), allowed.end());
        if (payload.configKind == UserCreationConfigKind::UseraddDefaults)
            return keys == std::set<std::string>{"GROUPS"};
        return keys == std::set<std::string>{"ADD_EXTRA_GROUPS"} ||
            keys == std::set<std::string>{"ADD_EXTRA_GROUPS", "EXTRA_GROUPS"};
    };
    if (!validate(payload.appliedAssignments, false) ||
        !validate(payload.previousAppliedAssignments, true)) {
        error = "invalid USER_CREATION assignment/key/body payload";
        return false;
    }
    return true;
}

// Shared Kerberos undo-payload validation (write + read parity). The exact
// raw before line is required for Present and forbidden for Missing; the
// sectionExistedBefore flag must agree with the before kind.
bool validateKerberosUndoPayload(const UndoRestoreKerberosScalar& payload,
                                 std::string& error) {
    if (!validKerberosSectionName(payload.section)) {
        error = "restore_kerberos_scalar undo requires a valid Kerberos "
                "section";
        return false;
    }
    if (!validKerberosRelationName(payload.relation)) {
        error = "restore_kerberos_scalar undo requires a valid Kerberos "
                "relation name";
        return false;
    }
    if (payload.appliedValue.empty() ||
        !lineFreeOfControlCharacters(payload.appliedValue)) {
        error = "restore_kerberos_scalar undo requires a non-empty applied "
                "value without CR, LF or NUL";
        return false;
    }
    if (payload.beforeKind == KerberosBeforeKind::Present) {
        if (payload.beforeRawLine.empty() ||
            !lineFreeOfControlCharacters(payload.beforeRawLine)) {
            error = "restore_kerberos_scalar undo requires a non-empty raw "
                    "before line without CR, LF or NUL";
            return false;
        }
        if (!payload.sectionExistedBefore) {
            error = "restore_kerberos_scalar undo with a present relation "
                    "requires sectionExistedBefore";
            return false;
        }
    } else if (!payload.beforeRawLine.empty()) {
        error = "restore_kerberos_scalar undo with a missing relation must "
                "not carry a raw before line";
        return false;
    }
    return true;
}

// Shared /etc/login.defs undo-payload validation (write + read parity) for
// the shared IdentityLoginDefs backend. The exact policy→key→value-domain
// mapping comes from the shared IdentityLoginDefsPolicySpec table (the SAME
// single source of truth the managed-config validator and the transaction
// backend use), so a payload whose key or value domain does not match its
// policy is rejected both on write and on reload (fail closed, including
// unknown future policies).
bool validateIdentityLoginDefsUndoPayload(
    const UndoRemoveIdentityLoginDefsManagedPolicy& payload,
    std::string& error) {
    const fic::identity::login_defs::SharedLoginDefsPolicySpec* spec =
        fic::identity::login_defs::findSharedLoginDefsPolicySpec(
            payload.policyName);
    if (spec == nullptr) {
        error = "unknown policy in identity_login_defs undo";
        return false;
    }
    if (!std::filesystem::path(payload.configPath).is_absolute()) {
        error = "identity_login_defs undo requires an absolute config path";
        return false;
    }
    if (payload.appliedLine.empty() ||
        !lineFreeOfControlCharacters(payload.appliedLine) ||
        !lineFreeOfControlCharacters(payload.previousAppliedLine)) {
        error = "identity_login_defs undo requires applied lines without "
                "CR, LF or NUL";
        return false;
    }
    // Exact policy→key parity: an arbitrary key is never accepted.
    if (payload.key.empty() || payload.key != spec->key) {
        error = "identity_login_defs undo key does not match the managed " +
            std::string(spec->key) + " assignment of " + payload.policyName;
        return false;
    }
    const std::string prefix = payload.key + " ";
    const auto validateLine = [&](const std::string& line,
                                  const char* field) {
        if (line.rfind(prefix, 0) != 0) {
            error = "identity_login_defs undo " + std::string(field) +
                " must be a canonical assignment of the managed key";
            return false;
        }
        const std::string value = line.substr(prefix.size());
        std::string valueError;
        if (!fic::identity::login_defs::validateSharedLoginDefsPolicyValue(
                payload.policyName, value, valueError)) {
            error = "identity_login_defs undo " + std::string(field) +
                " carries an invalid value for " + payload.policyName + ": " +
                valueError;
            return false;
        }
        return true;
    };
    if (!validateLine(payload.appliedLine, "appliedLine")) return false;
    if (!payload.previousAppliedLine.empty() &&
        !validateLine(payload.previousAppliedLine, "previousAppliedLine")) {
        return false;
    }
    return true;
}

bool deserializeUndoAction(const json& value, UndoAction& action, std::string& error) {
    const std::string actionName = value.value("action", "");
    const std::string backendName = value.value("backend", "");
    MutationBackend backend;
    if (!mutationBackendFromString(backendName, backend)) {
        error = "unknown mutation undo backend: " + backendName;
        return false;
    }
    action.backend = backend;
    if (backend == MutationBackend::PamSuppression && actionName == "restore_pam_suppression") {
        action.payload = UndoRestorePamSuppression{
            value.at("service").get<std::string>(), value.at("original").get<std::string>(),
            value.at("previous_anchor").get<std::string>(), value.at("next_anchor").get<std::string>(),
            value.at("releasing").get<bool>()};
        return true;
    }
    if (backend == MutationBackend::Sssd && actionName == "sssd_journal_ownership") {
        try { action.payload=sssd_payload::decode(value.at("ownership"));return true; }
        catch(const std::exception& e) {error=std::string("Malformed SSSD I4 payload: ")+e.what();return false;}
    }
    if (backend == MutationBackend::AltGroups && actionName == "alt_group_config") {
        UndoAltGroupConfig config;
        if (!readAltGroupState(value.at("original"), config.original, error) ||
            !readAltGroupState(value.at("before"), config.before, error) ||
            !readAltGroupState(value.at("published"), config.published, error)) return false;
        config.releasing = value.at("releasing").get<bool>();
        config.beforeOwned = value.value("before_owned", true);
        action.payload = std::move(config);
        return true;
    }
    if (backend == MutationBackend::AltGroups && actionName == "alt_role_file") {
        for (const auto* key : {"device", "file_inode", "link_inode"}) {
            if (!value.at(key).is_number_unsigned()) {
                error = "Invalid ALT role file identity";
                return false;
            }
        }
        action.payload = UndoAltRoleFile{value.at("device").get<std::uint64_t>(),
            value.at("file_inode").get<std::uint64_t>(), value.at("link_inode").get<std::uint64_t>(),
            value.at("releasing").get<bool>()};
        return true;
    }
    if (backend == MutationBackend::Desktop && actionName == "own_desktop_artifact") {
        if (!value.contains("kind") || !value["kind"].is_string() ||
            !value.contains("phase") || !value["phase"].is_string() ||
            !value.contains("had_applied") || !value["had_applied"].is_boolean() ||
            !value.contains("device") || !value["device"].is_number_unsigned() ||
            !value.contains("inode") || !value["inode"].is_number_unsigned()) {
            error = "malformed GNOME artifact creation payload"; return false;
        }
        action.payload = UndoOwnDesktopArtifact{value["kind"].get<std::string>(),
            value["phase"].get<std::string>(), value["had_applied"].get<bool>(),
            value["device"].get<std::uint64_t>(), value["inode"].get<std::uint64_t>()};
        return true;
    }
    if (backend == MutationBackend::Desktop && actionName == "restore_desktop_scalar") {
        for (const auto* field : {"desktop", "setting", "applied_line", "phase",
                                  "compiled_before_digest", "compiled_target_digest"}) {
            if (!value.contains(field) || !value[field].is_string()) {
                error = "malformed desktop scalar field";
                return false;
            }
        }
        for (const auto* field : {"original_line", "previous_applied_line", "original_lock_line"}) {
            if (!value.contains(field) ||
                (!value[field].is_string() && !value[field].is_null())) {
                error = "malformed optional desktop scalar line";
                return false;
            }
        }
        if (!value.contains("owners") || !value["owners"].is_array() ||
            !value.contains("had_applied") || !value["had_applied"].is_boolean()) {
            error = "malformed desktop scalar owners/progress";
            return false;
        }
        UndoRestoreDesktopScalar scalar;
        scalar.desktop = value["desktop"].get<std::string>();
        scalar.setting = value["setting"].get<std::string>();
        scalar.appliedLine = value["applied_line"].get<std::string>();
        scalar.phase = value["phase"].get<std::string>();
        scalar.compiledBeforeDigest = value["compiled_before_digest"].get<std::string>();
        scalar.compiledTargetDigest = value["compiled_target_digest"].get<std::string>();
        scalar.hadApplied = value["had_applied"].get<bool>();
        if (!value["original_line"].is_null()) scalar.originalLine = value["original_line"].get<std::string>();
        if (!value["original_lock_line"].is_null()) scalar.originalLockLine = value["original_lock_line"].get<std::string>();
        if (!value["previous_applied_line"].is_null()) scalar.previousAppliedLine = value["previous_applied_line"].get<std::string>();
        for (const auto& owner : value["owners"]) {
            if (!owner.is_object() || !owner.contains("module") || !owner["module"].is_string() ||
                !owner.contains("submodule") || !owner["submodule"].is_string() ||
                !owner.contains("policy") || !owner["policy"].is_string()) {
                error = "malformed desktop scalar owner";
                return false;
            }
            scalar.owners.push_back({owner["module"].get<std::string>(),
                owner["submodule"].get<std::string>(), owner["policy"].get<std::string>()});
        }
        action.payload = std::move(scalar);
        return true;
    }
    if (backend == MutationBackend::DisplayManager && actionName == "remove_display_manager_block") {
        for (const auto* field : {"manager", "separator", "phase"})
            if (!value.contains(field) || !value[field].is_string()) { error = "malformed DM block"; return false; }
        if (!value.contains("route") || !value["route"].is_number_unsigned() || value["route"] != 0u ||
            !value.contains("creation_device") || !value["creation_device"].is_number_unsigned() ||
            !value.contains("creation_inode") || !value["creation_inode"].is_number_unsigned() ||
            !value.contains("seats") || !value["seats"].is_array() ||
            !value.contains("created_file") || !value["created_file"].is_boolean() ||
            !value.contains("had_applied") || !value["had_applied"].is_boolean()) {
            error = "malformed DM block lifecycle"; return false;
        }
        UndoRemoveDisplayManagerBlock dm;
        dm.manager = value["manager"].get<std::string>(); dm.route = value["route"].get<unsigned>();
        dm.seats = value["seats"].get<std::vector<std::string>>();
        dm.creationDevice = value["creation_device"].get<std::uint64_t>(); dm.creationInode = value["creation_inode"].get<std::uint64_t>();
        dm.createdFile = value["created_file"].get<bool>(); dm.separator = value["separator"].get<std::string>();
        dm.hadApplied = value["had_applied"].get<bool>(); dm.phase = value["phase"].get<std::string>();
        action.payload = std::move(dm); return true;
    }
    if (backend == MutationBackend::Scope && actionName == "scope_transition_checkpoint") {
        if (!value.contains("committed_scope") || !value["committed_scope"].is_array() ||
            !value.contains("target_scope") || !value["target_scope"].is_array() ||
            !value.contains("phase") || !value["phase"].is_string()) {
            error = "malformed scope checkpoint";
            return false;
        }
        ScopeTransitionCheckpoint checkpoint;
        checkpoint.committedScope = value["committed_scope"].get<std::vector<std::string>>();
        checkpoint.targetScope = value["target_scope"].get<std::vector<std::string>>();
        checkpoint.phase = value["phase"].get<std::string>();
        if (!validScopeCheckpoint(checkpoint, error)) return false;
        action.payload = std::move(checkpoint);
        return true;
    }
    if (actionName == "disable_pam_capability" &&
        backend == MutationBackend::Pam) {
        UndoDisablePamCapability payload;
        const auto capability = value.find("capability");
        const auto topology = value.find("topology");
        const auto identifiers = value.find("activation_identifiers");
        const auto established = value.find("had_applied_provenance");
        if (capability == value.end() || !capability->is_string() ||
            topology == value.end() || !topology->is_string() ||
            identifiers == value.end() || !identifiers->is_array() ||
            established == value.end() || !established->is_boolean()) {
            error = "malformed disable_pam_capability undo";
            return false;
        }
        payload.capability = capability->get<std::string>();
        payload.hadAppliedProvenance = established->get<bool>();
        const auto previous = value.find("previous_strategy");
        const auto target = value.find("target_strategy");
        const auto previousError = value.find("previous_error");
        if (previous == value.end() || target == value.end() ||
            previousError == value.end() || !previousError->is_string() ||
            (!previous->is_null() && !previous->is_string()) ||
            (!target->is_null() && !target->is_string())) {
            error = "malformed PAM strategy transition provenance";
            return false;
        }
        if (previous->is_string())
            payload.previousStrategy = previous->get<std::string>();
        if (target->is_string())
            payload.targetStrategy = target->get<std::string>();
        payload.previousError = previousError->get<std::string>();
        if (*topology == "pam_auth_update") {
            payload.topology = PamTopologyKind::PamAuthUpdate;
        } else if (*topology == "experimental_system_login") {
            payload.topology = PamTopologyKind::ExperimentalSystemLogin;
        } else if (*topology == "alt_tcb_managed") {
            payload.topology = PamTopologyKind::AltTcbManaged;
        } else if (*topology == "alt_tcb_journal_bound_v1") {
            payload.topology = PamTopologyKind::AltTcbJournalBoundV1;
        } else {
            error = "unknown PAM topology in undo";
            return false;
        }
        for (const auto& id : *identifiers) {
            if (!id.is_string()) {
                error = "PAM activation identifiers must be strings";
                return false;
            }
            payload.activationIdentifiers.push_back(id.get<std::string>());
        }
        if (!validatePamUndoPayload(payload, error)) return false;
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "release_sudo_global_default" && backend == MutationBackend::Sudo) {
        for (const auto* field : {"key", "applied_line", "previous_line", "container_id", "separator_prefix_digest"}) {
            const auto found = value.find(field);
            if (found == value.end() || !found->is_string()) {
                error = "SUDO global payload requires canonical string fields";
                return false;
            }
        }
        if (!value.contains("added_separator") || !value.at("added_separator").is_boolean()) {
            error = "SUDO global payload requires separator provenance";
            return false;
        }
        UndoReleaseSudoGlobalDefault payload;
        payload.key = value.value("key", "");
        payload.appliedLine = value.value("applied_line", "");
        payload.previousLine = value.value("previous_line", "");
        payload.containerId = value.value("container_id", "");
        payload.addedSeparator = value.value("added_separator", false);
        payload.separatorPrefixDigest = value.value("separator_prefix_digest", "");
        if (!validateSudoGlobalDefaultPayload(payload, error)) return false;
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_managed_setting" &&
        (backend == MutationBackend::Sysctl || backend == MutationBackend::Sudo)) {
        UndoRemoveManagedSetting payload;
        payload.key = value.value("key", "");
        payload.appliedValue = value.value("applied_value", "");
        if(value.contains("sysctl")) {
            if(backend!=MutationBackend::Sysctl){error="SYSCTL extension on another backend";return false;}
            const auto& x=value.at("sysctl");SysctlSettingState state;
            state.version=x.at("version");state.containerCreated=x.at("container_created");
            state.legacyContainerOrigin=x.at("legacy_container_origin");state.pending=x.at("pending");
            state.hadApplied=x.at("had_applied");state.previousLegacy=x.at("previous_legacy");state.attempted=x.at("attempted");state.targetValue=x.at("target_value");
            const auto& identity=x.at("container_identity");
            if(!identity.is_null()) {
                if(!identity.at("device").is_number_unsigned()||!identity.at("inode").is_number_unsigned()) {error="invalid SYSCTL container identity";return false;}
                state.containerIdentity=SysctlContainerIdentity{identity.at("device").get<std::uint64_t>(),identity.at("inode").get<std::uint64_t>()};
            }
            if(state.version!=1||(state.containerCreated&&state.legacyContainerOrigin)||
               (state.pending&&(state.targetValue.empty()||(state.previousLegacy&&!state.hadApplied)))||
               (!state.pending&&(state.hadApplied||state.previousLegacy||state.attempted||!state.targetValue.empty()))) {
                error="invalid SYSCTL ownership transition";return false;
            }
            if(x.contains("release")) {
                const auto& j=x.at("release");SysctlReleaseIntent r;r.version=j.at("version");r.previousLegacy=j.at("previous_legacy");
                if(!readSysctlSnapshot(j.at("before"),r.before,error)||!readSysctlSnapshot(j.at("target"),r.target,error)||!readSysctlSnapshot(j.at("prepared"),r.prepared,error))return false;
                state.release=std::move(r);
            }
            payload.sysctl=state;
        }
        if (payload.key.empty() ||
            (backend == MutationBackend::Sudo && payload.appliedValue.empty())) {
            error = "remove_managed_setting undo requires a key";
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "release_sudo_authentication" && backend == MutationBackend::Sudo) {
        UndoReleaseSudoAuthentication payload;
        auto read = [&](const char* field, auto& out) {
            auto it = value.find(field);
            if (it == value.end() || !it->is_array()) { error = "Missing authentication proof array"; return false; }
            for (const auto& item : *it) {
                if (!item.is_object()) { error = "Invalid authentication proof object"; return false; }
                out.push_back({item.value("wrapper_id", ""), item.value("canonical_path", ""),
                    item.value("original_digest", ""), item.value("replacement_digest", "")});
            }
            return true;
        };
        if (!read("previous_proofs", payload.previousProofs) || !read("target_proofs", payload.targetProofs) ||
            !validateSudoAuthenticationPayload(payload, error)) return false;
        action.payload = std::move(payload); return true;
    }
    if (actionName == "release_sudo_scoped_defaults" &&
        backend == MutationBackend::Sudo) {
        UndoReleaseSudoScopedDefaults payload;
        payload.policyName = value.value("policy", "");
        const auto readProofs = [&value](const char* field,
                                         std::vector<SudoScopedDefaultsWrapperProof>& out,
                                         std::string& error) -> bool {
            const auto it = value.find(field);
            if (it == value.end()) {
                return true;
            }
            if (!it->is_array()) {
                error = std::string(field) + " must be an array";
                return false;
            }
            for (const json& item : *it) {
                if (!item.is_object()) {
                    error = std::string(field) + " entries must be objects";
                    return false;
                }
                SudoScopedDefaultsWrapperProof proof;
                proof.wrapperId = item.value("wrapper_id", "");
                proof.canonicalPath = item.value("canonical_path", "");
                proof.payloadDigest = item.value("payload_digest", "");
                if (!validateSudoScopedDefaultsProof(proof, error)) {
                    return false;
                }
                out.push_back(std::move(proof));
            }
            return true;
        };
        if (!readProofs("previous_proofs", payload.previousProofs, error) ||
            !readProofs("target_proofs", payload.targetProofs, error)) {
            return false;
        }
        if (!validateSudoScopedDefaultsUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "release_ssh_mfa" && backend == MutationBackend::Ssh) {
        try {
            UndoReleaseSshMfa mfa;
            const auto phase = value.at("phase").get<std::string>();
            const auto stage = std::find(std::begin(sshMfaPhases), std::end(sshMfaPhases), phase);
            if (stage == std::end(sshMfaPhases) || !value.at("sssd").is_boolean())
                throw std::runtime_error("invalid SSH MFA phase or primary provider");
            mfa.phase = static_cast<SshMfaPhase>(stage - std::begin(sshMfaPhases));
            mfa.sssd = value.at("sssd");
            if (value.contains("experimental_generation")) {
                const auto& generation = value.at("experimental_generation");
                if (!generation.is_number_unsigned() || generation == 0)
                    throw std::runtime_error("invalid experimental SSH MFA generation");
                mfa.experimentalGeneration = generation.get<std::uint64_t>();
            }
            mfa.faillock = value.at("faillock");
            mfa.service = deserializeSshMfaPamFile(value.at("service"));
            mfa.authSlot = deserializeSshMfaPamFile(value.at("auth_slot"));
            mfa.beforeSshSha256 = value.at("before_ssh_sha256");
            mfa.targetSshSha256 = value.at("target_ssh_sha256");
            if (!value.at("ssh_publication").is_null())
                mfa.sshPublication = deserializeSshPublication(value.at("ssh_publication"));
            mfa.runtimeFacts = value.at("runtime_facts").get<std::map<std::string, std::string>>();
            action.payload = std::move(mfa);
            return true;
        } catch (const std::exception&) {
            error = "malformed Debian 13 SSH MFA journal ownership";
            return false;
        }
    }
    if (actionName == "remove_ssh_managed_policy" &&
        backend == MutationBackend::Ssh) {
        // The legacy reverse-mutation SSH payload (restore_ssh_directive) is
        // intentionally not migrated: such records fail closed as unknown
        // actions and must be resolved manually.
        UndoRemoveSshManagedPolicy payload;
        payload.policyName = value.value("policy", "");
        payload.directive = value.value("directive", "");
        payload.appliedValue = value.value("applied_value", "");
        if (payload.policyName.empty() || payload.directive.empty() ||
            payload.appliedValue.empty()) {
            error = "remove_ssh_managed_policy undo requires a policy, a "
                    "directive and an applied value";
            return false;
        }
        const auto disabledIt = value.find("disabled_mutation_ids");
        if (disabledIt != value.end()) {
            if (!disabledIt->is_array()) {
                error = "disabled_mutation_ids must be an array";
                return false;
            }
            for (const json& item : *disabledIt) {
                if (!item.is_string() || item.get<std::string>().empty()) {
                    error = "disabled mutation ids must be non-empty strings";
                    return false;
                }
                payload.disabledMutationIds.push_back(item.get<std::string>());
            }
        }
        try {
        if(value.contains("ownership_version")) {
            if(!value.at("ownership_version").is_number_unsigned()||value.at("ownership_version")>1||
               !value.at("operation_sequence").is_number_unsigned()) {error="unsupported SSH ownership version";return false;}
            payload.ownershipVersion=value.at("ownership_version").get<std::uint32_t>();
            payload.wrapperFingerprints=value.at("wrapper_fingerprints").get<std::map<std::string,std::string>>();
            payload.operationSequence=value.at("operation_sequence").get<std::uint64_t>();
        } else if(value.contains("wrapper_fingerprints")||value.contains("transition")||value.contains("operation_sequence")) {
            error="SSH ownership version missing";return false;
        }
        if(value.contains("included_wrappers"))payload.includedWrappers=deserializeSshIncluded(value.at("included_wrappers"));
        if(value.contains("transition")) {
            SshOwnershipTransition transition;
            if(!deserializeSshTransition(value.at("transition"),transition,error))return false;
            payload.transition=std::move(transition);
        }
        } catch(const std::exception&) { error="malformed SSH typed ownership contract";return false; }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_user_creation_managed_policy" &&
        backend == MutationBackend::UserCreation) {
        UndoRemoveUserCreationManagedPolicy payload;
        payload.policyName = value.value("policy", "");
        payload.configPath = value.value("config_path", "");
        const std::string kind = value.value("config_kind", "");
        if (kind == "useradd_defaults")
            payload.configKind = UserCreationConfigKind::UseraddDefaults;
        else if (kind == "adduser")
            payload.configKind = UserCreationConfigKind::Adduser;
        else {
            error = "unknown USER_CREATION config kind";
            return false;
        }
        const auto readAssignments = [&](const char* field, auto& target) {
            const auto found = value.find(field);
            if (found == value.end() || !found->is_array()) return false;
            std::set<std::string> keys;
            for (const auto& item : *found) {
                if (!item.is_object()) return false;
                UserCreationManagedAssignment assignment{
                    item.value("key", ""), item.value("line", "")};
                if (assignment.key.empty() || assignment.appliedLine.empty() ||
                    assignment.key.find_first_of("\r\n\0") != std::string::npos ||
                    assignment.appliedLine.find_first_of("\r\n\0") != std::string::npos ||
                    !keys.insert(assignment.key).second) return false;
                target.push_back(std::move(assignment));
            }
            return !target.empty();
        };
        if (payload.policyName.empty() || payload.configPath.empty() ||
            !readAssignments("applied_assignments", payload.appliedAssignments)) {
            error = "malformed USER_CREATION ownership payload";
            return false;
        }
        const auto previous = value.find("previous_applied_assignments");
        if (previous == value.end() || !previous->is_array()) {
            error = "missing USER_CREATION previous assignments";
            return false;
        }
        if (!previous->empty() &&
            !readAssignments("previous_applied_assignments",
                             payload.previousAppliedAssignments)) {
            error = "malformed USER_CREATION previous assignments";
            return false;
        }
        if (!validateUserCreationUndoPayload(payload, error)) return false;
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_identity_login_defs_managed_policy" &&
        backend == MutationBackend::IdentityLoginDefs) {
        UndoRemoveIdentityLoginDefsManagedPolicy payload;
        payload.policyName = value.value("policy", "");
        payload.configPath = value.value("config_path", "");
        payload.key = value.value("key", "");
        payload.appliedLine = value.value("applied_line", "");
        const auto previous = value.find("previous_applied_line");
        if (previous == value.end() || !previous->is_string()) {
            error = "missing identity_login_defs previous applied line";
            return false;
        }
        payload.previousAppliedLine = previous->get<std::string>();
        if (!validateIdentityLoginDefsUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_firewall_policy" &&
        backend == MutationBackend::Firewall) {
        UndoRemoveFirewallPolicy payload;
        payload.policyName = value.value("policy", "");
        if (payload.policyName.empty()) {
            error = "remove_firewall_policy undo requires a policy";
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_grub_managed_setting" &&
        backend == MutationBackend::Grub) {
        UndoRemoveGrubManagedSetting payload;
        payload.key = value.value("key", "");
        // Fail-closed STRUCTURAL parsing of applied_value: the field MUST
        // be present and MUST be a JSON string. An empty string is a VALID
        // value (e.g. grub_cmdline_linux=""), but a MISSING or non-string
        // applied_value is malformed provenance: it must never silently
        // deserialize as "" and must never escape as an uncaught JSON type
        // error. Semantic constraints (managed-key whitelist, CR/LF/NUL)
        // stay in validateGrubUndoPayload below.
        const auto appliedIt = value.find("applied_value");
        if (appliedIt == value.end() || !appliedIt->is_string()) {
            error = "remove_grub_managed_setting undo requires a string "
                    "applied_value (an empty string is valid)";
            return false;
        }
        payload.appliedValue = appliedIt->get<std::string>();
        if (!validateGrubUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_sssd_managed_setting" &&
        backend == MutationBackend::Sssd) {
        UndoRemoveSssdManagedSetting payload;
        // Fail-closed STRUCTURAL parsing: section/option MUST be present and
        // MUST be JSON strings. A non-string must never escape as an
        // uncaught JSON type error; semantic constraints (section/option
        // syntax) stay in validateSssdUndoPayload below.
        const auto sectionIt = value.find("section");
        if (sectionIt == value.end() || !sectionIt->is_string()) {
            error = "remove_sssd_managed_setting undo requires a string "
                    "section";
            return false;
        }
        payload.section = sectionIt->get<std::string>();
        const auto optionIt = value.find("option");
        if (optionIt == value.end() || !optionIt->is_string()) {
            error = "remove_sssd_managed_setting undo requires a string "
                    "option";
            return false;
        }
        payload.option = optionIt->get<std::string>();
        // Structural parsing: applied_value MUST be present and a JSON
        // string (missing/non-string/null is malformed provenance).
        const auto appliedIt = value.find("applied_value");
        if (appliedIt == value.end() || !appliedIt->is_string()) {
            error = "remove_sssd_managed_setting undo requires a string "
                    "applied_value";
            return false;
        }
        payload.appliedValue = appliedIt->get<std::string>();
        if (!validateSssdUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "restore_kerberos_scalar" &&
        backend == MutationBackend::Kerberos) {
        UndoRestoreKerberosScalar payload;
        // Fail-closed STRUCTURAL parsing of the required string fields (see
        // the SSSD branch above): semantic constraints stay in
        // validateKerberosUndoPayload.
        const auto sectionIt = value.find("section");
        if (sectionIt == value.end() || !sectionIt->is_string()) {
            error = "restore_kerberos_scalar undo requires a string section";
            return false;
        }
        payload.section = sectionIt->get<std::string>();
        const auto relationIt = value.find("relation");
        if (relationIt == value.end() || !relationIt->is_string()) {
            error = "restore_kerberos_scalar undo requires a string relation";
            return false;
        }
        payload.relation = relationIt->get<std::string>();
        const auto appliedIt = value.find("applied_value");
        if (appliedIt == value.end() || !appliedIt->is_string()) {
            error = "restore_kerberos_scalar undo requires a string "
                    "applied_value";
            return false;
        }
        payload.appliedValue = appliedIt->get<std::string>();
        const auto beforeKindIt = value.find("before_kind");
        if (beforeKindIt == value.end() || !beforeKindIt->is_string()) {
            error = "restore_kerberos_scalar undo requires a string "
                    "before_kind";
            return false;
        }
        if (*beforeKindIt == "present") {
            payload.beforeKind = KerberosBeforeKind::Present;
        } else if (*beforeKindIt == "missing") {
            payload.beforeKind = KerberosBeforeKind::Missing;
        } else {
            error = "restore_kerberos_scalar undo has unknown before_kind: " +
                beforeKindIt->get<std::string>();
            return false;
        }
        const auto rawLineIt = value.find("before_raw_line");
        if (rawLineIt == value.end() || !rawLineIt->is_string()) {
            error = "restore_kerberos_scalar undo requires a string "
                    "before_raw_line";
            return false;
        }
        payload.beforeRawLine = rawLineIt->get<std::string>();
        const auto sectionExistedIt = value.find("section_existed_before");
        if (sectionExistedIt == value.end() ||
            !sectionExistedIt->is_boolean()) {
            error = "restore_kerberos_scalar undo requires a boolean "
                    "section_existed_before";
            return false;
        }
        payload.sectionExistedBefore = sectionExistedIt->get<bool>();
        if (!validateKerberosUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_pam_provider_managed_entry" &&
        backend == MutationBackend::Pam) {
        UndoRemovePamProviderManagedEntry payload;
        // Fail-closed STRUCTURAL parsing: every field MUST be present and
        // MUST be a JSON string of the expected kind. Semantic constraints
        // (identity tokens, canonical applied body, absolute path) stay in
        // validatePamProviderManagedEntryUndoPayload.
        const auto readString = [&](const char* field,
                                    std::string& target) -> bool {
            const auto it = value.find(field);
            if (it == value.end() || !it->is_string()) {
                error = std::string(
                            "remove_pam_provider_managed_entry undo "
                            "requires a string ") +
                    field;
                return false;
            }
            target = it->get<std::string>();
            return true;
        };
        if (!readString("policy", payload.policyName) ||
            !readString("provider", payload.providerName) ||
            !readString("config_path", payload.configPath) ||
            !readString("managed_key", payload.managedKey) ||
            !readString("applied_body", payload.appliedBody)) {
            return false;
        }
        // Write/read parity: the field is ALWAYS written by
        // serializeUndoAction; a document without it is malformed (fail
        // closed). Empty string = fresh create.
        if (!readString("previous_applied_body",
                        payload.previousAppliedBody)) {
            return false;
        }
        const auto placementIt = value.find("placement");
        if (placementIt == value.end() || !placementIt->is_string()) {
            error = "remove_pam_provider_managed_entry undo requires a "
                    "string placement";
            return false;
        }
        if (*placementIt == "beginning") {
            payload.placement =
                PamProviderBlockPlacementContract::Beginning;
        } else if (*placementIt == "end") {
            payload.placement = PamProviderBlockPlacementContract::End;
        } else {
            error = "remove_pam_provider_managed_entry undo has unknown "
                    "placement: " +
                placementIt->get<std::string>();
            return false;
        }
        if (!validatePamProviderManagedEntryUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "remove_pam_provider_managed_flag" &&
        backend == MutationBackend::Pam) {
        // Step 7E: durable set-only flag provenance (PROVENANCE, never a
        // backup — no foreign line or historical content is representable).
        UndoRemovePamProviderManagedFlag payload;
        const auto readString = [&](const char* field,
                                    std::string& target) -> bool {
            const auto it = value.find(field);
            if (it == value.end() || !it->is_string()) {
                error = std::string(
                            "remove_pam_provider_managed_flag undo "
                            "requires a string ") +
                    field;
                return false;
            }
            target = it->get<std::string>();
            return true;
        };
        if (!readString("policy", payload.policyName) ||
            !readString("provider", payload.providerName) ||
            !readString("config_path", payload.configPath) ||
            !readString("managed_key", payload.managedKey)) {
            return false;
        }
        const auto appliedEnabledIt = value.find("applied_enabled");
        if (appliedEnabledIt == value.end() ||
            !appliedEnabledIt->is_boolean()) {
            error = "remove_pam_provider_managed_flag undo requires a "
                    "boolean applied_enabled";
            return false;
        }
        payload.appliedEnabled = appliedEnabledIt->get<bool>();
        const auto previousIt = value.find("previous_applied_enabled");
        if (previousIt == value.end() || !previousIt->is_string()) {
            error = "remove_pam_provider_managed_flag undo requires a "
                    "string previous_applied_enabled";
            return false;
        }
        if (*previousIt == "none") {
            payload.previousAppliedEnabled.reset();
        } else if (*previousIt == "enabled") {
            payload.previousAppliedEnabled = true;
        } else if (*previousIt == "disabled") {
            payload.previousAppliedEnabled = false;
        } else {
            error = "remove_pam_provider_managed_flag undo has an unknown "
                    "previous_applied_enabled: " +
                previousIt->get<std::string>();
            return false;
        }
        const auto placementIt = value.find("placement");
        if (placementIt == value.end() || !placementIt->is_string()) {
            error = "remove_pam_provider_managed_flag undo requires a "
                    "string placement";
            return false;
        }
        if (*placementIt == "beginning") {
            payload.placement =
                PamProviderBlockPlacementContract::Beginning;
        } else if (*placementIt == "end") {
            payload.placement = PamProviderBlockPlacementContract::End;
        } else {
            error = "remove_pam_provider_managed_flag undo has unknown "
                    "placement: " +
                placementIt->get<std::string>();
            return false;
        }
        const auto readIds = [&](const char* field,
                                 std::vector<std::string>& target) -> bool {
            const auto it = value.find(field);
            if (it == value.end() || !it->is_array()) {
                error = std::string(
                            "remove_pam_provider_managed_flag undo "
                            "requires a string array ") +
                    field;
                return false;
            }
            for (const auto& entry : *it) {
                if (!entry.is_string()) {
                    error = std::string(
                                "remove_pam_provider_managed_flag undo "
                                "requires string entries in ") +
                        field;
                    return false;
                }
                target.push_back(entry.get<std::string>());
            }
            return true;
        };
        if (!readIds("suppression_ids", payload.suppressionIds) ||
            !readIds("previous_suppression_ids",
                     payload.previousSuppressionIds)) {
            return false;
        }
        if (!validatePamProviderManagedFlagUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    if (actionName == "own_pam_provider_container" &&
        backend == MutationBackend::Pam) {
        // Durable container-level FIC ownership provenance, independent of
        // any entry record lifecycle.
        UndoOwnPamProviderContainer payload;
        const auto readString = [&](const char* field,
                                    std::string& target) -> bool {
            const auto it = value.find(field);
            if (it == value.end() || !it->is_string()) {
                error = std::string(
                            "own_pam_provider_container undo requires a "
                            "string ") +
                    field;
                return false;
            }
            target = it->get<std::string>();
            return true;
        };
        if (!readString("provider", payload.providerName) ||
            !readString("config_path", payload.configPath)) {
            return false;
        }
        if (!validatePamProviderContainerUndoPayload(payload, error)) {
            return false;
        }
        action.payload = std::move(payload);
        return true;
    }
    error = "unknown or inconsistent undo action: " + actionName +
            " for backend " + backendName;
    return false;
}

json serializeRecord(const MutationRecord& record) {
    json value;
    value["id"] = record.id;
    value["policy"] = {
        {"module", record.policy.moduleName},
        {"submodule", record.policy.submoduleName},
        {"policy", record.policy.policyName}
    };
    value["resource"] = record.resource;
    value["backend"] = mutationBackendToString(record.undo.backend);
    value["status"] = mutationStatusToString(record.status);
    value["undo"] = serializeUndoAction(record.undo);
    value["created_at_epoch"] = record.createdAtEpoch;
    value["updated_at_epoch"] = record.updatedAtEpoch;
    value["error"] = record.error;
    return value;
}

bool deserializeRecord(const json& value, MutationRecord& record, std::string& error) {
    if (!value.is_object()) {
        error = "journal record must be an object";
        return false;
    }
    const auto idIt = value.find("id");
    if (idIt == value.end() || !idIt->is_number_unsigned()) {
        error = "journal record requires an unsigned id";
        return false;
    }
    record.id = idIt->get<MutationId>();

    const auto policyIt = value.find("policy");
    if (policyIt == value.end() || !policyIt->is_object()) {
        error = "journal record requires a policy object";
        return false;
    }
    record.policy.moduleName = policyIt->value("module", "");
    record.policy.submoduleName = policyIt->value("submodule", "");
    record.policy.policyName = policyIt->value("policy", "");
    if (record.policy.moduleName.empty() || record.policy.policyName.empty()) {
        error = "journal record policy requires module and policy names";
        return false;
    }

    record.resource = value.value("resource", "");

    const auto undoIt = value.find("undo");
    if (undoIt == value.end() || !undoIt->is_object()) {
        error = "journal record requires an undo object";
        return false;
    }
    if (!deserializeUndoAction(*undoIt, record.undo, error)) {
        return false;
    }
    if ((record.undo.backend == MutationBackend::Scope ||
         std::holds_alternative<ScopeTransitionCheckpoint>(record.undo.payload)) &&
        !validScopeRecord(record, error)) return false;
    if (!validateSudoGlobalRecord(record, error)) return false;
    // Cross-field consistency: for GRUB the record identity carries the
    // managed key. record.resource MUST equal UndoRemoveGrubManagedSetting
    // .key — a disagreement means malformed provenance, which must never
    // reach apply-time repair reuse (fail closed at load, not at apply).
    if (record.undo.backend == MutationBackend::Grub) {
        const auto* grub =
            std::get_if<UndoRemoveGrubManagedSetting>(&record.undo.payload);
        if (grub == nullptr || grub->key != record.resource) {
            error = "GRUB journal resource does not match undo key: "
                    "resource '" +
                record.resource + "'";
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::Sssd && !std::holds_alternative<SssdJournalOwnership>(record.undo.payload)) {
        const auto* sssd =
            std::get_if<UndoRemoveSssdManagedSetting>(&record.undo.payload);
        if (sssd == nullptr ||
            sssd->section + "/" + sssd->option != record.resource) {
            error = "SSSD journal resource does not match undo "
                    "section/option: resource '" +
                record.resource + "'";
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::Kerberos) {
        const auto* kerberos =
            std::get_if<UndoRestoreKerberosScalar>(&record.undo.payload);
        if (kerberos == nullptr ||
            kerberos->section + "/" + kerberos->relation != record.resource) {
            error = "Kerberos journal resource does not match undo "
                    "section/relation: resource '" +
                record.resource + "'";
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::Pam) {
        if (const auto* pamEntry = std::get_if<
                UndoRemovePamProviderManagedEntry>(&record.undo.payload)) {
            if (record.policy.moduleName != "IDENTITY_ACCESS" ||
                record.policy.submoduleName != "PAM" ||
                record.policy.policyName != pamEntry->policyName ||
                record.resource != pamEntry->configPath) {
                error = "PAM journal resource/policy does not match the "
                        "managed-entry undo payload";
                return false;
            }
        } else if (const auto* pamFlag = std::get_if<
                       UndoRemovePamProviderManagedFlag>(
                       &record.undo.payload)) {
            if (record.policy.moduleName != "IDENTITY_ACCESS" ||
                record.policy.submoduleName != "PAM" ||
                record.policy.policyName != pamFlag->policyName ||
                record.resource != pamFlag->configPath) {
                error = "PAM journal resource/policy does not match the "
                        "managed-flag undo payload";
                return false;
            }
        } else if (const auto* pamContainer = std::get_if<
                       UndoOwnPamProviderContainer>(&record.undo.payload)) {
            // The container provenance identity is the dedicated
            // PAM_CONTAINER submodule: it can never collide with an entry
            // record (policy, backend, resource) for the same config path.
            if (record.policy.moduleName != "IDENTITY_ACCESS" ||
                record.policy.submoduleName != "PAM_CONTAINER" ||
                record.policy.policyName != pamContainer->providerName ||
                record.resource != pamContainer->configPath) {
                error = "PAM journal resource/policy does not match the "
                        "container-ownership undo payload";
                return false;
            }
        } else {
            const auto* pam =
                std::get_if<UndoDisablePamCapability>(&record.undo.payload);
            const auto backendIt = value.find("backend");
            if (backendIt == value.end() || !backendIt->is_string() ||
                *backendIt != "pam" || pam == nullptr ||
                record.policy.moduleName != "IDENTITY_ACCESS" ||
                record.policy.submoduleName != "PAM" ||
                record.policy.policyName != pam->capability ||
                record.resource != "capability/" + pam->capability) {
                error = "PAM journal resource/policy does not match undo capability";
                return false;
            }
        }
    }
    if (record.undo.backend == MutationBackend::UserCreation) {
        const auto* payload = std::get_if<UndoRemoveUserCreationManagedPolicy>(
            &record.undo.payload);
        if (payload == nullptr || record.policy.moduleName != "IDENTITY_ACCESS" ||
            record.policy.submoduleName != "USER_CREATION" ||
            record.policy.policyName != payload->policyName ||
            record.resource != payload->configPath) {
            error = "USER_CREATION journal identity does not match payload";
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::IdentityLoginDefs) {
        const auto* payload = std::get_if<
            UndoRemoveIdentityLoginDefsManagedPolicy>(&record.undo.payload);
        const auto* payloadSpec = payload == nullptr
            ? nullptr
            : fic::identity::login_defs::findSharedLoginDefsPolicySpec(
                  payload->policyName);
        if (payload == nullptr || payloadSpec == nullptr ||
            record.policy.moduleName != "IDENTITY_ACCESS" ||
            record.policy.submoduleName != payloadSpec->submodule ||
            record.policy.policyName != payload->policyName ||
            record.resource != payload->configPath) {
            error = "identity_login_defs journal identity does not match "
                    "payload";
            return false;
        }
    }

    MutationStatus status;
    if (!mutationStatusFromString(value.value("status", ""), status)) {
        error = "unknown mutation status: " + value.value("status", std::string());
        return false;
    }
    record.status = status;
    if (!validPamSuppressionRecord(record, error)) return false;
    if (!alt::validRecord(record, error)) return false;
    if(!validSshRecord(record,error)||!validSysctlRecord(record,error)||!sssd_payload::validRecord(record,error))return false;
    if ((record.undo.backend == MutationBackend::Desktop ||
         (std::holds_alternative<UndoRestoreDesktopScalar>(record.undo.payload) ||
          std::holds_alternative<UndoOwnDesktopArtifact>(record.undo.payload))) &&
        !validDesktopRecord(record, error)) return false;
    if (record.undo.backend == MutationBackend::Scope &&
        !validScopeRecord(record, error)) return false;

    if ((record.undo.backend == MutationBackend::DisplayManager || std::holds_alternative<UndoRemoveDisplayManagerBlock>(record.undo.payload)) &&
        !validDmRecord(record, error)) return false;
    record.createdAtEpoch = value.value("created_at_epoch", std::int64_t{0});
    record.updatedAtEpoch = value.value("updated_at_epoch", std::int64_t{0});
    record.error = value.value("error", std::string());
    return true;
}

} // namespace

// See the declaration in MutationJournal.h: the single status-aware
// suppression-wrapper authority model, shared with the PAM provider
// package preflight. preparedPamFlagSuppressionAuthority() above (anonymous
// namespace) stays the internal authority computation for future-Prepared
// transitions on the write path.
std::vector<std::string> activePamFlagSuppressionAuthority(
    const MutationRecord& record,
    const UndoRemovePamProviderManagedFlag& flag) {
    if (!record.isActive()) {
        return {};
    }
    if (record.status == MutationStatus::Prepared) {
        return preparedPamFlagSuppressionAuthority(flag);
    }
    return flag.suppressionIds;
}

bool validateDisplayManagerMutationRecord(const MutationRecord& record, std::string& error) {
    return validDmRecord(record,error);
}

std::string mutationStatusToString(MutationStatus status) {
    switch (status) {
    case MutationStatus::Prepared: return "prepared";
    case MutationStatus::Applied: return "applied";
    case MutationStatus::RolledBack: return "rolled_back";
    case MutationStatus::RollbackFailed: return "rollback_failed";
    case MutationStatus::Detached: return "detached";
    }
    return "unknown";
}

bool mutationStatusFromString(const std::string& value, MutationStatus& status) {
    if (value == "prepared") { status = MutationStatus::Prepared; return true; }
    if (value == "applied") { status = MutationStatus::Applied; return true; }
    if (value == "rolled_back") { status = MutationStatus::RolledBack; return true; }
    if (value == "rollback_failed") { status = MutationStatus::RollbackFailed; return true; }
    if (value == "detached") { status = MutationStatus::Detached; return true; }
    return false;
}

std::string mutationBackendToString(MutationBackend backend) {
    switch (backend) {
    case MutationBackend::Sysctl: return "sysctl";
    case MutationBackend::Sudo: return "sudo";
    case MutationBackend::Ssh: return "ssh";
    case MutationBackend::Firewall: return "firewall";
    case MutationBackend::Grub: return "grub";
    case MutationBackend::Sssd: return "sssd";
    case MutationBackend::Kerberos: return "kerberos";
    case MutationBackend::Pam: return "pam";
    case MutationBackend::PamSuppression: return "pam_suppression";
    case MutationBackend::UserCreation: return "user_creation";
    case MutationBackend::IdentityLoginDefs: return "identity_login_defs";
    case MutationBackend::Scope: return "scope";
    case MutationBackend::Desktop: return "desktop";
    case MutationBackend::DisplayManager: return "display_manager";
    case MutationBackend::AltGroups: return "alt_groups";
    }
    return "unknown";
}

bool mutationBackendFromString(const std::string& value, MutationBackend& backend) {
    if (value == "sysctl") { backend = MutationBackend::Sysctl; return true; }
    if (value == "sudo") { backend = MutationBackend::Sudo; return true; }
    if (value == "ssh") { backend = MutationBackend::Ssh; return true; }
    if (value == "firewall") { backend = MutationBackend::Firewall; return true; }
    if (value == "grub") { backend = MutationBackend::Grub; return true; }
    if (value == "sssd") { backend = MutationBackend::Sssd; return true; }
    if (value == "kerberos") { backend = MutationBackend::Kerberos; return true; }
    if (value == "pam_suppression") { backend = MutationBackend::PamSuppression; return true; }
    if (value == "pam") { backend = MutationBackend::Pam; return true; }
    if (value == "user_creation") { backend = MutationBackend::UserCreation; return true; }
    if (value == "identity_login_defs") { backend = MutationBackend::IdentityLoginDefs; return true; }
    if (value == "scope") { backend = MutationBackend::Scope; return true; }
    if (value == "desktop") { backend = MutationBackend::Desktop; return true; }
    if (value == "display_manager") { backend = MutationBackend::DisplayManager; return true; }
    if (value == "alt_groups") { backend = MutationBackend::AltGroups; return true; }
    return false;
}

std::string undoActionTypeName(const UndoAction& action) {
    if (std::holds_alternative<UndoRestorePamSuppression>(action.payload)) return "restore_pam_suppression";
    if (std::holds_alternative<UndoAltGroupConfig>(action.payload)) return "alt_group_config";
    if (std::holds_alternative<UndoAltRoleFile>(action.payload)) return "alt_role_file";
    if (std::holds_alternative<UndoRemoveDisplayManagerBlock>(action.payload)) return "remove_display_manager_block";
    if (std::holds_alternative<UndoOwnDesktopArtifact>(action.payload))
        return "own_desktop_artifact";
    if (std::holds_alternative<UndoRestoreDesktopScalar>(action.payload))
        return "restore_desktop_scalar";
    if (std::holds_alternative<ScopeTransitionCheckpoint>(action.payload))
        return "scope_transition_checkpoint";
    if (std::holds_alternative<UndoReleaseSudoAuthentication>(action.payload))
        return "release_sudo_authentication";
    if (std::holds_alternative<UndoReleaseSudoGlobalDefault>(action.payload))
        return "release_sudo_global_default";
    if (std::holds_alternative<UndoRemoveManagedSetting>(action.payload)) {
        return "remove_managed_setting";
    }
    if (std::holds_alternative<UndoReleaseSudoScopedDefaults>(action.payload)) {
        return "release_sudo_scoped_defaults";
    }
    if (std::holds_alternative<UndoReleaseSshMfa>(action.payload)) return "release_ssh_mfa";
    if (std::holds_alternative<UndoRemoveSshManagedPolicy>(action.payload)) {
        return "remove_ssh_managed_policy";
    }
    if (std::holds_alternative<UndoRemoveUserCreationManagedPolicy>(
            action.payload)) {
        return "remove_user_creation_managed_policy";
    }
    if (std::holds_alternative<UndoRemoveIdentityLoginDefsManagedPolicy>(
            action.payload)) {
        return "remove_identity_login_defs_managed_policy";
    }
    if (std::holds_alternative<UndoRemoveFirewallPolicy>(action.payload)) {
        return "remove_firewall_policy";
    }
    if (std::holds_alternative<UndoRemoveGrubManagedSetting>(action.payload)) {
        return "remove_grub_managed_setting";
    }
    if (std::holds_alternative<SssdJournalOwnership>(action.payload)) return "sssd_journal_ownership";
    if (std::holds_alternative<UndoRemoveSssdManagedSetting>(action.payload)) {
        return "remove_sssd_managed_setting";
    }
    if (std::holds_alternative<UndoRestoreKerberosScalar>(action.payload)) {
        return "restore_kerberos_scalar";
    }
    if (std::holds_alternative<UndoDisablePamCapability>(action.payload)) {
        return "disable_pam_capability";
    }
    if (std::holds_alternative<UndoRemovePamProviderManagedEntry>(
            action.payload)) {
        return "remove_pam_provider_managed_entry";
    }
    if (std::holds_alternative<UndoRemovePamProviderManagedFlag>(
            action.payload)) {
        return "remove_pam_provider_managed_flag";
    }
    if (std::holds_alternative<UndoOwnPamProviderContainer>(action.payload)) {
        return "own_pam_provider_container";
    }
    return "unknown";
}

MutationJournal::MutationJournal(std::filesystem::path path)
    : path_(std::move(path)) {
}

bool MutationJournal::failLoad(std::string message, std::string& error) {
    // Transactional failure: never mutate records_/nextId_/loaded_ — the
    // previous in-memory state stays for diagnostics — but revoke operational
    // trust so stale provenance cannot drive any decision.
    health_ = JournalHealth::Indeterminate;
    error = std::move(message);
    return false;
}

std::filesystem::path MutationJournal::witnessPath() const {
    return path_.string() + ".initialized";
}

bool MutationJournal::witnessIsValid(std::string& error) {
    // A valid witness requires an exact versioned document captured through
    // a regular-file descriptor (symlinks and other non-regular objects are
    // refused) AND a state-bound durability barrier: visible != durable.
    AtomicTargetState snapshot;
    std::string captureError;
    if (!AtomicFileWriter::captureTargetState(witnessPath().string(),
                                              snapshot, &captureError)) {
        error = "Initialization witness недоступен/некорректен (fail closed): " +
                captureError;
        return false;
    }
    json document;
    try {
        document = json::parse(snapshot.content);
    } catch (const json::exception& exception) {
        error = "Initialization witness повреждён (fail closed): " +
                std::string(exception.what());
        return false;
    }
    if (!document.is_object() || document.size() != 2 ||
        document.find("schema_version") == document.end() ||
        document.find("initialized") == document.end() ||
        !document["schema_version"].is_number_unsigned() ||
        document["schema_version"].get<std::uint32_t>() !=
            kWitnessSchemaVersion ||
        document["initialized"] != true) {
        error = "Initialization witness имеет неожиданное содержимое "
                "(fail closed): " +
                witnessPath().string();
        return false;
    }
    std::string durabilityError;
    if (!AtomicFileWriter::ensureTargetDurableIfCurrentState(
            witnessPath().string(), snapshot, &durabilityError)) {
        error = "Durability initialization witness не подтверждена "
                "(fail closed): " +
                durabilityError;
        return false;
    }
    return true;
}

bool MutationJournal::createWitness(std::string& error) {
    json document;
    document["schema_version"] = kWitnessSchemaVersion;
    document["initialized"] = true;
    AtomicWriteOptions options;
    // Exclusive create: never silently replace a foreign object occupying
    // the witness path (a directory, a symlink, a malformed file, or a
    // concurrently created witness).
    options.createIfMissing = true;
    options.rejectSymlink = true;
    options.exclusiveCreate = true;
    options.fileMode = 0600;
    AtomicWriteResult result;
    if (!AtomicFileWriter::writeWithResult(witnessPath().string(),
                                           document.dump(2) + "\n", options,
                                           &error, &result)) {
        if (!result.installed) {
            // Not installed: either a race (another process created the
            // witness between the existence check and the commit) or a real
            // creation failure. Accept only a valid durable witness.
            std::string witnessError;
            if (witnessIsValid(witnessError)) {
                error.clear();
                return true;
            }
            error = "Не удалось создать initialization witness (fail closed): " +
                    error + "; " + witnessError;
            return false;
        }
        // installed != durable: the rename published the witness but the
        // parent directory fsync failed. Finish the durability transparently
        // against the exact installed state; otherwise fail closed — the
        // next startup will take the migration path (J exists + W missing).
        std::string barrierError;
        if (result.installedTargetState.has_value() &&
            AtomicFileWriter::ensureTargetDurableIfCurrentState(
                witnessPath().string(), *result.installedTargetState,
                &barrierError)) {
            error.clear();
            return true;
        }
        error = "Initialization witness записан (rename), но durability "
                "подтвердить не удалось (fail closed): " +
                barrierError;
        return false;
    }
    return true;
}

bool MutationJournal::initializeOrLoad(std::string& error) {
    if (lifecycleInitialized_) {
        // Completed witness-aware lifecycle: strict live reload. After the
        // persistent initialization the disappearance of the journal is
        // NEVER a valid empty bootstrap (follow-up 6/7 semantics) — a raw
        // reload must not bypass the persistent witness state.
        return loadExisting(error);
    }
    return initializeFresh(error);
}

bool MutationJournal::initializeFresh(std::string& error) {
    // Bounded witness-aware state table. An exclusive-create conflict means
    // another FIC instance created the journal concurrently: the state table
    // is re-classified (the file is NEVER replaced). A hostile writer racing
    // forever cannot be served forever either — after the bounded number of
    // passes the initialization fails closed with explicit diagnostics.
    constexpr int kMaxStateTablePasses = 3;
    for (int pass = 0; pass < kMaxStateTablePasses; ++pass) {
        // Persistent (journal, witness) presence probe.
        std::error_code journalProbeError;
        const std::filesystem::file_status journalStatus =
            std::filesystem::status(path_, journalProbeError);
        if (journalProbeError &&
            journalStatus.type() != std::filesystem::file_type::not_found) {
            return failLoad("Не удалось проверить наличие mutation journal " +
                                path_.string() + ": " +
                                journalProbeError.message(),
                            error);
        }
        const bool journalMissing =
            journalStatus.type() == std::filesystem::file_type::not_found ||
            !std::filesystem::exists(journalStatus);

        std::error_code witnessProbeError;
        const std::filesystem::file_status witnessStatus =
            std::filesystem::status(witnessPath(), witnessProbeError);
        if (witnessProbeError &&
            witnessStatus.type() != std::filesystem::file_type::not_found) {
            return failLoad("Не удалось проверить наличие initialization "
                            "witness " +
                                witnessPath().string() + ": " +
                                witnessProbeError.message(),
                            error);
        }
        const bool witnessMissing =
            witnessStatus.type() == std::filesystem::file_type::not_found ||
            !std::filesystem::exists(witnessStatus);

        if (journalMissing) {
            if (witnessMissing) {
                switch (bootstrapVirgin(error)) {
                    case BootstrapOutcome::Installed:
                        return true;
                    case BootstrapOutcome::ConflictJournalExists:
                        // Another instance created the journal between the
                        // probe and the exclusive install. Never assume it
                        // is our empty journal: re-evaluate the persistent
                        // state table (bounded); the journal will be loaded
                        // and validated through the normal strict rules.
                        continue;
                    case BootstrapOutcome::Failed:
                        return false;
                }
            }
            // Witness present (valid or not) while the journal is missing. A
            // valid witness means the journal lifecycle was initialized
            // before: its disappearance is provenance loss, never a virgin
            // bootstrap. An invalid witness is a persistent-state anomaly.
            // Neither may be healed automatically.
            std::string witnessError;
            if (witnessIsValid(witnessError)) {
                return failLoad(
                    "Mutation journal is missing although its persistent "
                    "initialization witness exists; rollback provenance may "
                    "have been lost; manual provenance recovery is required: " +
                        path_.string(),
                    error);
            }
            return failLoad("Persistent-state anomaly: mutation journal "
                            "отсутствует, initialization witness некорректен "
                            "(fail closed): " +
                                witnessError,
                            error);
        }
        return initializeExistingJournal(witnessMissing, error);
    }
    return failLoad("Witness-aware initialization не завершилась после "
                    "ограниченного числа попыток разрешения concurrent "
                    "bootstrap race (fail closed): " +
                        path_.string(),
                    error);
}

bool MutationJournal::validatePersistentStateReadOnly(std::string& error) {
    // Same persistent (journal, witness) presence probe as the witness-aware
    // state table of initializeOrLoad(). Read-only: a probe never mutates.
    std::error_code journalProbeError;
    const std::filesystem::file_status journalStatus =
        std::filesystem::status(path_, journalProbeError);
    if (journalProbeError &&
        journalStatus.type() != std::filesystem::file_type::not_found) {
        return failLoad("Не удалось проверить наличие mutation journal " +
                            path_.string() + ": " +
                            journalProbeError.message(),
                        error);
    }
    const bool journalMissing =
        journalStatus.type() == std::filesystem::file_type::not_found ||
        !std::filesystem::exists(journalStatus);

    std::error_code witnessProbeError;
    const std::filesystem::file_status witnessStatus =
        std::filesystem::status(witnessPath(), witnessProbeError);
    if (witnessProbeError &&
        witnessStatus.type() != std::filesystem::file_type::not_found) {
        return failLoad("Не удалось проверить наличие initialization "
                        "witness " +
                            witnessPath().string() + ": " +
                            witnessProbeError.message(),
                        error);
    }
    const bool witnessMissing =
        witnessStatus.type() == std::filesystem::file_type::not_found ||
        !std::filesystem::exists(witnessStatus);

    if (journalMissing) {
        // Nothing may be bootstrapped, healed or migrated read-only: the
        // runtime would either bootstrap a virgin journal (a write) or fail
        // closed; neither leaves usable provenance for a read-only caller.
        if (witnessMissing) {
            return failLoad(
                "Persistent-state validation (read-only): mutation journal "
                "отсутствует, initialization witness отсутствует (virgin "
                "state); read-only validation cannot bootstrap a journal "
                "(fail closed): " +
                    path_.string(),
                error);
        }
        std::string witnessError;
        if (witnessIsValid(witnessError)) {
            return failLoad(
                "Persistent-state validation (read-only): mutation journal "
                "is missing although its initialization witness exists; "
                "rollback provenance may have been lost (fail closed): " +
                    path_.string(),
                error);
        }
        return failLoad(
            "Persistent-state validation (read-only): mutation journal "
            "отсутствует, initialization witness некорректен "
            "(fail closed): " +
                witnessError,
            error);
    }

    // Journal exists. The runtime lifecycle accepts this branch only after
    // the witness is proven (normal startup) or durably created
    // (migration). The migration branch is a WRITE, which a read-only
    // validation must never perform, so the pending-migration state stays
    // indeterminate until it is completed through the normal daemon
    // lifecycle.
    if (witnessMissing) {
        return failLoad(
            "Persistent-state validation (read-only): mutation journal "
            "exists without its initialization witness (pending migration); "
            "read-only validation must not create the witness — complete "
            "the journal migration through the normal daemon lifecycle and "
            "retry (fail closed): " +
                path_.string(),
            error);
    }
    std::string witnessError;
    if (!witnessIsValid(witnessError)) {
        return failLoad(
            "Persistent-state validation (read-only): mutation journal "
            "корректен, но initialization witness некорректен "
            "(fail closed): " +
                witnessError,
            error);
    }
    // Strict existing-journal proof: identical parser/durability flow to the
    // runtime normal-startup branch; a vanished or replaced journal fails
    // closed and nothing is ever written.
    if (!loadExisting(error)) {
        return false;
    }
    lifecycleInitialized_ = true;
    error.clear();
    return true;
}

bool MutationJournal::initializeExistingJournal(bool witnessMissing,
                                                std::string& error) {
    // Journal exists: strict load only — a vanished journal inside this
    // transaction must never heal into an empty journal.
    if (witnessMissing) {
        // Migration / interrupted bootstrap:
        //   loadExisting J → create/prove W → FINAL loadExisting proof J
        // The lifecycle becomes initialized only after BOTH persistent
        // objects were proven within the same transaction.
        if (!loadExisting(error)) {
            return false;
        }
        if (!createWitness(error)) {
            // lifecycleInitialized_ stays false: the witness-aware
            // initialization did NOT complete. A retry on this object
            // re-runs the witness-aware state table (never a raw reload
            // that would bypass the witness).
            return failLoad("Не удалось создать initialization witness "
                            "после успешной proof journal (fail closed): " +
                                error,
                            error);
        }
        if (beforeFinalJournalProofHook()) {
            beforeFinalJournalProofHook()();
        }
        // Final re-proof: between the first proof and the witness creation
        // the journal may have disappeared or been replaced. This is not a
        // filesystem transaction — the known residual re-proof→fsync TOCTOU
        // after this point remains.
        if (!loadExisting(error)) {
            return false;
        }
        lifecycleInitialized_ = true;
        error.clear();
        return true;
    }
    std::string witnessError;
    if (!witnessIsValid(witnessError)) {
        return failLoad("Persistent-state anomaly: mutation journal "
                        "корректен, но initialization witness некорректен "
                        "(fail closed): " +
                            witnessError,
                        error);
    }
    // Normal startup: prove both persistent objects, then publish the
    // operational lifecycle state.
    if (!loadExisting(error)) {
        return false;
    }
    lifecycleInitialized_ = true;
    error.clear();
    return true;
}

MutationJournal::BootstrapOutcome MutationJournal::bootstrapVirgin(
    std::string& error) {
    // Virgin bootstrap: create a real schema-valid empty journal FIRST with
    // NO-REPLACE semantics (journal-before-witness ordering keeps a crash
    // between the two phases recoverable through the migration path).
    // Invariant: bootstrap code NEVER replaces an existing journal — a
    // concurrent instance's journal (already carrying provenance records)
    // must not be destroyable by our empty temp document.
    json document;
    document["schema_version"] = kSchemaVersion;
    document["next_id"] = 1;
    document["records"] = json::array();
    AtomicWriteOptions options;
    options.createIfMissing = true;
    options.rejectSymlink = true;
    // Exclusive install: no-replace semantics — the commit fails if any
    // object occupies the target at commit time.
    options.exclusiveCreate = true;
    options.fileMode = 0600;
    // Copy before invoking: the hook may reassign/clear the slot while it
    // runs; destroying the executing std::function would be UB.
    if (auto hook = beforeVirginJournalInstallHook()) {
        hook();
    }
    AtomicWriteResult result;
    if (!AtomicFileWriter::writeWithResult(path_.string(),
                                           document.dump(2) + "\n", options,
                                           &error, &result)) {
        if (!result.installed) {
            // Distinguish "target appeared due to the bootstrap race" from a
            // real filesystem failure by re-probing the path (never by errno
            // text).
            std::error_code probeError;
            const std::filesystem::file_status status =
                std::filesystem::status(path_, probeError);
            if (!probeError && std::filesystem::exists(status)) {
                // Another instance won the bootstrap race for the journal.
                // NEVER assume it is our empty journal: re-classify through
                // the state table (the journal will be loaded and validated
                // through the normal strict regular-file rules; a symlink or
                // another non-regular object fails closed there).
                return BootstrapOutcome::ConflictJournalExists;
            }
            // Not installed, target absent: nothing was published and the
            // witness was not created; the next startup retries the
            // bootstrap.
            failLoad("Не удалось создать пустой mutation journal "
                     "(fail closed): " +
                         error,
                     error);
            return BootstrapOutcome::Failed;
        }
        // installed != durable: the rename published the empty journal but
        // the parent directory fsync failed. Finish the durability
        // transparently against the exact installed state; otherwise fail
        // closed — the next startup sees J exists + W missing and takes the
        // migration path.
        std::string barrierError;
        if (!(result.installedTargetState.has_value() &&
              AtomicFileWriter::ensureTargetDurableIfCurrentState(
                  path_.string(), *result.installedTargetState,
                  &barrierError))) {
            failLoad("Пустой mutation journal записан (rename), но durability "
                     "подтвердить не удалось (fail closed): " +
                         barrierError,
                     error);
            return BootstrapOutcome::Failed;
        }
        error.clear();
    }
    if (!createWitness(error)) {
        failLoad("Не удалось создать initialization witness "
                 "(fail closed): " +
                     error,
                 error);
        return BootstrapOutcome::Failed;
    }
    // Copy before invoking: the hook may reassign/clear the slot while it
    // runs; destroying the executing std::function would be UB.
    if (auto hook = beforeFinalJournalProofHook()) {
        hook();
    }
    // Final strict proof of the freshly created pair: if the journal
    // disappeared after the witness was created, this fails closed —
    // critically NOT into an empty Healthy journal.
    if (!loadExisting(error)) {
        return BootstrapOutcome::Failed;
    }
    lifecycleInitialized_ = true;
    return BootstrapOutcome::Installed;
}

bool MutationJournal::load(std::string& error) {
    // Raw primitive: legacy bootstrap semantics (see the header comment).
    return loadImpl(MissingJournalPolicy::AllowFreshEmpty, error);
}

bool MutationJournal::loadExisting(std::string& error) {
    // Strict primitive: the journal is required to exist — a missing file is
    // ALWAYS an error here, never an empty bootstrap.
    return loadImpl(MissingJournalPolicy::RequireExisting, error);
}

bool MutationJournal::loadImpl(MissingJournalPolicy policy,
                               std::string& error) {
    std::error_code probeError;
    const std::filesystem::file_status status =
        std::filesystem::status(path_, probeError);
    if (probeError &&
        status.type() != std::filesystem::file_type::not_found) {
        return failLoad("Не удалось проверить наличие mutation journal " +
                            path_.string() + ": " + probeError.message(),
                        error);
    }
    if (status.type() == std::filesystem::file_type::not_found ||
        !std::filesystem::exists(status)) {
        // A missing journal is an empty journal ONLY for the raw legacy
        // primitive (AllowFreshEmpty) during the initial bootstrap of a
        // never-loaded journal object. The disappearance of a previously
        // known journal (loaded, or already Indeterminate) — and ANY missing
        // journal under the strict witness-aware policy — does not prove
        // that the earlier ambiguous provenance safely vanished: it must
        // fail closed instead of healing into an empty Healthy journal.
        const bool bootstrapMissing =
            policy == MissingJournalPolicy::AllowFreshEmpty &&
            !loaded_ && health_ == JournalHealth::Healthy;
        if (bootstrapMissing) {
            records_.clear();
            nextId_ = 1;
            loaded_ = true;
            error.clear();
            return true;
        }
        if (policy == MissingJournalPolicy::RequireExisting) {
            return failLoad("Mutation journal is missing (strict "
                            "existing-journal load); provenance cannot be "
                            "treated as empty: " +
                                path_.string(),
                            error);
        }
        return failLoad("Mutation journal disappeared during reload/recovery; "
                        "provenance cannot be treated as empty: " +
                            path_.string(),
                        error);
    }

    // Snapshot-bound read: capture the exact current document (identity,
    // metadata, content) through one descriptor. Parsing happens strictly
    // against snapshot.content, so a durability confirmation later in this
    // function always refers to the same bytes that were parsed.
    AtomicTargetState snapshot;
    std::string captureError;
    if (!AtomicFileWriter::captureTargetState(path_.string(), snapshot,
                                              &captureError)) {
        // The file exists but cannot be opened/read: never treat permission,
        // symlink or I/O failures as an absent journal (fail closed).
        return failLoad("Существующий mutation journal недоступен для чтения "
                        "(fail closed): " +
                            captureError,
                        error);
    }
    if (snapshot.content.empty()) {
        // An existing zero-byte journal is corrupted persistent security
        // state: fail closed instead of silently assuming an empty journal.
        // A valid empty journal must carry the schema document.
        return failLoad("Mutation journal существует, но пуст (fail closed): " +
                            path_.string(),
                        error);
    }

    // Test-only seam: an external writer may replace the journal between the
    // capture and the re-proof below; the re-proof must detect it.
    if (loadAfterCaptureHook()) {
        loadAfterCaptureHook()();
    }

    const std::string& content = snapshot.content;

    json document;
    try {
        document = json::parse(content);
    } catch (const json::exception& exception) {
        return failLoad("Mutation journal повреждён (fail closed): " +
                            std::string(exception.what()),
                        error);
    }
    if (!document.is_object()) {
        return failLoad(
            "Mutation journal должен быть JSON-объектом (fail closed)", error);
    }
    const auto schemaIt = document.find("schema_version");
    if (schemaIt == document.end() || !schemaIt->is_number_unsigned()) {
        return failLoad(
            "Mutation journal не содержит schema_version (fail closed)",
            error);
    }
    if (*schemaIt != kSchemaVersion && *schemaIt != 2) {
        return failLoad("Неподдерживаемая schema_version mutation journal: " +
                            schemaIt->dump(),
                        error);
    }
    const auto nextIdIt = document.find("next_id");
    if (nextIdIt == document.end() || !nextIdIt->is_number_unsigned()) {
        return failLoad(
            "Mutation journal не содержит корректный next_id (fail closed)",
            error);
    }
    const auto recordsIt = document.find("records");
    if (recordsIt == document.end() || !recordsIt->is_array()) {
        return failLoad(
            "Mutation journal не содержит массив records (fail closed)",
            error);
    }

    // Transactional parse: everything above worked on local state; the
    // in-memory journal is only replaced after the parsed snapshot was
    // re-proved and durably confirmed.
    std::vector<MutationRecord> parsed;
    parsed.reserve(recordsIt->size());
    for (const json& item : *recordsIt) {
        MutationRecord record;
        std::string recordError;
        if (!deserializeRecord(item, record, recordError)) {
            return failLoad("Mutation journal содержит некорректную запись "
                            "(fail closed): " +
                                recordError,
                            error);
        }
        parsed.push_back(std::move(record));
    }

    if(schemaIt->get<std::uint32_t>()==2)for(const auto& record:parsed) {
        if(std::holds_alternative<SssdJournalOwnership>(record.undo.payload))
            return failLoad("SSSD typed operations require journal schema 3",error);
        if (std::holds_alternative<UndoReleaseSshMfa>(record.undo.payload))
            return failLoad("SSH MFA ownership requires journal schema 3",error);
        if(const auto* ssh=std::get_if<UndoRemoveSshManagedPolicy>(&record.undo.payload);ssh&&
           (ssh->ownershipVersion||ssh->operationSequence||ssh->transition))
            return failLoad("SSH typed operations require journal schema 3",error);
    }
    const MutationId parsedNextId = nextIdIt->get<MutationId>();
    for (const MutationRecord& record : parsed) {
        if (record.id >= parsedNextId) {
            return failLoad(
                "Mutation journal содержит id без next_id (fail closed)",
                error);
        }
    }
    for (std::size_t outer = 0; outer < parsed.size(); ++outer) {
        for (std::size_t inner = outer + 1; inner < parsed.size(); ++inner) {
            if (parsed[outer].id == parsed[inner].id) {
                return failLoad(
                    "Mutation journal содержит дубликат id (fail closed)",
                    error);
            }
        }
    }
    // At most one ACTIVE record may exist for one logical mutation identity
    // (policy, backend, resource): prepareMutation() idempotent refresh and
    // all repair reuse paths rely on this invariant for unambiguous
    // provenance. Two simultaneously active records for one identity mean
    // ambiguous provenance — fail closed at load. Historical resolved
    // records (RolledBack / Detached) NEVER conflict with an active record:
    // mutation history must be preserved.
    for (std::size_t outer = 0; outer < parsed.size(); ++outer) {
        if (!parsed[outer].isActive()) {
            continue;
        }
        for (std::size_t inner = outer + 1; inner < parsed.size(); ++inner) {
            if (!parsed[inner].isActive()) {
                continue;
            }
            if (parsed[outer].policy == parsed[inner].policy &&
                parsed[outer].undo.backend == parsed[inner].undo.backend &&
                parsed[outer].resource == parsed[inner].resource) {
                return failLoad(
                    "Mutation journal содержит несколько активных записей "
                    "одного logical mutation identity (policy, backend, "
                    "resource): '" +
                        parsed[outer].resource + "' (fail closed)",
                    error);
            }
        }
    }
    // Container ownership invariant: at most ONE ACTIVE
    // own_pam_provider_container provenance may exist per physical config
    // path, regardless of provider. The generic (policy, backend, resource)
    // invariant above cannot catch two different providers claiming the
    // same file (their policy identities differ); the write path refuses
    // such a state, so the loader must reject it too (write/read semantic
    // parity) — container provenance is the authorization foundation of the
    // future unlink. Historical resolved records (RolledBack / Detached)
    // NEVER conflict with an active claim: mutation history is preserved.
    for (std::size_t outer = 0; outer < parsed.size(); ++outer) {
        if (!parsed[outer].isActive()) {
            continue;
        }
        const auto* outerContainer =
            std::get_if<UndoOwnPamProviderContainer>(
                &parsed[outer].undo.payload);
        if (outerContainer == nullptr) {
            continue;
        }
        for (std::size_t inner = outer + 1; inner < parsed.size(); ++inner) {
            if (!parsed[inner].isActive()) {
                continue;
            }
            const auto* innerContainer =
                std::get_if<UndoOwnPamProviderContainer>(
                    &parsed[inner].undo.payload);
            if (innerContainer != nullptr &&
                innerContainer->configPath == outerContainer->configPath) {
                return failLoad(
                    "Mutation journal содержит несколько активных "
                    "own_pam_provider_container provenance для одного "
                    "config path: '" +
                        outerContainer->configPath + "' (fail closed)",
                    error);
            }
        }
    }

    // Step 7E invariant: ONE suppression id may never be provable rollback
    // authority of TWO active PAM flag records of the SAME physical file.
    // Two active claims over one physical wrapper would give it ambiguous
    // rollback authority (which record releases it?), so the state is
    // journal corruption — fail closed at load (write/read semantic parity
    // with the executor's provenance proof).
    //
    // Per-record authority comes from the shared status-aware helper
    // activePamFlagSuppressionAuthority() — the single authority model
    // also enforced by prepareMutation() on the write path (see the
    // helper for the status → authority table).
    //
    // The comparison is scoped by configPath: a suppression id is a token
    // of ONE physical file namespace (Step 7E §11), so identical ids in
    // records of DIFFERENT provider primaries are independent provenance,
    // never a conflict.
    for (std::size_t outer = 0; outer < parsed.size(); ++outer) {
        if (!parsed[outer].isActive()) {
            continue;
        }
        const auto* outerFlag = std::get_if<UndoRemovePamProviderManagedFlag>(
            &parsed[outer].undo.payload);
        if (outerFlag == nullptr) {
            continue;
        }
        const std::vector<std::string> outerAuthority =
            activePamFlagSuppressionAuthority(parsed[outer], *outerFlag);
        for (std::size_t inner = outer + 1; inner < parsed.size(); ++inner) {
            if (!parsed[inner].isActive()) {
                continue;
            }
            const auto* innerFlag =
                std::get_if<UndoRemovePamProviderManagedFlag>(
                    &parsed[inner].undo.payload);
            if (innerFlag == nullptr ||
                innerFlag->configPath != outerFlag->configPath) {
                continue;
            }
            const std::vector<std::string> innerAuthority =
                activePamFlagSuppressionAuthority(parsed[inner], *innerFlag);
            for (const std::string& id : outerAuthority) {
                if (std::find(innerAuthority.begin(), innerAuthority.end(),
                              id) != innerAuthority.end()) {
                    return failLoad(
                        "Mutation journal содержит suppression id '" + id +
                            "' в нескольких активных PAM flag records для " +
                            outerFlag->configPath +
                            ": неоднозначная rollback authority (fail "
                            "closed)",
                        error);
                }
            }
        }
    }

    // The parsed document is proven, but readable != durable: the visible
    // file may still be the result of a rename whose parent directory fsync
    // never completed. Re-prove the exact captured snapshot against the
    // current path (an external writer may have replaced the journal since
    // the capture) and run the durability barrier BEFORE publishing anything.
    std::string durabilityError;
    if (!AtomicFileWriter::ensureTargetDurableIfCurrentState(
            path_.string(), snapshot, &durabilityError)) {
        // Fail closed: without the proven durability of the exact parsed
        // snapshot the journal must not become operational. The previous
        // in-memory state is left untouched; health is poisoned so that no
        // operational decision (reads included) may use ambiguous provenance
        // until a successful load() or a daemon restart.
        return failLoad("Durability mutation journal не подтверждена для "
                        "прочитанного snapshot (fail closed): " +
                            durabilityError,
                        error);
    }

    if(!sssd_payload::validContainerLinks(parsed,error))return failLoad(error,error);
    records_ = std::move(parsed);
    nextId_ = parsedNextId;
    loaded_ = true;
    // The exact captured document was parsed, re-proved against the path and
    // durably confirmed: an ambiguous earlier persistence is now resolved
    // against actual persistent state, so the journal is usable again.
    health_ = JournalHealth::Healthy;
    error.clear();
    return true;
}

MutationRecord* MutationJournal::find(MutationId id) {
    for (MutationRecord& record : records_) {
        if (record.id == id) {
            return &record;
        }
    }
    return nullptr;
}

MutationJournal::PersistOutcome MutationJournal::persist(std::string& error) {
    json document;
    document["schema_version"] = kSchemaVersion;
    document["next_id"] = nextId_;
    json records = json::array();
    for (const MutationRecord& record : records_) {
        records.push_back(serializeRecord(record));
    }
    document["records"] = std::move(records);

    AtomicWriteOptions options;
    options.createIfMissing = true;
    options.rejectSymlink = true;
    options.fileMode = 0600;
    AtomicWriteResult result;
    if (!AtomicFileWriter::writeWithResult(path_.string(), document.dump(2) + "\n",
                                           options, &error, &result)) {
        if (!result.installed) {
            // The new document was never published by rename: the persistent
            // journal definitely still holds the previous content, so the
            // caller may safely restore the in-memory state.
            return PersistOutcome::NotInstalled;
        }
        // Post-rename durability failure: the journal target already carries
        // the new document, but the rename is not crash-durable yet. Finish
        // the durability transparently instead of reporting an ambiguous
        // failure (memory=old / disk=new must never continue as normal).
        std::string barrierError;
        if (result.installedTargetState.has_value() &&
            AtomicFileWriter::ensureTargetDurableIfCurrentState(
                path_.string(), *result.installedTargetState, &barrierError)) {
            return PersistOutcome::Persisted;
        }
        error = "Mutation journal записан (rename), но durability "
                "подтвердить не удалось; journal переведён в состояние "
                "Indeterminate (fail closed до успешного reload): " +
                barrierError;
        return PersistOutcome::Indeterminate;
    }
    return PersistOutcome::Persisted;
}

bool MutationJournal::prepareMutation(MutationRecord record,MutationId& id,std::string& error) {
    return prepareMutationImpl(std::move(record),id,error,false);
}
bool MutationJournal::prepareMutationImpl(MutationRecord record,MutationId& id,std::string& error,bool sshInitial) {
    if (!validPamSuppressionRecord(record, error)) return false;
    if (!alt::validRecord(record, error)) return false;
    if (std::holds_alternative<SssdJournalOwnership>(record.undo.payload)) {
        error="SSSD I4 ownership requires typed transaction API";return false;
    }
    if (!validateSudoGlobalRecord(record, error)||!validSshRecord(record,error)||!validSysctlRecord(record,error)) return false;
    if (std::holds_alternative<UndoReleaseSshMfa>(record.undo.payload) && !sshInitial) {
        error = "SSH MFA ownership requires the typed journal API";
        return false;
    }
    if(const auto* ssh=std::get_if<UndoRemoveSshManagedPolicy>(&record.undo.payload);ssh&&(ssh->transition||!ssh->includedWrappers.empty())&&!sshInitial) {
        error="SSH transitions require the typed journal API";return false;
    }
    if (!loaded_) {
        error = "Mutation journal не загружен";
        return false;
    }
    if (health_ == JournalHealth::Indeterminate) {
        error = "Mutation journal в состоянии Indeterminate: результат "
                "последней persist-операции не был надёжно завершён; "
                "требуется успешный reload journal";
        return false;
    }
    if (record.policy.moduleName.empty() || record.policy.policyName.empty()) {
        error = "Mutation record требует module и policy";
        return false;
    }
    if (record.resource.empty()) {
        error = "Mutation record требует resource";
        return false;
    }
    if ((record.undo.backend == MutationBackend::Scope ||
         std::holds_alternative<ScopeTransitionCheckpoint>(record.undo.payload)) &&
        !validScopeRecord(record, error)) return false;
    if ((record.undo.backend == MutationBackend::Desktop ||
         (std::holds_alternative<UndoRestoreDesktopScalar>(record.undo.payload) ||
          std::holds_alternative<UndoOwnDesktopArtifact>(record.undo.payload))) &&
        !validDesktopRecord(record, error)) return false;
    if (record.undo.backend == MutationBackend::Desktop &&
        std::holds_alternative<UndoRestoreDesktopScalar>(record.undo.payload)) {
        const auto& incoming = std::get<UndoRestoreDesktopScalar>(record.undo.payload);
        const MutationRecord* predecessor = nullptr;
        for (const auto& existing : records_) {
            if (existing.isActive() && existing.policy == record.policy &&
                existing.undo.backend == record.undo.backend && existing.resource == record.resource)
                predecessor = &existing;
        }
        if (!predecessor) {
            if (incoming.hadApplied || incoming.previousAppliedLine || incoming.phase != "ensure") {
                error = "fresh desktop scalar must not claim previous ownership or release authority";
                return false;
            }
        } else {
            const auto& previous = std::get<UndoRestoreDesktopScalar>(predecessor->undo.payload);
            if (incoming.originalLine != previous.originalLine ||
                incoming.originalLockLine != previous.originalLockLine ||
                (previous.hadApplied && !incoming.hadApplied) ||
                (previous.phase == "release" && incoming.phase != "release") ||
                (incoming.previousAppliedLine &&
                 incoming.previousAppliedLine != previous.previousAppliedLine &&
                 *incoming.previousAppliedLine != previous.appliedLine)) {
                error = "desktop scalar refresh would lose or invent ownership provenance";
                return false;
            }
        }
    }
    if (const auto* incoming = std::get_if<UndoOwnDesktopArtifact>(&record.undo.payload)) {
        const UndoOwnDesktopArtifact* previous = nullptr;
        for (const auto& existing : records_)
            if (existing.isActive() && existing.resource == record.resource && existing.undo.backend == MutationBackend::Desktop)
                previous = std::get_if<UndoOwnDesktopArtifact>(&existing.undo.payload);
        if ((!previous && (incoming->hadApplied || incoming->phase != "ensure")) ||
            (previous && ((previous->hadApplied && (!incoming->hadApplied || incoming->device != previous->device || incoming->inode != previous->inode)) ||
                          (previous->phase == "release" && incoming->phase != "release")))) {
            error = "GNOME artifact refresh loses or invents ownership"; return false;
        }
    }
    if ((record.undo.backend == MutationBackend::DisplayManager || std::holds_alternative<UndoRemoveDisplayManagerBlock>(record.undo.payload)) &&
        !validDmRecord(record, error)) return false;
    if (const auto* incoming = std::get_if<UndoRemoveDisplayManagerBlock>(&record.undo.payload)) {
        const UndoRemoveDisplayManagerBlock* previous = nullptr;
        for (const auto& existing : records_)
            if (existing.isActive() && existing.resource == record.resource && existing.undo.backend == MutationBackend::DisplayManager)
                previous = std::get_if<UndoRemoveDisplayManagerBlock>(&existing.undo.payload);
        if ((!previous && (incoming->hadApplied || incoming->phase != "ensure" || incoming->creationDevice || incoming->creationInode)) ||
            (previous && (incoming->manager != previous->manager || incoming->route != previous->route ||
                incoming->seats != previous->seats || incoming->createdFile != previous->createdFile ||
                incoming->separator != previous->separator || (previous->hadApplied && (!incoming->hadApplied ||
                    incoming->creationDevice != previous->creationDevice || incoming->creationInode != previous->creationInode)) ||
                (previous->phase == "release" && incoming->phase != "release")))) {
            error = "DM refresh loses or invents ownership"; return false;
        }
    }
    // Record consistency before ANY refresh/insert: for GRUB the logical
    // identity carries the managed key, so the payload MUST agree with it
    // (record.resource == undo.key). The payload itself must satisfy the
    // SAME rules the loader enforces (see validateGrubUndoPayload): the
    // writer must never persist a record the loader would reject. An
    // empty appliedValue is valid (applied policy value "" is legitimate).
    // A malformed record is never silently refreshed or persisted — fail
    // closed. Other backends keep their existing semantics unchanged.
    if (record.undo.backend == MutationBackend::Grub) {
        const auto* grub =
            std::get_if<UndoRemoveGrubManagedSetting>(&record.undo.payload);
        if (grub == nullptr || grub->key != record.resource) {
            error = "GRUB mutation record требует undo key == resource ('" +
                record.resource + "'): "
                "payload не согласован с identity (fail closed)";
            return false;
        }
        if (!validateGrubUndoPayload(*grub, error)) {
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::Sssd && !std::holds_alternative<SssdJournalOwnership>(record.undo.payload)) {
        const auto* sssd =
            std::get_if<UndoRemoveSssdManagedSetting>(&record.undo.payload);
        const std::string expectedResource =
            sssd == nullptr ? std::string() : sssd->section + "/" + sssd->option;
        if (sssd == nullptr || expectedResource != record.resource) {
            error = "SSSD mutation record требует resource "
                    "'<section>/<option>', согласованный с undo payload ('" +
                record.resource + "'): payload не согласован с identity "
                "(fail closed)";
            return false;
        }
        if (!validateSssdUndoPayload(*sssd, error)) {
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::Kerberos) {
        const auto* kerberos =
            std::get_if<UndoRestoreKerberosScalar>(&record.undo.payload);
        const std::string expectedResource =
            kerberos == nullptr
                ? std::string()
                : kerberos->section + "/" + kerberos->relation;
        if (kerberos == nullptr || expectedResource != record.resource) {
            error = "Kerberos mutation record требует resource "
                    "'<section>/<relation>', согласованный с undo payload ('" +
                record.resource + "'): payload не согласован с identity "
                "(fail closed)";
            return false;
        }
        if (!validateKerberosUndoPayload(*kerberos, error)) {
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::Pam) {
        if (const auto* pamEntry = std::get_if<
                UndoRemovePamProviderManagedEntry>(&record.undo.payload)) {
            // The logical identity carries the managed-entry ownership
            // tuple: resource == provider config path, policy name ==
            // payload policy identity. The mutation id of this record IS
            // the physical mutation id written into the managed entry.
            const std::string expectedModule = "IDENTITY_ACCESS";
            if (record.policy.moduleName != expectedModule ||
                record.policy.submoduleName != "PAM" ||
                record.policy.policyName != pamEntry->policyName ||
                record.resource != pamEntry->configPath) {
                error = "PAM provider managed-entry mutation record identity "
                        "does not match undo payload (fail closed)";
                return false;
            }
            if (!validatePamProviderManagedEntryUndoPayload(*pamEntry,
                                                            error)) {
                return false;
            }
        } else if (const auto* pamFlag = std::get_if<
                       UndoRemovePamProviderManagedFlag>(
                       &record.undo.payload)) {
            // Step 7E: the set-only flag record carries the (policy,
            // provider, config path) ownership identity exactly like the
            // managed-entry record; the payload carries ONLY provenance
            // (bool states, placement, canonical suppression id permission
            // sets) — never foreign lines or historical content.
            if (record.policy.moduleName != "IDENTITY_ACCESS" ||
                record.policy.submoduleName != "PAM" ||
                record.policy.policyName != pamFlag->policyName ||
                record.resource != pamFlag->configPath) {
                error = "PAM provider managed-flag mutation record identity "
                        "does not match undo payload (fail closed)";
                return false;
            }
            if (!validatePamProviderManagedFlagUndoPayload(*pamFlag,
                                                           error)) {
                return false;
            }
        } else if (const auto* pamContainer = std::get_if<
                       UndoOwnPamProviderContainer>(&record.undo.payload)) {
            // Container provenance lives under the dedicated PAM_CONTAINER
            // submodule: one logical identity per (provider, config path),
            // structurally disjoint from entry and capability records.
            if (record.policy.moduleName != "IDENTITY_ACCESS" ||
                record.policy.submoduleName != "PAM_CONTAINER" ||
                record.policy.policyName != pamContainer->providerName ||
                record.resource != pamContainer->configPath) {
                error = "PAM provider container-ownership mutation record "
                        "identity does not match undo payload (fail closed)";
                return false;
            }
            if (!validatePamProviderContainerUndoPayload(*pamContainer,
                                                         error)) {
                return false;
            }
        } else {
            const auto* pam =
                std::get_if<UndoDisablePamCapability>(&record.undo.payload);
            if (pam == nullptr || record.policy.moduleName != "IDENTITY_ACCESS" ||
                record.policy.submoduleName != "PAM" ||
                record.policy.policyName != pam->capability ||
                record.resource != "capability/" + pam->capability) {
                error = "PAM mutation record identity does not match undo";
                return false;
            }
            if (!validatePamUndoPayload(*pam, error)) return false;
        }
    }
    if (record.undo.backend == MutationBackend::Sudo) {
        if (!validateSudoGlobalRecord(record, error)||!validSshRecord(record,error)||!validSysctlRecord(record,error)) return false;
        if (const auto* auth = std::get_if<UndoReleaseSudoAuthentication>(&record.undo.payload)) {
            const bool existing = std::any_of(records_.begin(), records_.end(), [&](const auto& current) {
                return current.isActive() && current.policy == record.policy && current.resource == record.resource;
            });
            if (!existing && !auth->previousProofs.empty()) { error = "Fresh authentication record claims previous ownership"; return false; }
        }

        const auto* sudoPayload = std::get_if<UndoReleaseSudoScopedDefaults>(
            &record.undo.payload);
        if (sudoPayload != nullptr) {
            if (record.policy.moduleName != fic::sudoers::kSudoModuleName ||
                record.policy.submoduleName !=
                    fic::sudoers::kSudoSubmoduleName ||
                record.policy.policyName != sudoPayload->policyName ||
                record.resource !=
                    fic::sudoers::kScopedDefaultsResource) {
                error = "SUDO scoped-defaults mutation record identity does "
                        "not match undo payload (fail closed)";
                return false;
            }
            if (!validateSudoScopedDefaultsUndoPayload(*sudoPayload, error)) {
                return false;
            }
            const bool refreshesActiveSudoRecord = std::any_of(
                records_.begin(), records_.end(),
                [&](const MutationRecord& current) {
                    return current.isActive() &&
                        current.policy == record.policy &&
                        current.undo.backend == record.undo.backend &&
                        current.resource == record.resource;
                });
            if (!refreshesActiveSudoRecord &&
                !sudoPayload->previousProofs.empty()) {
                error = "fresh SUDO scoped-defaults mutation must not claim "
                        "previous wrapper proofs (fail closed)";
                return false;
            }
        }
    }
    if (record.undo.backend == MutationBackend::UserCreation) {
        const auto* payload = std::get_if<UndoRemoveUserCreationManagedPolicy>(
            &record.undo.payload);
        if (payload == nullptr ||
            record.policy.moduleName != "IDENTITY_ACCESS" ||
            record.policy.submoduleName != "USER_CREATION" ||
            record.policy.policyName != payload->policyName ||
            record.resource != payload->configPath) {
            error = "USER_CREATION mutation record identity/payload is invalid";
            return false;
        }
        if (!validateUserCreationUndoPayload(*payload, error)) return false;
        const bool refreshesActiveRecord = std::any_of(
            records_.begin(), records_.end(), [&](const MutationRecord& current) {
                return current.isActive() && current.policy == record.policy &&
                    current.undo.backend == record.undo.backend &&
                    current.resource == record.resource;
            });
        if (!refreshesActiveRecord &&
            !payload->previousAppliedAssignments.empty()) {
            error = "fresh USER_CREATION mutation must not claim previous "
                    "applied assignments (fail closed)";
            return false;
        }
    }
    if (record.undo.backend == MutationBackend::IdentityLoginDefs) {
        const auto* payload = std::get_if<
            UndoRemoveIdentityLoginDefsManagedPolicy>(&record.undo.payload);
        const auto* payloadSpec = payload == nullptr
            ? nullptr
            : fic::identity::login_defs::findSharedLoginDefsPolicySpec(
                  payload->policyName);
        if (payload == nullptr || payloadSpec == nullptr ||
            record.policy.moduleName != "IDENTITY_ACCESS" ||
            record.policy.submoduleName != payloadSpec->submodule ||
            record.policy.policyName != payload->policyName ||
            record.resource != payload->configPath) {
            error = "identity_login_defs mutation record identity/payload "
                    "is invalid";
            return false;
        }
        if (!validateIdentityLoginDefsUndoPayload(*payload, error)) {
            return false;
        }
        const bool refreshesActiveRecord = std::any_of(
            records_.begin(), records_.end(), [&](const MutationRecord& current) {
                return current.isActive() && current.policy == record.policy &&
                    current.undo.backend == record.undo.backend &&
                    current.resource == record.resource;
            });
        if (!refreshesActiveRecord && !payload->previousAppliedLine.empty()) {
            error = "fresh identity_login_defs mutation must not claim a "
                    "previous applied line (fail closed)";
            return false;
        }
    }

    // PAM provider lifecycle guards: provenance must never be silently
    // created, lost or duplicated by a prepare/refresh.
    if (record.undo.backend == MutationBackend::Pam) {
        bool refreshesActiveRecord = false;
        for (const MutationRecord& existing : records_) {
            if (existing.isActive() &&
                existing.policy == record.policy &&
                existing.undo.backend == record.undo.backend &&
                existing.resource == record.resource) {
                refreshesActiveRecord = true;
            }
        }
        if (const auto* pamEntry = std::get_if<
                UndoRemovePamProviderManagedEntry>(&record.undo.payload)) {
            if (!refreshesActiveRecord &&
                !pamEntry->previousAppliedBody.empty()) {
                // A previous applied body is durable provenance of an
                // EXISTING FIC-owned entry: a fresh record without an
                // active predecessor cannot legally claim it.
                error = "remove_pam_provider_managed_entry fresh record "
                        "must not claim a previous applied body (fail "
                        "closed): refresh the active record instead";
                return false;
            }
        } else if (const auto* pamFlag = std::get_if<
                       UndoRemovePamProviderManagedFlag>(
                       &record.undo.payload)) {
            // Step 7E write/read parity for the cross-record suppression-id
            // authority invariant: the writer refuses exactly those
            // cross-record authority collisions that the loader would
            // reject for the resulting active statuses. Existing records
            // are evaluated by their ACTUAL status through the shared
            // activePamFlagSuppressionAuthority() helper (the single
            // authority model of the load path); the incoming transition
            // is evaluated as the authority of its FUTURE Prepared state
            // (target ∪ previous), because this prepare persists it as
            // Prepared. The record being refreshed (same logical identity)
            // is REPLACED by this prepare, so its old authority is
            // released, not retained.
            const std::vector<std::string> incomingAuthority =
                preparedPamFlagSuppressionAuthority(*pamFlag);
            for (const MutationRecord& other : records_) {
                if (!other.isActive() ||
                    other.undo.backend != MutationBackend::Pam ||
                    other.policy == record.policy ||
                    other.resource != record.resource) {
                    continue;
                }
                const auto* otherFlag =
                    std::get_if<UndoRemovePamProviderManagedFlag>(
                        &other.undo.payload);
                if (otherFlag == nullptr ||
                    otherFlag->configPath != pamFlag->configPath) {
                    continue;
                }
                const std::vector<std::string> otherAuthority =
                    activePamFlagSuppressionAuthority(other, *otherFlag);
                for (const std::string& id : incomingAuthority) {
                    if (std::find(otherAuthority.begin(),
                                  otherAuthority.end(),
                                  id) != otherAuthority.end()) {
                        error = "suppression id '" + id +
                            "' of the prepared PAM provider managed-flag "
                            "record is already provable rollback authority "
                            "of active record " +
                            std::to_string(other.id) + " for " +
                            pamFlag->configPath + " (fail closed)";
                        return false;
                    }
                }
            }
        } else if (const auto* newContainer = std::get_if<
                       UndoOwnPamProviderContainer>(&record.undo.payload)) {
            for (const MutationRecord& other : records_) {
                const auto* container =
                    std::get_if<UndoOwnPamProviderContainer>(
                        &other.undo.payload);
                if (other.isActive() && container != nullptr &&
                    container->configPath == newContainer->configPath &&
                    other.policy != record.policy) {
                    // Only one FIC-created container provenance can exist
                    // per physical file; a second provider claim is false
                    // provenance (fail closed).
                    error = "an active own_pam_provider_container record "
                            "for another provider already exists for this "
                            "config path (fail closed): '" +
                        newContainer->configPath + "'";
                    return false;
                }
            }
        }
    }

    // Idempotency: an active record for the same (policy, backend, resource)
    // is refreshed instead of duplicated (repeated apply).
    for (MutationRecord& existing : records_) {
        if (existing.isActive() &&
            existing.policy == record.policy &&
            existing.undo.backend == record.undo.backend &&
            existing.resource == record.resource) {
            if (record.undo.backend == MutationBackend::PamSuppression) {
                const auto* before = std::get_if<UndoRestorePamSuppression>(&existing.undo.payload);
                const auto* after = std::get_if<UndoRestorePamSuppression>(&record.undo.payload);
                if (!before || !after || before->service != after->service ||
                    before->original != after->original ||
                    before->previousAnchor != after->previousAnchor ||
                    before->nextAnchor != after->nextAnchor ||
                    (before->releasing && !after->releasing)) {
                    error = "PAM suppression refresh cannot replace ownership proof";
                    return false;
                }
            }
            if (record.undo.backend == MutationBackend::AltGroups) {
                const auto* current = std::get_if<UndoAltGroupConfig>(&existing.undo.payload);
                const auto* next = std::get_if<UndoAltGroupConfig>(&record.undo.payload);
                const auto* oldRole = std::get_if<UndoAltRoleFile>(&existing.undo.payload);
                const auto* newRole = std::get_if<UndoAltRoleFile>(&record.undo.payload);
                const bool ownedBefore = current && next &&
                    (alt::sameState(current->published, next->before) ||
                     (existing.status != MutationStatus::Applied && current->beforeOwned &&
                      alt::sameState(current->before, next->before)));
                const bool configTransition = current && next &&
                    alt::sameState(current->original, next->original) &&
                    (!current->releasing || next->releasing) &&
                    ((next->beforeOwned && ownedBefore) ||
                     (record.policy == alt::rolePolicy && record.resource == alt::rolePath &&
                      !next->beforeOwned && !current->releasing && !next->releasing &&
                      existing.status != MutationStatus::RollbackFailed && !ownedBefore));
                const bool roleRelease = oldRole && newRole && newRole->releasing &&
                    oldRole->device == newRole->device && oldRole->fileInode == newRole->fileInode &&
                    oldRole->linkInode == newRole->linkInode;
                if (!configTransition && !roleRelease) {
                    error = "ALT group policy transition would lose ownership";
                    return false;
                }
            }
            if(record.undo.backend==MutationBackend::Sysctl&&
               (std::get<UndoRemoveManagedSetting>(existing.undo.payload).sysctl||std::get<UndoRemoveManagedSetting>(record.undo.payload).sysctl)) {
                error="typed SYSCTL ownership requires typed refresh; generic reprepare refused";return false;
            }
            if(record.undo.backend==MutationBackend::Ssh) {
                if(existing.status==MutationStatus::Prepared && serializeUndoAction(existing.undo)==serializeUndoAction(record.undo)) {
                    id=existing.id;return true;
                }
                error="active SSH ownership requires typed transition; generic reprepare refused";return false;
            }
            if (record.undo.backend == MutationBackend::UserCreation) {
                const auto* oldUserCreation = std::get_if<
                    UndoRemoveUserCreationManagedPolicy>(
                    &existing.undo.payload);
                const auto* newUserCreation = std::get_if<
                    UndoRemoveUserCreationManagedPolicy>(
                    &record.undo.payload);
                if (oldUserCreation == nullptr || newUserCreation == nullptr ||
                    oldUserCreation->policyName !=
                        newUserCreation->policyName ||
                    oldUserCreation->configKind !=
                        newUserCreation->configKind ||
                    oldUserCreation->configPath !=
                        newUserCreation->configPath) {
                    error = "USER_CREATION refresh changed ownership identity "
                            "(fail closed)";
                    return false;
                }
                if (existing.status == MutationStatus::Prepared) {
                    if (oldUserCreation->appliedAssignments !=
                            newUserCreation->appliedAssignments ||
                        oldUserCreation->previousAppliedAssignments !=
                            newUserCreation->previousAppliedAssignments) {
                        error = "USER_CREATION refresh conflicts with an "
                                "unresolved Prepared transition (fail closed)";
                        return false;
                    }
                } else if (existing.status ==
                           MutationStatus::RollbackFailed) {
                    error = "USER_CREATION RollbackFailed provenance cannot "
                            "be refreshed by ordinary apply (fail closed)";
                    return false;
                } else if (existing.status == MutationStatus::Applied &&
                           newUserCreation->previousAppliedAssignments !=
                               oldUserCreation->appliedAssignments) {
                    error = "USER_CREATION refresh does not carry the "
                            "currently owned assignments as previous state "
                            "(fail closed)";
                    return false;
                }
            }
            if (record.undo.backend ==
                MutationBackend::IdentityLoginDefs) {
                const auto* oldLoginDefs = std::get_if<
                    UndoRemoveIdentityLoginDefsManagedPolicy>(
                    &existing.undo.payload);
                const auto* newLoginDefs = std::get_if<
                    UndoRemoveIdentityLoginDefsManagedPolicy>(
                    &record.undo.payload);
                if (oldLoginDefs == nullptr || newLoginDefs == nullptr ||
                    oldLoginDefs->policyName != newLoginDefs->policyName ||
                    oldLoginDefs->configPath != newLoginDefs->configPath ||
                    oldLoginDefs->key != newLoginDefs->key) {
                    error = "identity_login_defs refresh changed ownership "
                            "identity (fail closed)";
                    return false;
                }
                if (existing.status == MutationStatus::Prepared) {
                    if (oldLoginDefs->appliedLine !=
                            newLoginDefs->appliedLine ||
                        oldLoginDefs->previousAppliedLine !=
                            newLoginDefs->previousAppliedLine) {
                        error = "identity_login_defs refresh conflicts with "
                                "an unresolved Prepared transition (fail "
                                "closed): recover or complete the existing "
                                "transaction first";
                        return false;
                    }
                } else if (existing.status ==
                           MutationStatus::RollbackFailed) {
                    error = "identity_login_defs RollbackFailed provenance "
                            "cannot be refreshed by ordinary apply (fail "
                            "closed)";
                    return false;
                } else if (existing.status == MutationStatus::Applied &&
                           newLoginDefs->previousAppliedLine !=
                               oldLoginDefs->appliedLine) {
                    error = "identity_login_defs refresh does not carry the "
                            "currently owned applied line as previous state "
                            "(fail closed)";
                    return false;
                }
            }
            // SUDO scoped-defaults refresh guards: a repeated reconciliation must GROW the
            // ownership set, never replace it. A wrapper FIC already created
            // must never lose its journal permission.
            if (record.undo.backend == MutationBackend::Sudo) {
                const auto* nextGlobal = std::get_if<UndoReleaseSudoGlobalDefault>(&record.undo.payload);
                const auto* oldGlobal = std::get_if<UndoReleaseSudoGlobalDefault>(&existing.undo.payload);
                if (nextGlobal || oldGlobal) {
                    if (!nextGlobal || !oldGlobal || nextGlobal->key != oldGlobal->key ||
                        nextGlobal->containerId != oldGlobal->containerId ||
                        nextGlobal->addedSeparator != oldGlobal->addedSeparator ||
                        nextGlobal->separatorPrefixDigest != oldGlobal->separatorPrefixDigest ||
                        (existing.status == MutationStatus::Prepared
                            ? (nextGlobal->appliedLine != oldGlobal->appliedLine ||
                               nextGlobal->previousLine != oldGlobal->previousLine)
                            : nextGlobal->previousLine != oldGlobal->appliedLine)) {
                        error = "SUDO global refresh conflicts with durable ownership";
                        return false;
                    }
                }
                const auto* nextAuth = std::get_if<UndoReleaseSudoAuthentication>(&record.undo.payload);
                const auto* oldAuth = std::get_if<UndoReleaseSudoAuthentication>(&existing.undo.payload);
                if (nextAuth || oldAuth) {
                    if (!nextAuth || !oldAuth || existing.status == MutationStatus::RollbackFailed ||
                        (existing.status == MutationStatus::Prepared
                            ? nextAuth->previousProofs != oldAuth->previousProofs || nextAuth->targetProofs != oldAuth->targetProofs
                            : nextAuth->previousProofs != oldAuth->targetProofs)) {
                        error = "Authentication refresh conflicts with durable ownership"; return false;
                    }
                }
                const auto* newSudo = std::get_if<
                    UndoReleaseSudoScopedDefaults>(&record.undo.payload);
                const auto* oldSudo = std::get_if<
                    UndoReleaseSudoScopedDefaults>(&existing.undo.payload);
                if (newSudo != nullptr || oldSudo != nullptr) {
                    if (oldSudo == nullptr || newSudo == nullptr) {
                        error = "SUDO refresh changed the undo payload type "
                                "(fail closed)";
                        return false;
                    }
                    if (existing.status == MutationStatus::Prepared) {
                        // An unresolved Prepared transition whose filesystem
                        // write may already have happened may only be
                        // re-prepared with the EXACT same transition.
                        if (!sameSudoScopedDefaultsTransition(*oldSudo,
                                                               *newSudo)) {
                            error = "SUDO scoped-defaults refresh conflicts "
                                    "with an unresolved Prepared transition "
                                    "(fail closed): recover or complete the "
                                    "existing transaction first";
                            return false;
                        }
                    } else if (existing.status ==
                               MutationStatus::RollbackFailed) {
                        error = "SUDO scoped-defaults RollbackFailed provenance "
                                "cannot be refreshed by ordinary apply (fail "
                                "closed)";
                        return false;
                    } else {
                        // Applied provenance: the new transition must carry
                        // the currently owned proofs as its previous state.
                        if (newSudo->previousProofs != oldSudo->targetProofs) {
                            error = "SUDO scoped-defaults refresh does not carry "
                                    "the currently owned wrapper proofs as its "
                                    "previous state (fail closed)";
                            return false;
                        }
                        std::set<std::string> targetIds;
                        for (const SudoScopedDefaultsWrapperProof& proof :
                             newSudo->targetProofs) {
                            targetIds.insert(proof.wrapperId);
                        }
                        for (const SudoScopedDefaultsWrapperProof& proof :
                             oldSudo->targetProofs) {
                            if (targetIds.count(proof.wrapperId) == 0) {
                                error = "SUDO scoped-defaults refresh would drop "
                                        "ownership of existing wrapper '" +
                                        proof.wrapperId + "' (fail closed)";
                                return false;
                            }
                        }
                    }
                }
            }
            // PAM provider refresh guards: deterministic transition
            // semantics, no provenance loss on an in-place refresh.
            if (record.undo.backend == MutationBackend::Pam) {
                if (const auto* newEntry = std::get_if<
                        UndoRemovePamProviderManagedEntry>(
                        &record.undo.payload)) {
                    const auto* oldEntry = std::get_if<
                        UndoRemovePamProviderManagedEntry>(
                        &existing.undo.payload);
                    if (oldEntry == nullptr ||
                        oldEntry->providerName != newEntry->providerName) {
                        error = "PAM provider managed-entry refresh changed "
                                "the undo payload identity (fail closed)";
                        return false;
                    }
                    if (existing.status == MutationStatus::Prepared) {
                        // An unresolved Prepared transition must be
                        // recovered/completed first: only the EXACT same
                        // idempotent re-prepare is allowed. Silently
                        // replacing the previous state, the target body,
                        // the placement or any identity field would lose
                        // the durable recovery provenance of a transition
                        // whose physical write may already have happened.
                        if (!samePamProviderPreparedTransition(*oldEntry,
                                                               *newEntry)) {
                            error = "PAM provider managed-entry refresh "
                                    "conflicts with an unresolved Prepared "
                                    "transition (fail closed): recover or "
                                    "complete the existing transaction first";
                            return false;
                        }
                    } else if (newEntry->previousAppliedBody !=
                               oldEntry->appliedBody) {
                        // Applied/RollbackFailed provenance: a refresh must
                        // carry the currently FIC-owned body as the previous
                        // state of the new transition.
                        error = "PAM provider managed-entry refresh does "
                                "not carry the currently owned applied body "
                                "as its previous state (fail closed)";
                        return false;
                    }
                } else if (const auto* newFlag = std::get_if<
                               UndoRemovePamProviderManagedFlag>(
                               &record.undo.payload)) {
                    // Step 7E: the same deterministic refresh semantics for
                    // the set-only flag provenance.
                    const auto* oldFlag = std::get_if<
                        UndoRemovePamProviderManagedFlag>(
                        &existing.undo.payload);
                    if (oldFlag == nullptr ||
                        oldFlag->providerName != newFlag->providerName) {
                        error = "PAM provider managed-flag refresh changed "
                                "the undo payload identity (fail closed)";
                        return false;
                    }
                    if (existing.status == MutationStatus::Prepared) {
                        // An unresolved Prepared flag transition must be
                        // recovered/completed first: only the EXACT same
                        // idempotent re-prepare is allowed (Step 7E §31 —
                        // target/previous bool states, placement and both
                        // suppression id sets must match exactly).
                        if (!samePamProviderPreparedFlagTransition(
                                *oldFlag, *newFlag)) {
                            error = "PAM provider managed-flag refresh "
                                    "conflicts with an unresolved Prepared "
                                    "transition (fail closed): recover or "
                                    "complete the existing transaction first";
                            return false;
                        }
                    } else if (newFlag->previousAppliedEnabled !=
                                   oldFlag->appliedEnabled ||
                               newFlag->previousSuppressionIds !=
                                   oldFlag->suppressionIds) {
                        // Applied/RollbackFailed provenance: a refresh must
                        // carry the currently owned flag state and the
                        // currently owned suppression id set as the previous
                        // state of the new transition.
                        error = "PAM provider managed-flag refresh does "
                                "not carry the currently owned applied "
                                "state as its previous state (fail closed)";
                        return false;
                    }
                } else if (std::get_if<UndoOwnPamProviderContainer>(
                               &record.undo.payload) != nullptr) {
                    if (existing.status == MutationStatus::Applied) {
                        // Container provenance is already durably Applied
                        // (the container physically exists): re-Preparing
                        // it would falsify the lifecycle.
                        error = "own_pam_provider_container provenance is "
                                "already Applied and must not be re-Prepared "
                                "(fail closed)";
                        return false;
                    }
                }
            }
            const MutationRecord previous = existing;
            existing.undo = record.undo;
            existing.status = MutationStatus::Prepared;
            existing.error.clear();
            existing.updatedAtEpoch = currentEpochSeconds();
            id = existing.id;
            const PersistOutcome outcome = persist(error);
            if (outcome == PersistOutcome::Persisted) {
                return true;
            }
            if (outcome == PersistOutcome::NotInstalled) {
                // Pre-install failure: the persistent journal definitely
                // still holds the previous document, so the in-memory state
                // is safely restored (strong in-memory consistency holds).
                existing = previous;
                return false;
            }
            // Indeterminate: the new document already occupies the journal
            // target. Restoring the previous in-memory state would contradict
            // the installed document; the new state is kept and the journal
            // becomes fail closed until a successful load().
            health_ = JournalHealth::Indeterminate;
            return false;
        }
    }

    if (const auto* config = std::get_if<UndoAltGroupConfig>(&record.undo.payload);
        config && (config->releasing || !config->beforeOwned ||
                   !alt::sameState(config->original, config->before))) {
        error = "Fresh ALT group policy record has invalid original state";
        return false;
    }
    if (const auto* role = std::get_if<UndoAltRoleFile>(&record.undo.payload); role && role->releasing) {
        error = "Fresh ALT role file record cannot release ownership";
        return false;
    }
    if (const auto* suppression = std::get_if<UndoRestorePamSuppression>(&record.undo.payload);
        suppression && suppression->releasing) {
        error = "Fresh PAM suppression cannot release ownership";
        return false;
    }
    record.id = nextId_;
    record.status = MutationStatus::Prepared;
    record.error.clear();
    const std::int64_t now = currentEpochSeconds();
    record.createdAtEpoch = now;
    record.updatedAtEpoch = now;
    id = record.id;
    nextId_ += 1;
    records_.push_back(std::move(record));
    const PersistOutcome outcome = persist(error);
    if (outcome == PersistOutcome::Persisted) {
        return true;
    }
    if (outcome == PersistOutcome::NotInstalled) {
        // Do not keep an unpersisted in-memory record: the caller must see the
        // failure and refuse the system mutation (fail closed). The persistent
        // journal definitely still holds the previous document.
        records_.pop_back();
        nextId_ -= 1;
        return false;
    }
    // Indeterminate: keep the new record (it matches the installed document)
    // and poison the journal.
    health_ = JournalHealth::Indeterminate;
    return false;
}

bool MutationJournal::normalizeUserCreationPreparedToProvenState(
    MutationId id,
    const std::vector<UserCreationManagedAssignment>& provenAssignments,
    std::string& error) {
    if (!loaded_) {
        error = "Mutation journal не загружен";
        return false;
    }
    if (health_ == JournalHealth::Indeterminate) {
        error = "Mutation journal в состоянии Indeterminate: normalization "
                "запрещена до успешного reload";
        return false;
    }
    MutationRecord* record = find(id);
    if (record == nullptr || record->status != MutationStatus::Prepared ||
        record->undo.backend != MutationBackend::UserCreation) {
        error = "USER_CREATION rollback normalization requires its existing "
                "Prepared record";
        return false;
    }
    auto* payload = std::get_if<UndoRemoveUserCreationManagedPolicy>(
        &record->undo.payload);
    if (payload == nullptr || payload->previousAppliedAssignments.empty() ||
        payload->previousAppliedAssignments != provenAssignments) {
        error = "USER_CREATION rollback normalization does not match the "
                "durable previous-side provenance";
        return false;
    }
    const MutationRecord previous = *record;
    payload->appliedAssignments = provenAssignments;
    payload->previousAppliedAssignments.clear();
    record->error.clear();
    record->updatedAtEpoch = currentEpochSeconds();
    if (!validateUserCreationUndoPayload(*payload, error)) {
        *record = previous;
        return false;
    }
    const PersistOutcome outcome = persist(error);
    if (outcome == PersistOutcome::Persisted) return true;
    if (outcome == PersistOutcome::NotInstalled) {
        *record = previous;
        return false;
    }
    health_ = JournalHealth::Indeterminate;
    return false;
}

bool MutationJournal::normalizeIdentityLoginDefsPreparedToProvenState(
    MutationId id,
    const std::string& provenAppliedLine,
    std::string& error) {
    if (!loaded_) {
        error = "Mutation journal не загружен";
        return false;
    }
    if (health_ == JournalHealth::Indeterminate) {
        error = "Mutation journal в состоянии Indeterminate: normalization "
                "запрещена до успешного reload";
        return false;
    }
    MutationRecord* record = find(id);
    if (record == nullptr || record->status != MutationStatus::Prepared ||
        record->undo.backend != MutationBackend::IdentityLoginDefs) {
        error = "identity_login_defs rollback normalization requires its "
                "existing Prepared record";
        return false;
    }
    auto* payload = std::get_if<UndoRemoveIdentityLoginDefsManagedPolicy>(
        &record->undo.payload);
    if (payload == nullptr || payload->previousAppliedLine.empty() ||
        payload->previousAppliedLine != provenAppliedLine) {
        error = "identity_login_defs rollback normalization does not match "
                "the durable previous-side provenance";
        return false;
    }
    const MutationRecord previous = *record;
    payload->appliedLine = provenAppliedLine;
    payload->previousAppliedLine.clear();
    record->error.clear();
    record->updatedAtEpoch = currentEpochSeconds();
    if (!validateIdentityLoginDefsUndoPayload(*payload, error)) {
        *record = previous;
        return false;
    }
    const PersistOutcome outcome = persist(error);
    if (outcome == PersistOutcome::Persisted) return true;
    if (outcome == PersistOutcome::NotInstalled) {
        *record = previous;
        return false;
    }
    health_ = JournalHealth::Indeterminate;
    return false;
}

bool MutationJournal::normalizeSudoScopedDefaultsPreparedToPrevious(
    MutationId id,
    const std::vector<SudoScopedDefaultsWrapperProof>& provenPrevious,
    std::string& error) {
    if (!loaded_) {
        error = "Mutation journal не загружен";
        return false;
    }
    if (health_ == JournalHealth::Indeterminate) {
        error = "Mutation journal в состоянии Indeterminate: normalization "
                "запрещена до успешного reload";
        return false;
    }
    MutationRecord* record = find(id);
    if (record == nullptr || record->status != MutationStatus::Prepared ||
        record->undo.backend != MutationBackend::Sudo ||
        record->resource != fic::sudoers::kScopedDefaultsResource) {
        error = "SUDO refresh normalization требует существующую Prepared-запись "
                "для канонического scoped-defaults ресурса";
        return false;
    }
    auto* payload = std::get_if<UndoReleaseSudoScopedDefaults>(
        &record->undo.payload);
    // This API exists ONLY for a refresh: with an empty previous side there is
    // no pre-existing ownership to preserve and a plain discard is correct.
    if (payload == nullptr || payload->previousProofs.empty() ||
        payload->previousProofs != provenPrevious) {
        error = "SUDO refresh normalization does not match the proven "
                "previous-side provenance";
        return false;
    }
    if (record->policy.moduleName != fic::sudoers::kSudoModuleName ||
        record->policy.submoduleName != fic::sudoers::kSudoSubmoduleName ||
        record->policy.policyName != payload->policyName ||
        payload->policyName != fic::sudoers::kScopedDefaultsPolicyName) {
        error = "SUDO refresh normalization: несовпадение policy identity "
                "(fail closed)";
        return false;
    }
    const MutationRecord previous = *record;
    // Canonical post-state: the surviving ownership IS the target again.
    payload->targetProofs = provenPrevious;
    payload->previousProofs.clear();
    record->status = MutationStatus::Applied;
    record->error.clear();
    record->updatedAtEpoch = currentEpochSeconds();
    if (!validateSudoScopedDefaultsUndoPayload(*payload, error)) {
        *record = previous;
        return false;
    }
    const PersistOutcome outcome = persist(error);
    if (outcome == PersistOutcome::Persisted) {
        return true;
    }
    if (outcome == PersistOutcome::NotInstalled) {
        *record = previous;
        return false;
    }
    // Indeterminate: keep the installed logical state and poison the journal,
    // exactly like the other normalization APIs.
    health_ = JournalHealth::Indeterminate;
    return false;
}

bool MutationJournal::normalizeSudoAuthenticationPreparedToPrevious(
    MutationId id,
    const std::vector<fic::sudoers::AuthenticationProof>& provenPrevious,
    std::string& error) {
    if (!loaded_) {
        error = "Mutation journal не загружен";
        return false;
    }
    if (health_ == JournalHealth::Indeterminate) {
        error = "Mutation journal в состоянии Indeterminate: normalization "
                "запрещена до успешного reload";
        return false;
    }
    MutationRecord* record = find(id);
    if (record == nullptr || record->status != MutationStatus::Prepared ||
        record->undo.backend != MutationBackend::Sudo ||
        record->resource != fic::sudoers::kAuthenticationResource) {
        error = "SUDO refresh normalization требует существующую Prepared-запись "
                "для канонического authentication ресурса";
        return false;
    }
    auto* payload = std::get_if<UndoReleaseSudoAuthentication>(
        &record->undo.payload);
    // This API exists ONLY for a refresh: with an empty previous side there is
    // no pre-existing ownership to preserve and a plain discard is correct.
    if (payload == nullptr || payload->previousProofs.empty() ||
        payload->previousProofs != provenPrevious) {
        error = "SUDO refresh normalization does not match the proven "
                "previous-side provenance";
        return false;
    }
    if (record->policy.moduleName != fic::sudoers::kSudoModuleName ||
        record->policy.submoduleName != fic::sudoers::kSudoSubmoduleName ||
        record->policy.policyName != fic::sudoers::kAuthenticationPolicy) {
        error = "SUDO refresh normalization: несовпадение policy identity "
                "(fail closed)";
        return false;
    }
    const MutationRecord previous = *record;
    // Canonical post-state: the surviving ownership IS the target again.
    payload->targetProofs = provenPrevious;
    payload->previousProofs.clear();
    record->status = MutationStatus::Applied;
    record->error.clear();
    record->updatedAtEpoch = currentEpochSeconds();
    if (!validateSudoAuthenticationPayload(*payload, error)) {
        *record = previous;
        return false;
    }
    const PersistOutcome outcome = persist(error);
    if (outcome == PersistOutcome::Persisted) {
        return true;
    }
    if (outcome == PersistOutcome::NotInstalled) {
        *record = previous;
        return false;
    }
    // Indeterminate: keep the installed logical state and poison the journal,
    // exactly like the other normalization APIs.
    health_ = JournalHealth::Indeterminate;
    return false;
}

bool MutationJournal::prepareSysctl(const PolicyRef& policy,const std::string& key,const std::string& target,
    bool created,MutationId legacyOrigin,const std::optional<AtomicTargetState>& container,MutationId& id,std::string& error) {
    if(!usable()||!lifecycleInitialized_||policy.moduleName!="SYSCTL"||key.empty()||target.empty()) {error="SYSCTL journal admission failed";return false;}
    MutationRecord* old=nullptr;
    for(auto& r:records_)if(r.isActive()&&r.undo.backend==MutationBackend::Sysctl) {
        auto* p=std::get_if<UndoRemoveManagedSetting>(&r.undo.payload);
        if(!p||r.status==MutationStatus::Prepared||(p->sysctl&&(p->sysctl->pending||p->sysctl->release))){error="unresolved shared SYSCTL transaction";return false;}
        if(r.policy==policy){if(old||r.resource!=key||p->key!=key||r.status!=MutationStatus::Applied){error="SYSCTL predecessor mismatch";return false;}old=&r;}
    }
    if(legacyOrigin) {
        const auto* origin=find(legacyOrigin);const auto* p=origin?std::get_if<UndoRemoveManagedSetting>(&origin->undo.payload):nullptr;
        if(!p||p->sysctl||origin->undo.backend!=MutationBackend::Sysctl){error="invalid legacy SYSCTL release origin";return false;}
    }
    SysctlSettingState state;state.containerCreated=created;state.legacyContainerOrigin=legacyOrigin;state.pending=true;state.targetValue=target;
    if(created&&container)state.containerIdentity=SysctlContainerIdentity{container->identity.device,container->identity.inode};
    if(old) {
        const auto previous=*old;auto& p=std::get<UndoRemoveManagedSetting>(old->undo.payload);
        state.hadApplied=true;state.previousLegacy=!p.sysctl;
        if(p.sysctl)state.containerIdentity=p.sysctl->containerIdentity;
        if(state.previousLegacy){state.containerIdentity.reset();state.containerCreated=false;state.legacyContainerOrigin=old->id;}
        if(p.sysctl&&(p.sysctl->containerCreated!=created||p.sysctl->legacyContainerOrigin!=legacyOrigin)){error="SYSCTL refresh changed container authority";return false;}
        p.sysctl=state;old->status=MutationStatus::Prepared;old->error.clear();id=old->id;
        return persistRecordChange(previous,error);
    }
    MutationRecord record;record.policy=policy;record.resource=key;
    UndoRemoveManagedSetting p{key,target};p.sysctl=state;record.undo={MutationBackend::Sysctl,p};
    return prepareMutation(std::move(record),id,error);
}
bool MutationJournal::persistSysctlChange(const std::vector<MutationRecord>& previous,std::string& error) {
    for(const auto& r:records_)if(!validSysctlRecord(r,error)){records_=previous;return false;}
    const auto outcome=persist(error);
    if(outcome==PersistOutcome::Persisted)return true;
    if(outcome==PersistOutcome::NotInstalled)records_=previous;
    else health_=JournalHealth::Indeterminate;
    return false;
}
bool MutationJournal::finishSysctl(MutationId id,const AtomicTargetState& published,std::string& error) {
    auto* r=find(id);auto* p=r?std::get_if<UndoRemoveManagedSetting>(&r->undo.payload):nullptr;
    if(!usable()||!p||r->undo.backend!=MutationBackend::Sysctl||r->status!=MutationStatus::Prepared||!p->sysctl||!p->sysctl->pending||!published.identity.inode){error="SYSCTL completion has no prepared intent/publication";return false;}
    const auto previous=records_;const auto state=*p->sysctl;p->appliedValue=state.targetValue;
    if(state.previousLegacy)p->sysctl.reset(); // retain historical format/permission, not a creation claim
    else {p->sysctl->pending=false;p->sysctl->hadApplied=false;p->sysctl->attempted=false;p->sysctl->targetValue.clear();}
    r->status=MutationStatus::Applied;r->error.clear();r->updatedAtEpoch=currentEpochSeconds();
    for(auto& owner:records_)if(owner.isActive()&&owner.undo.backend==MutationBackend::Sysctl) {
        auto* setting=std::get_if<UndoRemoveManagedSetting>(&owner.undo.payload);
        if(setting&&setting->sysctl&&setting->sysctl->containerCreated) {
            setting->sysctl->containerIdentity=SysctlContainerIdentity{published.identity.device,published.identity.inode};
            owner.updatedAtEpoch=currentEpochSeconds();
        }
    }
    return persistSysctlChange(previous,error);
}
bool MutationJournal::beginSysctlRelease(MutationId id,const std::optional<AtomicTargetState>& before,
    const std::optional<AtomicTargetState>& target,std::string& error) {
    auto* r=find(id);auto* p=r?std::get_if<UndoRemoveManagedSetting>(&r->undo.payload):nullptr;
    if(!usable()||!lifecycleInitialized_||!p||r->undo.backend!=MutationBackend::Sysctl||!r->isActive()||
       (p->sysctl&&(p->sysctl->pending||p->sysctl->release))){error="SYSCTL release intent admission failed";return false;}
    for(const auto& other:records_)if(other.isActive()&&other.undo.backend==MutationBackend::Sysctl&&other.id!=id) {
        const auto* setting=std::get_if<UndoRemoveManagedSetting>(&other.undo.payload);
        if(!setting||other.status==MutationStatus::Prepared||(setting->sysctl&&(setting->sysctl->pending||setting->sysctl->release))){error="unresolved shared SYSCTL release";return false;}
    }
    const auto previous=*r;SysctlReleaseIntent release;release.previousLegacy=!p->sysctl;release.before=before;release.target=target;
    if(!p->sysctl){p->sysctl=SysctlSettingState{};p->sysctl->legacyContainerOrigin=id;}
    p->sysctl->release=std::move(release);r->status=MutationStatus::Prepared;r->error.clear();return persistRecordChange(previous,error);
}
bool MutationJournal::noteSysctlReleasePrepared(MutationId id,const AtomicTargetState& prepared,std::string& error) {
    auto* r=find(id);auto* p=r?std::get_if<UndoRemoveManagedSetting>(&r->undo.payload):nullptr;
    if(!usable()||!p||!p->sysctl||!p->sysctl->release){error="SYSCTL prepared inode has no release intent";return false;}
    const auto previous=*r;p->sysctl->release->prepared=prepared;return persistRecordChange(previous,error);
}
bool MutationJournal::finishSysctlRelease(MutationId id,const std::optional<AtomicTargetState>& published,std::string& error) {
    auto* r=find(id);
    if(!usable()||!lifecycleInitialized_||!r||r->undo.backend!=MutationBackend::Sysctl||!r->isActive()) {error="SYSCTL release journal admission failed";return false;}
    const auto* p=std::get_if<UndoRemoveManagedSetting>(&r->undo.payload);
    if(!p||!p->sysctl||!p->sysctl->release||p->sysctl->pending){error="SYSCTL completion has no release intent";return false;}
    const auto intent=*p->sysctl->release;
    if(bool(intent.target)!=bool(published)||(published&&(!sysctlSameBytesMetadata(*published,*intent.target)||
       (!(intent.prepared&&intent.prepared->identity.device==published->identity.device&&intent.prepared->identity.inode==published->identity.inode)&&
        !(intent.before&&sysctlSameBytesMetadata(*intent.before,*published)&&intent.before->identity.device==published->identity.device&&intent.before->identity.inode==published->identity.inode))))) {
        error="SYSCTL completion lacks exact prepared/original receipt";return false;
    }
    const auto previous=records_;
    auto& setting=std::get<UndoRemoveManagedSetting>(r->undo.payload);
    if(intent.previousLegacy)setting.sysctl.reset();else setting.sysctl->release.reset();
    r->status=MutationStatus::RolledBack;r->error.clear();r->updatedAtEpoch=currentEpochSeconds();
    for(auto& owner:records_)if(owner.isActive()&&owner.undo.backend==MutationBackend::Sysctl) {
        auto* setting=std::get_if<UndoRemoveManagedSetting>(&owner.undo.payload);
        if(setting&&setting->sysctl&&setting->sysctl->containerCreated) {
            if(!published){records_=previous;error="surviving SYSCTL ownership lost container";return false;}
            setting->sysctl->containerIdentity=SysctlContainerIdentity{published->identity.device,published->identity.inode};
            owner.updatedAtEpoch=currentEpochSeconds();
        }
    }
    return persistSysctlChange(previous,error);
}
bool MutationJournal::noteSysctlAttempt(MutationId id,std::string& error) {
    auto* r=find(id);auto* p=r?std::get_if<UndoRemoveManagedSetting>(&r->undo.payload):nullptr;
    if(!usable()||!p||r->undo.backend!=MutationBackend::Sysctl||r->status!=MutationStatus::Prepared||!p->sysctl||!p->sysctl->pending||p->sysctl->attempted){error="SYSCTL attempt lacks fresh prepared intent";return false;}
    const auto previous=*r;p->sysctl->attempted=true;return persistRecordChange(previous,error);
}
bool MutationJournal::abortSysctlNoEffect(MutationId id,std::string& error,bool inlineNotInstalled) {
    auto* r=find(id);auto* p=r?std::get_if<UndoRemoveManagedSetting>(&r->undo.payload):nullptr;
    if(!usable()||!p||r->undo.backend!=MutationBackend::Sysctl||r->status!=MutationStatus::Prepared||!p->sysctl||!p->sysctl->pending){error="SYSCTL abort has no inline prepared intent";return false;}
    if(p->sysctl->attempted&&!inlineNotInstalled){error="SYSCTL attempted publication has no inline NotInstalled observation";return false;}
    if(!p->sysctl->hadApplied)return discardImpl(id,error,true);
    const auto previous=*r;const auto state=*p->sysctl;
    if(state.previousLegacy)p->sysctl.reset();
    else {p->sysctl->pending=false;p->sysctl->hadApplied=false;p->sysctl->attempted=false;p->sysctl->targetValue.clear();}
    r->status=MutationStatus::Applied;r->error.clear();return persistRecordChange(previous,error);
}

bool MutationJournal::persistRecordChange(const MutationRecord& previous,std::string& error) {
    auto* record=find(previous.id);
    if(!record||!validSshRecord(*record,error)||!validSysctlRecord(*record,error)) {
        if(record)*record=previous;
        return false;
    }
    record->updatedAtEpoch=currentEpochSeconds();
    const auto outcome=persist(error);
    if(outcome==PersistOutcome::Persisted)return true;
    if(outcome==PersistOutcome::NotInstalled)*record=previous;
    else health_=JournalHealth::Indeterminate;
    return false;
}
bool MutationJournal::beginSshRefresh(MutationId id,const UndoRemoveSshManagedPolicy& target,
    const std::string& before,const std::string& after,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH transition requires healthy initialized journal/witness";return false;}
    auto* record=find(id);
    auto* old=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!old||record->status!=MutationStatus::Applied||sshTransitionPending(*old)||
       target.policyName!=old->policyName||target.directive!=old->directive||target.transition||
       old->operationSequence==std::numeric_limits<std::uint64_t>::max()) {
        error="SSH refresh requires one proven Applied predecessor";return false;
    }
    const auto split=record->resource.rfind(':');
    const auto prefix=record->resource.substr(0,split+1);
    for(const auto& other:records_) {
        const auto* ssh=std::get_if<UndoRemoveSshManagedPolicy>(&other.undo.payload);
        if(ssh&&other.resource.rfind(prefix,0)==0&&
           (other.status==MutationStatus::Prepared||sshTransitionPending(*ssh))) {
            error="SSH recovery required: unresolved shared-resource transition";return false;
        }
    }
    const MutationRecord previous=*record;
    SshOwnershipTransition t;t.sequence=old->operationSequence+1;
    t.previous=sshOwnedProjection(*old);t.target=sshOwnedProjection(target);
    t.beforeSha256=before;t.targetSha256=after;
    old->operationSequence=t.sequence;old->transition=std::move(t);
    record->status=MutationStatus::Prepared;record->error.clear();
    return persistRecordChange(previous,error);
}
bool MutationJournal::prepareSshPortInitial(const PolicyRef& policy,const std::string& main,
    const UndoRemoveSshManagedPolicy& target,const std::map<std::string,SshPlannedFilePublication>& files,
    MutationId& id,std::string& error) {
    if(!usable()||!lifecycleInitialized_||policy!=PolicyRef{"NET","SshEdit","ssh_port"}||
       target.policyName!="ssh_port"||target.directive!="Port"||target.transition||target.operationSequence||
       !activeRecords(policy).empty()||!files.count(main)) {error="invalid initial typed Port operation";return false;}
    for(const auto& [_,f]:files)if(f.attempted||f.publication){error="initial Port plan already published";return false;}
    for(const auto& other:records_)if(other.resource.rfind("ssh:"+main+":",0)==0) {
        auto* p=std::get_if<UndoRemoveSshManagedPolicy>(&other.undo.payload);
        if(p&&(other.status==MutationStatus::Prepared||sshTransitionPending(*p))){error="SSH shared resource pending";return false;}
    }
    auto payload=target;SshOwnershipTransition t;t.version=3;t.initial=true;t.sequence=1;
    t.target=sshOwnedProjection(target);t.files=files;
    t.beforeSha256=files.at(main).before.sha256;t.targetSha256=files.at(main).targetSha256;
    payload.transition=t;payload.operationSequence=1;
    MutationRecord record;record.policy=policy;record.resource="ssh:"+main+":Port";record.undo={MutationBackend::Ssh,payload};
    return prepareMutationImpl(std::move(record),id,error,true);
}
bool MutationJournal::beginSshPortChange(MutationId id,const UndoRemoveSshManagedPolicy& target,
    const std::map<std::string,SshPlannedFilePublication>& files,bool release,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH operation requires healthy journal";return false;}
    auto* record=find(id);auto* old=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!old||old->policyName!="ssh_port"||old->directive!="Port"||sshTransitionPending(*old)||
       (record->status!=MutationStatus::Applied&&!(release&&record->status==MutationStatus::RollbackFailed))||
       (!release&&(target.policyName!=old->policyName||target.directive!=old->directive||target.transition))||
       old->operationSequence==UINT64_MAX) {error="SSH Port operation requires proven predecessor";return false;}
    for(const auto& [_,f]:files)if(f.attempted||f.publication){error="new Port operation cannot adopt publication receipts";return false;}
    const auto split=record->resource.rfind(':');const auto main=record->resource.substr(4,split-4);
    auto first=files.find(main);if(first==files.end()){error="SSH Port file plan lacks main";return false;}
    const auto prefix=record->resource.substr(0,split+1);
    for(const auto& other:records_)if(const auto* p=std::get_if<UndoRemoveSshManagedPolicy>(&other.undo.payload);
        p&&other.resource.rfind(prefix,0)==0&&(other.status==MutationStatus::Prepared||sshTransitionPending(*p))) {
        error="SSH recovery required: unresolved shared-resource operation";return false;
    }
    const MutationRecord previous=*record;
    SshOwnershipTransition t;t.version=3;t.sequence=old->operationSequence+1;t.intent=release?SshTransitionIntent::Release:SshTransitionIntent::Refresh;
    t.previous=sshOwnedProjection(*old);if(!release)t.target=sshOwnedProjection(target);
    t.files=files;t.beforeSha256=first->second.before.sha256;t.targetSha256=first->second.targetSha256;
    t.fileReplacement=release?first->second.replacement:true;
    t.predecessorStatus=record->status;t.predecessorError=record->error;
    old->operationSequence=t.sequence;old->transition=std::move(t);record->status=MutationStatus::Prepared;record->error.clear();
    return persistRecordChange(previous,error);
}
bool MutationJournal::abortSshPortNoEffect(MutationId id,const std::set<std::string>& notInstalled,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH no-effect abort requires healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||p->transition->version!=3||record->status!=MutationStatus::Prepared||
       p->transition->phase!=SshTransitionPhase::Prepared||p->transition->publication||!p->transition->runtimeFacts.empty()||!record->error.empty()) {
        error="SSH no-effect proof requires pre-runtime file publication phase";return false;
    }
    for(const auto& path:notInstalled) {
        auto f=p->transition->files.find(path);
        if(f==p->transition->files.end()||!f->second.attempted||!f->second.replacement||f->second.publication) {
            error="invalid SSH inline NotInstalled observation";return false;
        }
    }
    for(const auto& [path,f]:p->transition->files)if(f.replacement&&(f.publication||(f.attempted&&!notInstalled.count(path)))) {
        error="possible SSH replacement cannot be discarded";return false;
    }
    if(p->transition->initial)return discardImpl(id,error,true);
    const MutationRecord previous=*record;
    record->status=p->transition->intent==SshTransitionIntent::Release?p->transition->predecessorStatus:MutationStatus::Applied;
    record->error=p->transition->intent==SshTransitionIntent::Release?p->transition->predecessorError:std::string();
    p->transition.reset();return persistRecordChange(previous,error);
}
bool MutationJournal::noteSshFileAttempt(MutationId id,const std::string& path,std::string& error) {
    if(!usable()){error="SSH journal unavailable";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||p->transition->version!=3||p->transition->phase!=SshTransitionPhase::Prepared||
       !p->transition->files.count(path)||p->transition->files.at(path).attempted||!record->error.empty()) {
        error="invalid SSH file attempt checkpoint";return false;
    }
    const MutationRecord previous=*record;p->transition->files.at(path).attempted=true;
    return persistRecordChange(previous,error);
}
bool MutationJournal::noteSshFilePublication(MutationId id,const std::string& path,const AtomicTargetState& state,bool durable,std::string& error) {
    if(!usable()){error="SSH journal unavailable";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||p->transition->version!=3||p->transition->phase!=SshTransitionPhase::Prepared||
       !p->transition->files.count(path)||!p->transition->files.at(path).attempted||!record->error.empty()) {
        error="invalid SSH file publication checkpoint";return false;
    }
    const MutationRecord previous=*record;auto& f=p->transition->files.at(path);
    SshPublicationProof receipt{static_cast<std::uint64_t>(state.identity.device),static_cast<std::uint64_t>(state.identity.inode),
        static_cast<std::uint32_t>(state.mode&07777),state.owner,state.group,fic::core::ContentDigest::sha256Hex(state.content),durable};
    if(f.publication) {
        auto prior=*f.publication;prior.durable=durable;
        if((f.publication->durable&&!durable)||serializeSshPublication(prior)!=serializeSshPublication(receipt)) {
            error="SSH file receipt already checkpointed with different identity";return false;
        }
    }
    f.publication=receipt;return persistRecordChange(previous,error);
}
bool MutationJournal::beginSshRelease(MutationId id,const std::string& before,const std::string& target,
    bool fileReplacement,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH release requires healthy initialized journal/witness";return false;}
    auto* record=find(id);auto* old=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!old||(record->status!=MutationStatus::Applied&&record->status!=MutationStatus::RollbackFailed)||sshTransitionPending(*old)||
       old->operationSequence==std::numeric_limits<std::uint64_t>::max()) {
        error="SSH release requires proven previous ownership";return false;
    }
    const auto prefix=record->resource.substr(0,record->resource.rfind(':')+1);
    for(const auto& other:records_)if(const auto* p=std::get_if<UndoRemoveSshManagedPolicy>(&other.undo.payload);
        p&&other.resource.rfind(prefix,0)==0&&(other.status==MutationStatus::Prepared||sshTransitionPending(*p))) {
        error="SSH recovery required: unresolved shared-resource transition";return false;
    }
    const MutationRecord previous=*record;
    SshOwnershipTransition t;t.version=2;t.intent=SshTransitionIntent::Release;t.sequence=old->operationSequence+1;
    t.previous=sshOwnedProjection(*old);t.beforeSha256=before;t.targetSha256=target;t.fileReplacement=fileReplacement;
    t.predecessorStatus=record->status;t.predecessorError=record->error;
    old->operationSequence=t.sequence;old->transition=std::move(t);record->status=MutationStatus::Prepared;record->error.clear();
    return persistRecordChange(previous,error);
}
bool MutationJournal::finishSshReleaseVerification(MutationId id,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH release requires healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||p->transition->intent!=SshTransitionIntent::Release||record->status!=MutationStatus::Prepared||
       (p->transition->phase!=SshTransitionPhase::RuntimeVerified&&p->transition->phase!=SshTransitionPhase::OfflineVerified)||!record->error.empty()) {
        error="SSH release verification incomplete; intent retained";return false;
    }
    const MutationRecord previous=*record;p->transition->phase=SshTransitionPhase::ReleasedAwaitingDisable;
    return persistRecordChange(previous,error);
}
bool MutationJournal::commitSshRelease(MutationId id,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH release acknowledgement requires healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!sshReleaseAwaitingDisable(*p)||record->status!=MutationStatus::Prepared||!record->error.empty()) {
        error="SSH release cannot finalize before verification and durable policy/lifecycle acknowledgement";return false;
    }
    const MutationRecord previous=*record;p->transition->phase=SshTransitionPhase::Completed;record->status=MutationStatus::RolledBack;
    return persistRecordChange(previous,error);
}
bool MutationJournal::noteSshPublication(MutationId id,const AtomicTargetState& installed,bool durable,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH publication facts require healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||record->status!=MutationStatus::Prepared||
       static_cast<int>(p->transition->phase)>static_cast<int>(SshTransitionPhase::DurablePublished)) {
        error="SSH publication checkpoint has no Prepared transition";return false;
    }
    const MutationRecord previous=*record;
    SshPublicationProof proof{static_cast<std::uint64_t>(installed.identity.device),static_cast<std::uint64_t>(installed.identity.inode),
        static_cast<std::uint32_t>(installed.mode&07777),installed.owner,installed.group,
        fic::core::ContentDigest::sha256Hex(installed.content),durable};
    if(p->transition->publication) {
        const auto& old=*p->transition->publication;
        if(old.device!=proof.device||old.inode!=proof.inode||old.sha256!=proof.sha256||
           old.mode!=proof.mode||old.owner!=proof.owner||old.group!=proof.group|| (old.durable&&!durable)) {
            error="SSH publication proof changed during transition";return false;
        }
    }
    p->transition->publication=std::move(proof);
    p->transition->phase=durable?SshTransitionPhase::DurablePublished:SshTransitionPhase::Published;
    return persistRecordChange(previous,error);
}
bool MutationJournal::noteSshRuntime(MutationId id,bool verified,
    const std::map<std::string,std::string>& facts,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH activation facts require healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||record->status!=MutationStatus::Prepared||(p->transition->phase!=SshTransitionPhase::DurablePublished&&!sshReleaseAwaitingDisable(*p))) {
        error="SSH runtime checkpoint requires durable publication";return false;
    }
    const MutationRecord previous=*record;
    const bool awaiting=sshReleaseAwaitingDisable(*p);
    if(verified&&!record->error.empty()){error="failed SSH transition requires manual resolution";return false;}
    p->transition->runtimeFacts=facts;
    if(verified) {
        if(!awaiting)p->transition->phase=p->transition->intent==SshTransitionIntent::Release&&facts.count("offline")&&facts.at("offline")=="true"?
            SshTransitionPhase::OfflineVerified:SshTransitionPhase::RuntimeVerified;
    } else if(awaiting)p->transition->phase=SshTransitionPhase::DurablePublished;
    return persistRecordChange(previous,error);
}
bool MutationJournal::commitSshRefresh(MutationId id,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH finalization requires healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||record->status!=MutationStatus::Prepared||p->transition->phase!=SshTransitionPhase::RuntimeVerified||p->transition->intent!=SshTransitionIntent::Refresh||!record->error.empty()) {
        error="SSH refresh cannot commit without verified runtime";return false;
    }
    const MutationRecord previous=*record;
    const auto target=p->transition->target;
    p->appliedValue=target.value;p->disabledMutationIds=target.disabledIds;
    p->ownershipVersion=target.ownershipVersion;p->wrapperFingerprints=target.wrapperFingerprints;p->includedWrappers=target.includedWrappers;
    p->transition->phase=SshTransitionPhase::Completed;record->status=MutationStatus::Applied;record->error.clear();
    return persistRecordChange(previous,error);
}
bool MutationJournal::failSshTransition(MutationId id,const std::string& diagnostic,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH failure checkpoint requires healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!sshTransitionPending(*p)||record->status!=MutationStatus::Prepared||diagnostic.empty()||diagnostic.size()>4096) {
        error="SSH failure checkpoint has no unresolved transition";return false;
    }
    const MutationRecord previous=*record;
    if(sshReleaseAwaitingDisable(*p))p->transition->phase=SshTransitionPhase::DurablePublished;
    record->error=diagnostic;
    return persistRecordChange(previous,error);
}
bool MutationJournal::abortSshTransitionNoEffect(MutationId id,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSH no-effect abort requires healthy journal";return false;}
    auto* record=find(id);auto* p=record?std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload):nullptr;
    if(!p||!p->transition||record->status!=MutationStatus::Prepared||p->transition->phase!=SshTransitionPhase::Prepared||
       p->transition->publication||!p->transition->runtimeFacts.empty()) {
        error="SSH abort refused: publication/service effect is possible; manual recovery required";return false;
    }
    if(p->transition->initial||std::any_of(p->transition->files.begin(),p->transition->files.end(),
        [](const auto& entry){return entry.second.attempted;})) {
        error="SSH multi-file effect may have occurred; no automatic abort";return false;
    }
    const MutationRecord previous=*record;
    // Clear only the no-effect attempted transition; old permission/record ID
    // remains. Never infer a previous value from current filesystem bytes.
    if(p->transition->intent==SshTransitionIntent::Release) {
        record->status=p->transition->predecessorStatus;record->error=p->transition->predecessorError;
    } else {record->status=MutationStatus::Applied;record->error.clear();}
    p->transition.reset();
    return persistRecordChange(previous,error);
}

bool MutationJournal::setStatus(MutationId id, MutationStatus status,
                                std::string& error) {
    if (statusHook() && !statusHook()(id, status, error)) return false;
    return setStatusWithMessage(id, status, std::string(), error);
}

bool MutationJournal::prepareSshMfa(UndoReleaseSshMfa mfa, MutationId& id, std::string& error) {
    const PolicyRef policy{"NET", "SshEdit", sshMfaPolicy};
    if (!usable() || !lifecycleInitialized_ || !activeRecords(policy).empty() ||
        mfa.phase != SshMfaPhase::PreparingEnable || mfa.service.receipt ||
        mfa.authSlot.receipt || mfa.sshPublication) {
        error = "SSH MFA requires healthy journal and a new intent without ownership";
        return false;
    }
    MutationRecord record;
    record.policy = policy;
    record.resource = sshMfaResource;
    record.undo = {MutationBackend::Ssh, std::move(mfa)};
    return prepareMutationImpl(std::move(record), id, error, true);
}

bool MutationJournal::proveCurrentSshMfaAuthority(std::string& error) const {
    if (!usable() || !lifecycleInitialized_) {
        error = "SSH MFA ownership journal unavailable";
        return false;
    }
    MutationJournal observed(path_);
    if (!observed.validatePersistentStateReadOnly(error)) return false;
    const auto sameRecord = [](const MutationRecord& a, const MutationRecord& b) {
        return serializeRecord(a) == serializeRecord(b);
    };
    if (nextId_ != observed.nextId_ ||
        !std::equal(records_.begin(), records_.end(), observed.records_.begin(), observed.records_.end(), sameRecord)) {
        error = "SSH MFA journal generation differs from durable ownership";
        return false;
    }
    return true;
}

namespace {
SshPublicationProof mfaReceipt(const AtomicTargetState& state, bool durable) {
    return {state.identity.device, state.identity.inode, static_cast<std::uint32_t>(state.mode),
            state.owner, state.group, fic::core::ContentDigest::sha256Hex(state.content), durable};
}

UndoReleaseSshMfa* mfaPayload(MutationRecord* record) {
    return record && record->error.empty() ? std::get_if<UndoReleaseSshMfa>(&record->undo.payload) : nullptr;
}
}

bool MutationJournal::noteSshMfaPamReceipt(MutationId id, bool service, const AtomicTargetState& state,
                                        bool durable, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::PreparingEnable) {
        error = "SSH MFA PAM receipt requires a prepared enable";
        return false;
    }
    auto& file = service ? mfa->service : mfa->authSlot;
    const auto receipt = mfaReceipt(state, durable);
    auto prepared = receipt;
    prepared.durable = false;
    if ((durable && (!file.receipt || serializeSshPublication(*file.receipt) != serializeSshPublication(prepared))) ||
        (!durable && file.receipt)) {
        error = "SSH MFA PAM publication differs from its prepared inode";
        return false;
    }
    const auto previous = *record;
    file.receipt = receipt;
    return persistRecordChange(previous, error);
}

bool MutationJournal::noteSshMfaPublication(MutationId id, const AtomicTargetState& state,
                                          bool durable, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || (mfa->phase != SshMfaPhase::PreparingEnable &&
                             mfa->phase != SshMfaPhase::PreparingRelease) || mfa->sshPublication) {
        error = "SSH MFA publication has no prepared transition";
        return false;
    }
    const auto previous = *record;
    mfa->sshPublication = mfaReceipt(state, durable);
    return persistRecordChange(previous, error);
}

bool MutationJournal::commitSshMfaEnable(MutationId id, const std::map<std::string, std::string>& runtimeFacts,
                                         std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::PreparingEnable) {
        error = "SSH MFA finalization has no prepared enable";
        return false;
    }
    const auto previous = *record;
    mfa->phase = SshMfaPhase::Applied;
    mfa->runtimeFacts = runtimeFacts;
    record->status = MutationStatus::Applied;
    return persistRecordChange(previous, error);
}

bool MutationJournal::rebindSshMfaPublication(const AtomicTargetState& installed,
    const std::map<std::string,std::string>& facts, std::string& error) {
    const auto owners = activeRecords({"NET","SshEdit","ssh_mfa_required"});
    auto* record = owners.size() == 1 ? find(owners.front().id) : nullptr;
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || !mfa->experimentalGeneration || !record->error.empty() ||
        mfa->phase != SshMfaPhase::Applied || !proveCurrentSshMfaAuthority(error) ||
        !facts.count("mfa_reference") || !facts.count("mfa_listeners")) {
        error = "SSH MFA verified publication is unproven";
        return false;
    }
    const auto previous = *record;
    mfa->sshPublication = mfaReceipt(installed,true);
    mfa->targetSshSha256 = mfa->sshPublication->sha256;
    mfa->runtimeFacts = facts;
    if (mfa->sssd) mfa->runtimeFacts["mixed_identity_profile"] =
        std::get<UndoReleaseSshMfa>(previous.undo.payload).runtimeFacts.at("mixed_identity_profile");
    return persistRecordChange(previous,error);
}

bool MutationJournal::refreshExperimentalSshMfa(MutationId id, std::uint64_t generation,
    const std::map<std::string,std::string>& runtimeFacts, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !generation || !mfa || mfa->experimentalGeneration != generation ||
        mfa->phase != SshMfaPhase::Applied || !proveCurrentSshMfaAuthority(error)) {
        if (error.empty()) error = "experimental SSH MFA ownership is unproven";
        return false;
    }
    if (mfa->sssd && (runtimeFacts.count("mixed_identity_profile") != 1 ||
        runtimeFacts.at("mixed_identity_profile") != mfa->runtimeFacts.at("mixed_identity_profile"))) {
        error = "experimental mixed SSH MFA profile changed; release required";
        return false;
    }
    const auto previous = *record;
    mfa->runtimeFacts = runtimeFacts;
    return persistRecordChange(previous,error);
}

bool MutationJournal::beginSshMfaRelease(MutationId id, const std::string& beforeSha,
                                       const std::string& targetSha, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::Applied) {
        error = "SSH MFA release requires applied ownership";
        return false;
    }
    const auto previous = *record;
    mfa->phase = SshMfaPhase::PreparingRelease;
    mfa->beforeSshSha256 = beforeSha;
    mfa->targetSshSha256 = targetSha;
    mfa->sshPublication.reset();
    mfa->runtimeFacts.clear();
    record->status = MutationStatus::Prepared;
    return persistRecordChange(previous, error);
}

bool MutationJournal::noteSshMfaRuntimeReleased(MutationId id,
    const std::map<std::string, std::string>& runtimeFacts, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::PreparingRelease) {
        error = "SSH MFA runtime release has no prepared transition";
        return false;
    }
    const auto previous = *record;
    mfa->phase = SshMfaPhase::SshReleased;
    mfa->runtimeFacts = runtimeFacts;
    return persistRecordChange(previous, error);
}

bool MutationJournal::finishSshMfaRelease(MutationId id, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::SshReleased) {
        error = "SSH MFA PAM release requires verified SSH detachment";
        return false;
    }
    const auto previous = *record;
    mfa->phase = SshMfaPhase::AwaitingDisable;
    return persistRecordChange(previous, error);
}

bool MutationJournal::acknowledgeSshMfaDisable(MutationId id, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::AwaitingDisable) {
        error = "SSH MFA disable has no verified physical release";
        return false;
    }
    const auto previous = *record;
    mfa->phase = SshMfaPhase::Released;
    record->status = MutationStatus::RolledBack;
    return persistRecordChange(previous, error);
}

bool MutationJournal::commitSshMfaUninstallRelease(MutationId id, std::string& error) {
    auto* record = find(id);
    auto* mfa = mfaPayload(record);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::SshReleased) {
        error = "SSH MFA uninstall has no verified physical release";
        return false;
    }
    const auto previous = *record;
    mfa->phase = SshMfaPhase::Released;
    record->status = MutationStatus::RolledBack;
    return persistRecordChange(previous, error);
}

bool MutationJournal::abortSshMfaReleaseNoEffect(const MutationRecord& applied, std::string& error) {
    auto* record = find(applied.id);
    const auto* mfa = mfaPayload(record);
    const auto* predecessor = std::get_if<UndoReleaseSshMfa>(&applied.undo.payload);
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::PreparingRelease || mfa->sshPublication ||
        !predecessor || predecessor->phase != SshMfaPhase::Applied ||
        !applied.error.empty() || !validSshMfaRecord(applied, *predecessor, error)) {
        error = "SSH MFA release may have effects; ownership must be retained";
        return false;
    }
    auto expected = applied;
    auto& transition = std::get<UndoReleaseSshMfa>(expected.undo.payload);
    transition.phase = SshMfaPhase::PreparingRelease;
    transition.beforeSshSha256 = mfa->beforeSshSha256;
    transition.targetSshSha256 = mfa->targetSshSha256;
    transition.sshPublication.reset();
    transition.runtimeFacts.clear();
    expected.status = MutationStatus::Prepared;
    // beginSshMfaRelease persists a new audit timestamp, not new ownership.
    expected.updatedAtEpoch = record->updatedAtEpoch;
    if (serializeRecord(expected) != serializeRecord(*record)) {
        error = "SSH MFA release predecessor differs from journal provenance";
        return false;
    }
    const auto previous = *record;
    *record = applied;
    return persistRecordChange(previous, error);
}

bool MutationJournal::abortSshMfaNoEffect(MutationId id, std::string& error) {
    const auto* mfa = mfaPayload(find(id));
    if (!usable() || !mfa || mfa->phase != SshMfaPhase::PreparingEnable ||
        mfa->service.receipt || mfa->authSlot.receipt || mfa->sshPublication) {
        error = "SSH MFA publication may have effects; ownership must be retained";
        return false;
    }
    return discardImpl(id, error, true);
}

bool MutationJournal::setStatusWithMessage(MutationId id, MutationStatus status,
                                           const std::string& message,
                                           std::string& error) {
    if (!loaded_) {
        error = "Mutation journal не загружен";
        return false;
    }
    if (health_ == JournalHealth::Indeterminate) {
        error = "Mutation journal в состоянии Indeterminate: результат "
                "последней persist-операции не был надёжно завершён; "
                "требуется успешный reload journal";
        return false;
    }
    MutationRecord* record = find(id);
    if (record && std::holds_alternative<UndoReleaseSshMfa>(record->undo.payload)) {
        error = "SSH MFA disposition requires the typed journal API";
        return false;
    }
    if (record && std::holds_alternative<SssdJournalOwnership>(record->undo.payload)) {
        error="SSSD I4 disposition requires typed lifecycle API";return false;
    }
    if (record == nullptr) {
        error = "Mutation record не найден: " + std::to_string(id);
        return false;
    }
    if(const auto* ssh=std::get_if<UndoRemoveSshManagedPolicy>(&record->undo.payload);ssh&&sshTransitionPending(*ssh)) {
        error="SSH transition requires typed completion/no-effect abort; manual recovery for unresolved effects";return false;
    }
    const MutationRecord previous = *record;
    record->status = status;
    if (!validPamSuppressionRecord(*record, error) || !alt::validRecord(*record, error)) {
        *record = previous;
        return false;
    }
    if (status == MutationStatus::Applied) {
        if (auto* global = std::get_if<UndoReleaseSudoGlobalDefault>(&record->undo.payload))
            global->previousLine.clear();
    }
    if ((record->undo.backend == MutationBackend::Desktop ||
         std::holds_alternative<UndoRestoreDesktopScalar>(record->undo.payload) ||
         std::holds_alternative<UndoOwnDesktopArtifact>(record->undo.payload)) &&
        !validDesktopRecord(*record, error)) {
        *record = previous;
        return false;
    }
    if (record->undo.backend == MutationBackend::Scope &&
        !validScopeRecord(*record, error)) {
        *record = previous;
        return false;
    }
    if ((record->undo.backend == MutationBackend::DisplayManager || std::holds_alternative<UndoRemoveDisplayManagerBlock>(record->undo.payload)) &&
        !validDmRecord(*record, error)) { *record = previous; return false; }
    if(!validSshRecord(*record,error)||!validSysctlRecord(*record,error)){*record=previous;return false;}
    if(const auto* p=std::get_if<UndoRemoveManagedSetting>(&record->undo.payload);
       record->undo.backend==MutationBackend::Sysctl&&p&&p->sysctl&&(p->sysctl->pending||p->sysctl->release)&&status!=MutationStatus::Prepared) {
        *record=previous;error="unresolved SYSCTL transition requires typed completion";return false;
    }
    record->error = message;
    record->updatedAtEpoch = currentEpochSeconds();
    const PersistOutcome outcome = persist(error);
    if (outcome == PersistOutcome::Persisted) {
        return true;
    }
    if (outcome == PersistOutcome::NotInstalled) {
        // Pre-install persist failure: the persistent journal definitely
        // still holds the previous document, so the journal keeps its
        // pre-operation logical state and retries still see the original
        // active record (fail closed).
        *record = previous;
        return false;
    }
    // Indeterminate: the new document already occupies the journal target.
    // Keep the in-memory record identical to the installed document and fail
    // closed until a successful load() re-parses the disk.
    health_ = JournalHealth::Indeterminate;
    return false;
}

bool MutationJournal::discard(MutationId id, std::string& error) {return discardImpl(id,error,false);}
bool MutationJournal::discardImpl(MutationId id,std::string& error,bool provenInitialNoEffect) {
    for(const auto& record:records_)if(record.isActive()&&record.id!=id&&record.undo.backend==MutationBackend::Sysctl) {
        const auto* p=std::get_if<UndoRemoveManagedSetting>(&record.undo.payload);
        if(p&&p->sysctl&&p->sysctl->legacyContainerOrigin==id){error="legacy SYSCTL container authority is still delegated";return false;}
    }

    if (!loaded_) {
        error = "Mutation journal не загружен";
        return false;
    }
    if (health_ == JournalHealth::Indeterminate) {
        error = "Mutation journal в состоянии Indeterminate: результат "
                "последней persist-операции не был надёжно завершён; "
                "требуется успешный reload journal";
        return false;
    }
    for (std::size_t index = 0; index < records_.size(); ++index) {
        if (records_[index].id == id) {
            if (std::holds_alternative<UndoReleaseSshMfa>(records_[index].undo.payload) && !provenInitialNoEffect) {
                error = "SSH MFA disposition requires the typed journal API";
                return false;
            }
            if(const auto* ssh=std::get_if<UndoRemoveSshManagedPolicy>(&records_[index].undo.payload);ssh&&sshTransitionPending(*ssh)&&!provenInitialNoEffect) {
                error="cannot discard unresolved SSH ownership transition";return false;
            }
            if(const auto* p=std::get_if<UndoRemoveManagedSetting>(&records_[index].undo.payload);
               records_[index].undo.backend==MutationBackend::Sysctl&&p&&p->sysctl&&(p->sysctl->pending||p->sysctl->release)&&!provenInitialNoEffect) {
                error="cannot discard unresolved SYSCTL ownership";return false;
            }
            if(std::holds_alternative<SssdJournalOwnership>(records_[index].undo.payload)) {
                error="SSSD I4 disposition requires typed lifecycle API";return false;
            }
            const MutationRecord removed = records_[index];
            records_.erase(records_.begin() +
                           static_cast<std::ptrdiff_t>(index));
            const PersistOutcome outcome = persist(error);
            if (outcome == PersistOutcome::Persisted) {
                return true;
            }
            if (outcome == PersistOutcome::NotInstalled) {
                // Restore the record at its original position: the journal
                // must stay logically identical (including record ordering)
                // to the state before the failed operation; the persistent
                // journal definitely still holds the previous document.
                records_.insert(records_.begin() +
                                    static_cast<std::ptrdiff_t>(index),
                                removed);
                return false;
            }
            // Indeterminate: keep the removal (it matches the installed
            // document) and fail closed until a successful load().
            health_ = JournalHealth::Indeterminate;
            return false;
        }
    }
    error = "Mutation record не найден: " + std::to_string(id);
    return false;
}

std::vector<MutationRecord> MutationJournal::activeRecords(
    const PolicyRef& policy) const {
    std::vector<MutationRecord> result;
    for (const MutationRecord& record : records_) {
        if (record.isActive() && record.policy == policy) {
            result.push_back(record);
        }
    }
    return result;
}

void MutationJournal::setLoadAfterCaptureHookForTests(
    std::function<void()> hook) {
    loadAfterCaptureHook() = std::move(hook);
}

void MutationJournal::setBeforeVirginJournalInstallHookForTests(
    std::function<void()> hook) {
    beforeVirginJournalInstallHook() = std::move(hook);
}

void MutationJournal::setBeforeFinalJournalProofHookForTests(
    std::function<void()> hook) {
    beforeFinalJournalProofHook() = std::move(hook);
}

void MutationJournal::setStatusHookForTests(
    std::function<bool(MutationId, MutationStatus, std::string&)> hook) {
    statusHook() = std::move(hook);
}

bool MutationJournal::persistSssdChange(const std::vector<MutationRecord>& previous,
    MutationId previousNext,std::string& error) {
    for(const auto& r:records_)if(!sssd_payload::validRecord(r,error)) {
        records_=previous;nextId_=previousNext;return false;
    }
    if(!sssd_payload::validContainerLinks(records_,error)){records_=previous;nextId_=previousNext;return false;}
    const auto outcome=persist(error);
    if(outcome==PersistOutcome::Persisted)return true;
    if(outcome==PersistOutcome::NotInstalled){records_=previous;nextId_=previousNext;}
    else health_=JournalHealth::Indeterminate;
    return false;
}
bool MutationJournal::beginSssdTransaction(const PolicyRef& policy,const SssdOwnershipTransition& incoming,
    MutationId& id,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSSD requires healthy witness-aware journal";return false;}
    MutationRecord* prior=nullptr;std::uint64_t highest=0;
    for(auto& r:records_)if(r.isActive()&&r.undo.backend==MutationBackend::Sssd) {
        auto* p=std::get_if<SssdJournalOwnership>(&r.undo.payload);
        if(!p||r.status!=MutationStatus::Applied||(p->transition&&p->transition->phase!=SssdTransitionPhase::Completed)) {
            error="SSSD shared resource blocked by legacy/unresolved ownership";return false;
        }
        highest=std::max(highest,sssd_payload::sequence(*p));
        if(r.policy==policy) {if(prior){error="duplicate SSSD policy";return false;}prior=&r;}
    }
    if(highest==UINT64_MAX||incoming.sequence!=highest+1||incoming.phase!=SssdTransitionPhase::Prepared||incoming.release||incoming.version!=1||
       sssd_payload::state(incoming.previous)!=(prior?sssd_payload::state(std::get<SssdJournalOwnership>(prior->undo.payload).current):sssd_payload::state(SssdOwnedState{}))) {
        error="SSSD predecessor/sequence mismatch";return false;
    }
    if(!prior&&(nextId_==0||nextId_==std::numeric_limits<MutationId>::max())) {
        error="SSSD mutation identity allocator is invalid/exhausted";return false;
    }
    const auto previous=records_;const auto previousNext=nextId_;
    MutationRecord next;
    if(prior)next=*prior;
    else {next.id=nextId_++;next.policy=policy;next.resource="sssd/managed/"+policy.policyName;next.createdAtEpoch=currentEpochSeconds();}
    next.status=MutationStatus::Prepared;next.error.clear();next.updatedAtEpoch=currentEpochSeconds();
    const auto container=prior?std::get<SssdJournalOwnership>(prior->undo.payload).container:std::optional<SssdContainerWitness>{};
    next.undo={MutationBackend::Sssd,SssdJournalOwnership{incoming.previous,incoming,container}};
    if(prior)*prior=next;else records_.push_back(next);
    id=next.id;return persistSssdChange(previous,previousNext,error);
}
bool MutationJournal::advanceSssdTransaction(MutationId id,const SssdOwnershipTransition& next,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSSD journal unavailable";return false;}
    auto* r=find(id);auto* p=r?std::get_if<SssdJournalOwnership>(&r->undo.payload):nullptr;
    if(!p||!p->transition||r->status!=MutationStatus::Prepared){error="SSSD transition not Prepared";return false;}
    const auto& old=*p->transition;
    if(old.release||next.release){error="release requires typed release API";return false;}
    // Only effect facts may change. Intent, previous authority and planned image
    // remain immutable through all persistence/error paths.
    if(next.version!=old.version||next.sequence!=old.sequence||
       sssd_payload::state(next.previous)!=sssd_payload::state(old.previous)||next.target!=old.target||next.targetScope!=old.targetScope||
       sssd_payload::image(next.before)!=sssd_payload::image(old.before)||next.targetSha256!=old.targetSha256||next.inputFingerprint!=old.inputFingerprint||
       static_cast<int>(next.phase)<static_cast<int>(old.phase)||static_cast<int>(next.phase)>static_cast<int>(old.phase)+1||
       next.phase==SssdTransitionPhase::Completed||
       (old.activationPossible&&!next.activationPossible)||(old.publicationDurable&&!next.publicationDurable)||
       (old.publication.present&&sssd_payload::image(old.publication)!=sssd_payload::image(next.publication))) {
        error="SSSD transition changed intent or regressed effect facts";return false;
    }
    const auto previous=records_;p->transition=next;r->updatedAtEpoch=currentEpochSeconds();
    return persistSssdChange(previous,nextId_,error);
}
bool MutationJournal::commitSssdTransaction(MutationId id,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSSD journal unavailable";return false;}
    auto* r=find(id);auto* p=r?std::get_if<SssdJournalOwnership>(&r->undo.payload):nullptr;
    if(!p||!p->transition||r->status!=MutationStatus::Prepared||p->transition->phase!=SssdTransitionPhase::RuntimeVerified||p->transition->release) {
        error="SSSD complete verified transaction required";return false;
    }
    const auto previous=records_;auto& t=*p->transition;
    p->current={t.target,t.targetScope,t.sequence,t.publication};p->container.reset();t.phase=SssdTransitionPhase::Completed;
    r->status=MutationStatus::Applied;r->updatedAtEpoch=currentEpochSeconds();
    return persistSssdChange(previous,nextId_,error);
}
bool MutationJournal::abortSssdNoEffect(MutationId id,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSSD journal unavailable";return false;}
    auto* r=find(id);auto* p=r?std::get_if<SssdJournalOwnership>(&r->undo.payload):nullptr;
    if(!p||!p->transition||r->status!=MutationStatus::Prepared||p->transition->phase!=SssdTransitionPhase::Prepared) {
        error="only unarmed no-effect SSSD Prepared can be resolved";return false;
    }
    const auto previous=records_;
    if(p->current.assignments.empty())records_.erase(std::remove_if(records_.begin(),records_.end(),[&](const auto& e){return e.id==id;}),records_.end());
    else {p->transition.reset();r->status=MutationStatus::Applied;r->updatedAtEpoch=currentEpochSeconds();}
    return persistSssdChange(previous,nextId_,error);
}

bool MutationJournal::beginSssdRelease(MutationId id,const SssdOwnershipTransition& incoming,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSSD release requires healthy witness-aware journal";return false;}
    auto* record=find(id);auto* owner=record?std::get_if<SssdJournalOwnership>(&record->undo.payload):nullptr;
    if(!owner||record->status!=MutationStatus::Applied||!incoming.release||(incoming.version!=2&&incoming.version!=3)||
       incoming.phase!=SssdTransitionPhase::Prepared||
       sssd_payload::state(incoming.previous)!=sssd_payload::state(owner->current)) {
        error="SSSD release requires exact Applied predecessor";return false;
    }
    std::uint64_t highest=0;const SssdImageWitness* latest=nullptr;std::size_t survivorCount=0;
    for(const auto& r:records_)if(r.isActive()&&r.undo.backend==MutationBackend::Sssd) {
        const auto* p=std::get_if<SssdJournalOwnership>(&r.undo.payload);
        if(!p||r.status!=MutationStatus::Applied||(p->transition&&p->transition->phase!=SssdTransitionPhase::Completed)) {
            error="SSSD shared resource blocked by legacy/unresolved ownership";return false;
        }
        if(sssd_payload::sequence(*p)>highest){highest=sssd_payload::sequence(*p);latest=&sssd_payload::publication(*p);}
        if(r.id==id)continue;
        ++survivorCount;
        const auto& snapshots=incoming.release->survivors;
        const auto found=std::find_if(snapshots.begin(),snapshots.end(),[&](const auto& e){return e.id==r.id;});
        if(found==snapshots.end()||found->policy!=r.policy.policyName||
           sssd_payload::state(found->state)!=sssd_payload::state(p->current)||
           sssd_payload::container(found->container)!=sssd_payload::container(p->container)) {
            error="SSSD release surviving ownership snapshot mismatch";return false;
        }
    }
    if(!latest||highest==UINT64_MAX||incoming.sequence!=highest+1||
       survivorCount!=incoming.release->survivors.size()||
       sssd_payload::image(incoming.before)!=sssd_payload::image(*latest)) {
        error="SSSD release container predecessor/sequence mismatch";return false;
    }
    const auto previous=records_;owner->transition=incoming;record->status=MutationStatus::Prepared;
    record->error.clear();record->updatedAtEpoch=currentEpochSeconds();
    return persistSssdChange(previous,nextId_,error);
}

bool MutationJournal::advanceSssdRelease(MutationId id,const SssdOwnershipTransition& next,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSSD release journal unavailable";return false;}
    auto* r=find(id);auto* p=r?std::get_if<SssdJournalOwnership>(&r->undo.payload):nullptr;
    if(!p||!p->transition||!p->transition->release||!next.release||r->status!=MutationStatus::Prepared) {
        error="SSSD release transition not Prepared";return false;
    }
    const auto& old=*p->transition;
    // Compare the complete persisted intent, removing only effect evidence.
    auto intent=[](SssdOwnershipTransition t) {
        t.phase=SssdTransitionPhase::Prepared;t.publication={};t.publicationDurable=false;
        t.activationPossible=false;t.a=t.b=t.c=t.p=t.clean=false;
        t.residuals.clear();t.cleanupErrors.clear();t.runtimeFacts.clear();
        t.release->offlineVerified=false;t.release->serviceAfter.clear();
        t.release->disableGeneration.clear();t.release->releasedGraphFingerprint.clear();
        t.release->runtimeReceipt.reset();
        return sssd_payload::encode(SssdJournalOwnership{t.previous,t});
    };
    bool allowed=next.phase==old.phase;
    switch(old.phase) {
    case SssdTransitionPhase::Prepared:allowed|=next.phase==SssdTransitionPhase::MutationArmed;break;
    case SssdTransitionPhase::MutationArmed:allowed|=next.phase==SssdTransitionPhase::Published;break;
    case SssdTransitionPhase::Published:allowed|=next.phase==SssdTransitionPhase::DurablePublished;break;
    case SssdTransitionPhase::DurablePublished:
        allowed|=next.phase==(old.release->offline?SssdTransitionPhase::OfflineVerified:SssdTransitionPhase::ActivationArmed);break;
    case SssdTransitionPhase::ActivationArmed:allowed|=next.phase==SssdTransitionPhase::RuntimeVerified;break;
    case SssdTransitionPhase::RuntimeVerified:case SssdTransitionPhase::OfflineVerified:
        allowed|=old.release->intent==SssdReleaseIntent::DisableRelease&&next.phase==SssdTransitionPhase::ReleasedAwaitingDisable;break;
    default:break;
    }
    const bool published=old.phase!=SssdTransitionPhase::Prepared&&old.phase!=SssdTransitionPhase::MutationArmed;
    if(!allowed||next.phase==SssdTransitionPhase::Completed||intent(old)!=intent(next)||
       (published&&sssd_payload::image(old.publication)!=sssd_payload::image(next.publication))||
       (old.activationPossible&&!next.activationPossible)||(old.publicationDurable&&!next.publicationDurable)||
       (old.a&&!next.a)||(old.b&&!next.b)||(old.c&&!next.c)||(old.p&&!next.p)||(old.clean&&!next.clean)||
       (old.release->offlineVerified&&!next.release->offlineVerified)||
       (!old.release->serviceAfter.empty()&&old.release->serviceAfter!=next.release->serviceAfter)||
       (old.release->runtimeReceipt&&sssd_payload::runtimeReceipt(old.release->runtimeReceipt)!=sssd_payload::runtimeReceipt(next.release->runtimeReceipt))||
       (!old.release->releasedGraphFingerprint.empty()&&old.release->releasedGraphFingerprint!=next.release->releasedGraphFingerprint)) {
        error="SSSD release intent/evidence changed or phase regressed";return false;
    }
    const auto previous=records_;p->transition=next;r->updatedAtEpoch=currentEpochSeconds();
    return persistSssdChange(previous,nextId_,error);
}

bool MutationJournal::completeSssdRelease(MutationId id,std::string& error) {
    return completeSssdReleaseImpl(id,nullptr,error);
}
bool MutationJournal::acknowledgeSssdDisable(const SssdDisableProof& proof,std::string& error) {
    return completeSssdReleaseImpl(proof.mutation_,&proof,error);
}
bool MutationJournal::completeSssdReleaseImpl(MutationId id,const SssdDisableProof* proof,std::string& error) {
    if(!usable()||!lifecycleInitialized_){error="SSSD release journal unavailable";return false;}
    auto* r=find(id);auto* p=r?std::get_if<SssdJournalOwnership>(&r->undo.payload):nullptr;
    if(!p||!p->transition||!p->transition->release||r->status!=MutationStatus::Prepared) {
        error="SSSD verified release required";return false;
    }
    const auto& t=*p->transition;const auto& d=*t.release;
    // Administrative acknowledgement needs the real registry/disable flow.
    // I5 deliberately exposes no production path that can manufacture it.
    const bool disable=proof&&d.intent==SssdReleaseIntent::DisableRelease&&t.version==3&&
        t.phase==SssdTransitionPhase::ReleasedAwaitingDisable&&proof->mutation_==id&&proof->sequence_==t.sequence&&
        fic::core::ContentDigest::isCanonicalSha256Hex(proof->generation_);
    const bool release=!proof&&d.intent==SssdReleaseIntent::ReleaseOnly&&
        (t.phase==SssdTransitionPhase::RuntimeVerified||t.phase==SssdTransitionPhase::OfflineVerified);
    if(!disable&&!release){error="SSSD release requires its typed live administrative acknowledgement";return false;}
    for(const auto& snapshot:d.survivors) {
        auto* sibling=find(snapshot.id);auto* owned=sibling?std::get_if<SssdJournalOwnership>(&sibling->undo.payload):nullptr;
        if(!owned||sibling->status!=MutationStatus::Applied||sibling->policy.policyName!=snapshot.policy||
           sssd_payload::state(owned->current)!=sssd_payload::state(snapshot.state)||
           sssd_payload::container(owned->container)!=sssd_payload::container(snapshot.container)) {
            error="SSSD surviving owner changed before finalization";return false;
        }
    }
    const auto previous=records_;
    // One document publication transfers the container authority and retires
    // only the releasing owner. No window exposes a stale maximum witness.
    for(const auto& snapshot:d.survivors) {
        auto* sibling=find(snapshot.id);auto& owned=std::get<SssdJournalOwnership>(sibling->undo.payload);
        owned.container=SssdContainerWitness{t.sequence,id,t.publication};
        sibling->updatedAtEpoch=currentEpochSeconds();
    }
    p->transition->release->disableGeneration=disable?proof->generation_:std::string();
    p->transition->phase=SssdTransitionPhase::Completed;
    r->status=MutationStatus::RolledBack;r->updatedAtEpoch=currentEpochSeconds();
    return persistSssdChange(previous,nextId_,error);
}

} // namespace fic::rollback
