#include "modules/identity_access/pam/PamMfaCompatibility.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
namespace fic::identity::pam {
bool checkMfaFaillockCompatibility(const fic::rollback::MutationJournal& journal,
    std::optional<fic::platform::PamFaillockStrategy> requested, std::string& error,
    const SystemMfaFaillockProof& systemProof, const PolicyRef* systemPolicy) {
    using namespace fic::rollback;
    if (!journal.proveCurrentSshMfaAuthority(error)) return false;
    const auto records = journal.activeRecords({"NET","SshEdit",sshMfaPolicy});
    const auto system = journal.activeRecords(systemPolicy ? *systemPolicy
        : PolicyRef{"IDENTITY_ACCESS","PAM",systemMfaPolicy});
    if (!system.empty()) {
        const auto* undo = std::get_if<UndoDisablePamCapability>(&system.front().undo.payload);
        if (system.size()!=1 || system.front().status!=MutationStatus::Applied ||
            !system.front().error.empty() || !undo || undo->previousStrategy || undo->targetStrategy ||
            !systemProof || !systemProof(system.front(),requested,error)) {
            error="RecoveryRequired: active System MFA pins faillock presence and strategy; "
                  "complete MFA disable before changing authentication lockout; " + error;
            return false;
        }
    }
    if (records.empty()) return true;
    const auto* owned = std::get_if<UndoReleaseSshMfa>(&records.front().undo.payload);
    if (records.size()!=1 || !owned || owned->phase!=SshMfaPhase::Applied || !records.front().error.empty()) {
        error="RecoveryRequired: unfinished SSH MFA ownership blocks faillock mutation";
        return false;
    }
    const auto desired = requested ? fic::platform::pamFaillockStrategyName(*requested) : std::string();
    if (desired==owned->faillock) return true;
    error="SSH MFA pins faillock presence and strategy; disable MFA before changing authentication lockout";
    return false;
}
}
