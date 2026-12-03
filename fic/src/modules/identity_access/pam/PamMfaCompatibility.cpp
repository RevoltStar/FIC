#include "modules/identity_access/pam/PamMfaCompatibility.h"
namespace fic::identity::pam {
bool checkMfaFaillockCompatibility(const fic::rollback::MutationJournal& journal,
    std::optional<fic::platform::PamFaillockStrategy> requested, std::string& error) {
    using namespace fic::rollback;
    if (!journal.proveCurrentSshMfaAuthority(error)) return false;
    const auto records = journal.activeRecords({"NET","SshEdit",sshMfaPolicy});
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
