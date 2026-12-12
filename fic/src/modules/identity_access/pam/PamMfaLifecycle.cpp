#include "modules/identity_access/pam/PamMfaCoordinator.h"

#include <sstream>
#include <stdexcept>
namespace fic::identity::pam {
bool sshRequired(const std::string& inventory, bool artifacts, bool owner, bool configuration) {
    std::istringstream input(inventory);
    std::string row;
    bool installed = false, base = false, removed = false;
    while (std::getline(input, row)) {
        const auto sep = row.find('\t');
        if (sep == std::string::npos || !sep || sep+1 == row.size())
            throw std::runtime_error("SSH package inventory malformed");
        auto name = row.substr(0, sep);
        name = name.substr(0, name.find(':'));
        const auto status = row.substr(sep+1);
        if (name == "dpkg" && status == "installed") base = true;
        if (name != "openssh-server") continue;
        if (status == "installed") installed = true;
        else if (status == "config-files") removed = true;
        else if (status != "not-installed")
            throw std::runtime_error("SSH package transition is incomplete");
    }
    if (!base || inventory.back() != '\n')
        throw std::runtime_error("SSH package inventory incomplete");
    if (!installed && owner)
        throw std::runtime_error("RecoveryRequired: restore SSH before releasing its existing ownership");
    if (!installed && (artifacts || (configuration && !removed)))
        throw std::runtime_error("SSH absence unproven: residual server or MFA resources");
    return installed;
}
namespace {
using Result = MfaLifecycleResult;
bool step(const MfaLifecycleOperations::Step& callback, std::string& error) {
    if (!callback) { error = "MFA lifecycle operation is not wired"; return false; }
    return callback(error);
}
}
Result runMfaEnable(const MfaLifecycleOperations& operations) {
    Result result; result.applied = false;
    const auto run = [&](const char* name, const MfaLifecycleOperations::Step& callback) {
        std::string error;
        if (step(operations.checkAuthority, error) && step(callback, error) &&
            step(operations.checkAuthority, error)) return true;
        result.detail = std::string(name) + ": " + error;
        return false;
    };
    if (!run(operations.existingSystemOwner && operations.sshPresent
                 ? "Partial application: SSH MFA failed, System ownership retained, runtime not confirmed"
                 : "SSH MFA", operations.ensureSsh)) return result;
    if (!run(operations.sshPresent ? "Partial application: System PAM MFA; SSH ownership retained"
                                   : "System PAM MFA (SSH absent)", operations.ensurePam)) return result;
    if (!run("Not confirmed: final PAM proof", operations.verifyPam)) return result;
    // PAM publication invalidates the first SSH closure. This callback captures
    // a NEW closure and verifies the real runtime; never reuse an old receipt.
    if (!run("final SSH proof; MFA is partially applied", operations.verifySsh)) return result;
    result.ok = true; result.applied = true;
    return result;
}
Result runMfaDisable(const MfaLifecycleOperations& operations) {
    Result result; result.saved = false; result.applied = false;
    std::string error;
    if (!step(operations.checkAuthority, error) || !step(operations.prepareRelease, error) ||
        !step(operations.checkAuthority, error)) {
        result.detail = "MFA release preflight: " + error; return result;
    }
    if (!step(operations.saveDisable, error)) {
        result.detail = "DISABLE save/durability unproven; no backend released: " + error;
        return result;
    }
    result.saved = true;
    for (const auto& operation : {
            std::make_pair("SSH release", &operations.releaseSsh),
            std::make_pair("SSH disable acknowledgement", &operations.acknowledgeSsh),
            std::make_pair("System PAM release", &operations.releasePam)}) {
        if (!step(operations.checkAuthority, error) || !step(*operation.second, error) ||
            !step(operations.checkAuthority, error)) {
            result.detail = std::string("RecoveryRequired: DISABLE saved; ") + operation.first + ": " + error;
            return result;
        }
    }
    result.ok = true; result.applied = true;
    return result;
}
}
