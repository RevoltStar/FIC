#include "modules/identity_access/pam/PamMfaCoordinator.h"

namespace fic::identity::pam {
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
    if (!run("SSH MFA", operations.ensureSsh)) return result;
    if (!run("System PAM MFA; SSH ownership retained", operations.ensurePam)) return result;
    if (!run("final PAM proof", operations.verifyPam)) return result;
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
            result.detail = std::string("DISABLE saved; ") + operation.first + ": " + error;
            return result;
        }
    }
    result.ok = true; result.applied = true;
    return result;
}
}
