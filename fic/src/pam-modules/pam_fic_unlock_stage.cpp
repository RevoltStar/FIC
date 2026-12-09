// Root-only transaction-local stage of the privileged unlock transaction.
//
// `role=skip`   (password-only envelope, BEFORE the shared chain): records the
//               internal skip-OTP decision in this PAM handle.
// `role=receipt`(full envelope, AFTER the shared chain): records that the OTP
//               stage of THIS handle completed. Reaching this line means the
//               strict `[... default=die]` OTP rule before it succeeded; the
//               helper additionally requires a successful aggregate result.
//
// Both roles refuse to run unless the process is the installed SUID helper.
#include "pam-modules/UnlockStageGuard.h"
#include "pam-modules/UnlockPamContext.h"

#include "modules/identity_access/pam/PamUnlockEnvelopes.h"

#include <security/pam_modules.h>
#include <security/pam_ext.h>

#include <cstring>

#define FIC_PAM_EXPORT __attribute__((visibility("default")))

namespace {

enum class StageRole { Skip, Receipt, Domain };

int failClosed() { return PAM_AUTH_ERR; }

} // namespace

extern "C" FIC_PAM_EXPORT int pam_sm_authenticate(pam_handle_t* pamh, int,
                                                  int argc, const char** argv) {
    namespace pam = fic::identity::pam;
    if (!pamh || argc != 1 || !argv || !argv[0]) return failClosed();
    StageRole role = StageRole::Skip;
    if (std::strcmp(argv[0], "role=skip") == 0) {
        role = StageRole::Skip;
    } else if (std::strcmp(argv[0], "role=receipt") == 0) {
        role = StageRole::Receipt;
    } else if (std::strcmp(argv[0], "role=domain") == 0) {
        role = StageRole::Domain;
    } else {
        return failClosed();
    }
    std::string error;
    if (!pam::unlock::trustedHelperProcess(error)) return failClosed();
    auto *context = pam::unlock::unlockPamContext(pamh);
    if (!context)
        return failClosed();
    if (role == StageRole::Skip) {
        if (!context->passwordOnly)
            return failClosed();
    } else if (role == StageRole::Domain) {
        if (context->otpStage || context->otpReceipt || context->domainReceipt)
            return failClosed();
        context->domainReceipt = true;
    } else {
        if (context->domainReceipt || context->passwordOnly || !context->otpStage || context->otpReceipt)
            return failClosed();
        context->otpReceipt = true;
    }
    return PAM_SUCCESS;
}

extern "C" FIC_PAM_EXPORT int pam_sm_setcred(pam_handle_t*, int, int argc,
                                             const char** argv) {
    // This module never touches credentials; it only carries transaction-local
    // facts of the authentication stage.
    return argc == 1 && argv && argv[0] ? PAM_IGNORE : PAM_SERVICE_ERR;
}
