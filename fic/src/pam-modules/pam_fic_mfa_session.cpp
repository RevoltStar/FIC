#include "pam-modules/RootDmPamContext.h"
#include <cstring>
#include <memory>
#include <security/pam_ext.h>
#include <syslog.h>

#define FIC_PAM_EXPORT __attribute__((visibility("default")))
namespace {
using namespace fic::identity::pam;
namespace bridge = fic::identity::pam::unlock;
void removeOwned(pam_handle_t *handle, RootDmHandleState &context) {
    // Cleanup is unconditional on pam_end's status. The already admitted initial
    // handle owns this exact identity, including later same-session refreshes.
    if (context.ownedSession && ::geteuid() == 0) {
        std::string error;
        const bool removed = UnlockGraceStore(UnlockGraceStorePaths::production())
                                 .remove(*context.ownedSession, error);
        pam_syslog(handle, LOG_DEBUG, "root-dm cleanup uid=%lu sid=%s removed=%d",
                   static_cast<unsigned long>(context.ownedSession->uid),
                   context.ownedSession->sessionId.c_str(), removed);
        if(removed)context.ownedSession.reset();
    }
}
void cleanup(pam_handle_t *handle, void *data, int) {
    auto *context = static_cast<RootDmHandleState *>(data);
    try {
        removeOwned(handle, *context);
    } catch (...) {
    }
    delete context;
}
int begin(pam_handle_t *handle) {
    auto *context = rootDmPamContext(handle);
    if (context)
        context->clearAttempt(); // erase stale skip/receipt even on refusal
    uid_t uid = 0;
    std::string service, error;
    if (!rootDmSubject(handle, uid, service) ||
        !trustedRootDmProcess(*rootDmRoute(service), error)) {
        pam_syslog(handle, LOG_DEBUG, "root-dm not admitted: %s", error.c_str());
        return PAM_IGNORE;
    } // unknown root client retains ordinary FULL
    auto source = makeSystemdUnlockSessionSource();
    auto mode = bridge::resolveUnlockBridgeMode(
        uid, ::getpid(), *source, MfaActivationPaths::production(),
        UnlockGraceStorePaths::production(), MfaAuthGraphPaths::production(), {},
        UnlockSessionBindingScope::DirectOnly);
    if (!context) {
        auto owned = std::make_unique<RootDmHandleState>();
        if (pam_set_data(handle, rootDmPamDataKey, owned.get(), cleanup) != PAM_SUCCESS)
            return PAM_AUTH_ERR;
        context = owned.release();
    }
    // A known worker executing the owned role needs an approved graph. Unknown
    // binding still permits FULL without trust; missing authority/graph cannot
    // excuse a weakened OTP chain. This is separate from optional G1 cache IO.
    if (!context->begin(service, uid, std::move(mode), error)) {
        pam_syslog(handle, LOG_DEBUG, "root-dm no applied proof: %s", error.c_str());
        return PAM_AUTH_ERR;
    }
    pam_syslog(handle, LOG_DEBUG, "root-dm begin uid=%lu attempt=%llu operation=%d mode=%d",
               static_cast<unsigned long>(uid), static_cast<unsigned long long>(context->attempt),
               static_cast<int>(context->operation), static_cast<int>(context->mode.mode));
    return PAM_SUCCESS;
}
int tail(pam_handle_t *handle) {
    auto *context = rootDmPamContext(handle);
    if (!context || !context->admitted)
        return PAM_IGNORE;
    if (!rootDmContextCurrent(handle, *context))
        return PAM_AUTH_ERR;
    std::string error;
    MfaActivationContextLease lease(MfaActivationPaths::production(), false, error);
    auto source = makeSystemdUnlockSessionSource();
    const bool grace = !context->domainAuthenticated &&
                       context->mode.mode == UnlockAuthenticationMode::PasswordOnly;
    if (!lease.held() && grace)
        return PAM_AUTH_ERR;
    const auto checked =
        grace
            ? bridge::completePasswordOnlyAttempt(
                  context->mode.transaction, context->subject, ::getpid(), *source,
                  MfaActivationPaths::production(), UnlockGraceStorePaths::production(),
                  MfaAuthGraphPaths::production())
            : bridge::recheckUnlockBridgeContext(context->mode.transaction, *source,
                                                 MfaActivationPaths::production(),
                                                 MfaAuthGraphPaths::production());
    if (!checked.consistent) {
        pam_syslog(handle, LOG_DEBUG, "root-dm completion refused: %s", checked.detail.c_str());
        return PAM_AUTH_ERR;
    }
    const auto now = lease.held()?boottimeNanoseconds(error):std::nullopt;
    const bool candidate = context->authTail(now.value_or(0));
    pam_syslog(handle, LOG_DEBUG,
               "root-dm auth-tail attempt=%llu receipt=%d stamp=%llu accepted=%d",
               static_cast<unsigned long long>(context->attempt), context->otpReceipt,
               static_cast<unsigned long long>(context->fullTimestamp), candidate);
    // A missing optional lease does not excuse a missing receipt or changed
    // context. Timestamp zero prohibits trust publication, while preserving
    // the initial handle's session ownership and eventual cleanup contract.
    return candidate ? PAM_SUCCESS : PAM_AUTH_ERR;
}
void writeTrust(pam_handle_t *handle, RootDmHandleState &context, UnlockSessionSource &source,
                const UnlockSessionIdentity &identity) {
    if (!context.fullTimestamp)
        return;
    if (recheckUnlockSessionIdentity(source, identity).status != UnlockSessionBindingStatus::Bound)
        return;
    const auto written = UnlockGraceStore(UnlockGraceStorePaths::production())
                             .write({identity, context.mode.transaction.activationGeneration,
                                     context.fullTimestamp});
    pam_syslog(handle, LOG_DEBUG, "root-dm trust uid=%lu sid=%s result=%d detail=%s",
               static_cast<unsigned long>(identity.uid), identity.sessionId.c_str(),
               static_cast<int>(written.status), written.detail.c_str());
}
} // namespace
extern "C" FIC_PAM_EXPORT int pam_sm_authenticate(pam_handle_t *handle, int, int argc,
                                                  const char **argv) {
    if (!handle || argc != 1 || !argv || !argv[0])
        return PAM_SERVICE_ERR;
    try {
        if (std::strcmp(argv[0], "role=begin") == 0)
            return begin(handle);
        if (std::strcmp(argv[0], "role=domain") == 0) {
            auto* context = rootDmPamContext(handle);
            if (!context || !context->admitted)
                return PAM_IGNORE;
            return rootDmContextCurrent(handle, *context) && context->markDomainAuthentication()
                ? PAM_SUCCESS : PAM_AUTH_ERR;
        }
        if (std::strcmp(argv[0], "role=auth-tail") == 0)
            return tail(handle);
        return PAM_SERVICE_ERR;
    } catch (...) {
        return PAM_AUTH_ERR;
    }
}
extern "C" FIC_PAM_EXPORT int pam_sm_setcred(pam_handle_t *handle, int flags, int argc,
                                             const char **argv) {
    if (!handle || argc != 1 || !argv || !argv[0])
        return PAM_SERVICE_ERR;
    if (std::strcmp(argv[0], "role=begin") == 0 ||
        std::strcmp(argv[0], "role=domain") == 0)
        return PAM_IGNORE;
    if (std::strcmp(argv[0], "role=auth-tail") != 0)
        return PAM_SERVICE_ERR;
    try {
        auto *context = rootDmPamContext(handle);
        if (!context || !context->admitted)
            return PAM_IGNORE;
        if (!rootDmContextCurrent(handle, *context)) {
            context->phase = RootDmPhase::Consumed;
            return PAM_CRED_ERR;
        }
        const auto step = flags == PAM_ESTABLISH_CRED      ? RootDmCredentialStep::Establish
                          : flags == PAM_REINITIALIZE_CRED ? RootDmCredentialStep::Reinitialize
                                                           : RootDmCredentialStep::Other;
        const auto action = context->credentials(step);
        pam_syslog(handle, LOG_DEBUG, "root-dm setcred attempt=%llu step=%d action=%d",
                   static_cast<unsigned long long>(context->attempt), static_cast<int>(step),
                   static_cast<int>(action));
        if (action != RootDmCredentialAction::Refresh)
            return PAM_SUCCESS;
        // GDM ignores reauth setcred errors. This is only an optional refresh;
        // PASSWORD completion already happened before pam_authenticate returned.
        std::string error;
        MfaActivationContextLease lease(MfaActivationPaths::production(), false, error);
        if (!lease.held())
            return PAM_SUCCESS;
        auto source = makeSystemdUnlockSessionSource();
        if (bridge::recheckUnlockBridgeContext(context->mode.transaction, *source,
                                               MfaActivationPaths::production(),
                                               MfaAuthGraphPaths::production())
                .consistent)
            writeTrust(handle, *context, *source, context->mode.transaction.identity);
        return PAM_SUCCESS;
    } catch (...) {
        return PAM_SUCCESS;
    } // optional cache cannot reject correct FULL
}
extern "C" FIC_PAM_EXPORT int pam_sm_open_session(pam_handle_t *handle, int, int argc,
                                                  const char **argv) {
    if (!handle || argc != 1 || !argv || !argv[0] || std::strcmp(argv[0], "role=session") != 0)
        return PAM_SERVICE_ERR;
    try {
        auto *context = rootDmPamContext(handle);
        if (!context || !context->consumeInitial())
            return PAM_SUCCESS;
        if (!rootDmContextCurrent(handle, *context))
            return PAM_SUCCESS;
        auto source = makeSystemdUnlockSessionSource();
        const auto binding = resolveUnlockSessionBinding(*source, ::getpid(), context->subject,
                                                         UnlockSessionBindingScope::DirectOnly);
        if (binding.status != UnlockSessionBindingStatus::Bound) {
            pam_syslog(handle, LOG_DEBUG, "root-dm session unbound: %s", binding.detail.c_str());
            return PAM_SUCCESS;
        }
        // Remember ownership even if the optional write fails, before any late
        // session modules can fail. No UID fallback, no caller-supplied SID.
        context->ownedSession = binding.identity;
        std::string error;
        MfaActivationContextLease lease(MfaActivationPaths::production(), false, error);
        if (!lease.held())
            return PAM_SUCCESS;
        if (bridge::recheckUnlockBridgeContext(context->mode.transaction, *source,
                                               MfaActivationPaths::production(),
                                               MfaAuthGraphPaths::production())
                .consistent)
            writeTrust(handle, *context, *source, binding.identity);
        return PAM_SUCCESS;
    } catch (...) {
        return PAM_SUCCESS;
    }
}
extern "C" FIC_PAM_EXPORT int pam_sm_close_session(pam_handle_t *handle, int, int argc,
                                                   const char **argv) {
    if (!handle || argc != 1 || !argv || !argv[0] || std::strcmp(argv[0], "role=session") != 0)
        return PAM_SERVICE_ERR;
    try {
        if (auto *context = rootDmPamContext(handle))
            removeOwned(handle, *context);
    } catch (...) {
    }
    return PAM_SUCCESS;
}
