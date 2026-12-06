#pragma once
#include "modules/identity_access/pam/PamRootDmLifecycle.h"
#include <pwd.h>
#include <security/pam_modules.h>
#include <unistd.h>
namespace fic::identity::pam {
inline constexpr char rootDmPamDataKey[] = "fic.root-dm.lifecycle.v1";
inline RootDmHandleState *rootDmPamContext(pam_handle_t *handle) {
    const void *data = nullptr;
    if (pam_get_data(handle, rootDmPamDataKey, &data) != PAM_SUCCESS || !data)
        return nullptr;
    auto *context = static_cast<RootDmHandleState *>(const_cast<void *>(data));
    return context->version == RootDmHandleState::tag ? context : nullptr;
}
inline bool rootDmSubject(pam_handle_t *handle, uid_t &uid, std::string &service) {
    const void *item = nullptr;
    if (pam_get_item(handle, PAM_SERVICE, &item) != PAM_SUCCESS || !item)
        return false;
    service = static_cast<const char *>(item);
    if (!rootDmRoute(service))
        return false;
    if (pam_get_item(handle, PAM_USER, &item) != PAM_SUCCESS || !item)
        return false;
    struct passwd entry{}, *result = nullptr;
    char buffer[65536];
    if (getpwnam_r(static_cast<const char *>(item), &entry, buffer, sizeof(buffer), &result) ||
        !result || entry.pw_uid == 0)
        return false;
    uid = entry.pw_uid;
    return true;
}
inline bool rootDmContextCurrent(pam_handle_t *handle, RootDmHandleState &context) {
    uid_t uid = 0;
    std::string service, error;
    return context.admitted && rootDmSubject(handle, uid, service) && uid == context.subject &&
           service == context.service && trustedRootDmProcess(*rootDmRoute(service), error);
}
} // namespace fic::identity::pam
