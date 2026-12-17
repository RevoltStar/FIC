#include "pam-modules/FicSshPrimaryEvidence.h"
#include <pwd.h>
#include <security/pam_modules.h>
#include <string.h>

__attribute__((visibility("default")))
int pam_sm_authenticate(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)flags;
    if (argc != 1 || pam_getenv(handle, "SSH_AUTH_INFO_0")) return PAM_AUTH_ERR;
    const void *value = NULL, *user = NULL;
    if (pam_get_data(handle, FIC_SSH_PRIMARY_DATA_KEY, &value) != PAM_SUCCESS ||
        !value || pam_get_item(handle, PAM_USER, &user) != PAM_SUCCESS || !user)
        return PAM_AUTH_ERR;
    const struct FicSshPrimaryEvidence *proof = value;
    const struct passwd *target = getpwnam(user);
    return target && proof->version == FIC_SSH_PRIMARY_VERSION && proof->uid == target->pw_uid &&
        strcmp(proof->user,user) == 0 &&
        ((proof->method == FIC_SSH_PRIMARY_PASSWORD && strcmp(argv[0],"password") == 0) ||
         (proof->method == FIC_SSH_PRIMARY_ED25519 && strcmp(argv[0],"ed25519") == 0))
        ? PAM_SUCCESS : PAM_AUTH_ERR;
}

__attribute__((visibility("default")))
int pam_sm_setcred(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)handle; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
