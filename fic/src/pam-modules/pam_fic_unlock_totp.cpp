#include "pam-modules/UnlockTotp.h"
#include <fic/core/process/ProcessExecutor.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <cstdlib>
#include <cstring>

#define FIC_PAM_EXPORT __attribute__((visibility("default")))

namespace {
struct Response {
    char* value = nullptr;
    ~Response() {
        if (value) { ::explicit_bzero(value, std::strlen(value)); std::free(value); }
    }
};
struct Input {
    ProcessOptions options;
    ~Input() {
        if (options.standardInput)
            ::explicit_bzero(options.standardInput->data(), options.standardInput->size());
    }
};
}

extern "C" FIC_PAM_EXPORT int pam_sm_authenticate(pam_handle_t* pamh, int,
                                                  int argc, const char** argv) {
    namespace bridge = fic::identity::pam::unlock;
    if (!pamh || !bridge::validOptions(argc, argv)) return PAM_SERVICE_ERR;
    const void* service = nullptr;
    if (pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS || !service)
        return PAM_SERVICE_ERR;
    // GDM and every root PAM client retain the existing in-process Google
    // Authenticator path. IGNORE is a routing result, never factor evidence.
    if (!bridge::controlsService(static_cast<const char*>(service)) || ::geteuid() == 0)
        return PAM_IGNORE;
    try {
        const bool forward = argc == 1;
        if (forward != bridge::singleInputService(static_cast<const char*>(service)))
            return PAM_AUTH_ERR;
        const auto caller = bridge::callerName(::getuid());
        const char* user = nullptr;
        std::string error;
        if (!caller || ::geteuid() != ::getuid() ||
            pam_get_user(pamh, &user, nullptr) != PAM_SUCCESS || !user || *caller != user ||
            !bridge::trustedObject(bridge::helperPath(), 04755, error)) return PAM_AUTH_ERR;
        Response response;
        const int prompt = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &response.value,
            "%s", forward ? "Password & verification code: " : "Verification code: ");
        Input input;
        auto& options = input.options;
        options.clearEnvironment = true;
        options.timeout = std::chrono::seconds(bridge::timeoutSeconds + 1);
        options.maxOutputBytes = 4096;
        if (prompt != PAM_SUCCESS || !response.value) return PAM_AUTH_ERR;
        const auto length = ::strnlen(response.value, PAM_MAX_RESP_SIZE);
        if (length >= PAM_MAX_RESP_SIZE || length < 6 || (!forward && length != 6))
            return PAM_AUTH_ERR;
        char* otp = response.value + length - 6;
        if (!bridge::validOtp(std::string_view(otp, 6))) return PAM_AUTH_ERR;
        options.standardInput = std::string(otp, 6) + '\n';
        const auto result = ProcessExecutor::execute(bridge::helperPath().string(), {}, options);
        // The helper has no output protocol. Only a completed, silent exit 0
        // proves this attempt; errors never fall through to a weaker path.
        if (!result.success() || !result.standardOutput.empty() || !result.standardError.empty())
            return PAM_AUTH_ERR;
        if (forward) {
            // Same suffix split/forward_pass contract as Google: no password
            // crosses the privilege boundary, and Primary/SSSD run only once.
            ::explicit_bzero(otp, 6);
            if (pam_set_item(pamh, PAM_AUTHTOK, response.value) != PAM_SUCCESS)
                return PAM_AUTH_ERR;
        }
        return PAM_SUCCESS;
    } catch (...) {
        return PAM_AUTH_ERR;
    }
}

extern "C" FIC_PAM_EXPORT int pam_sm_setcred(pam_handle_t*, int, int argc, const char** argv) {
    return fic::identity::pam::unlock::validOptions(argc, argv) ? PAM_IGNORE : PAM_SERVICE_ERR;
}
