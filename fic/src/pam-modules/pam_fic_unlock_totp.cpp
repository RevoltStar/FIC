#include "pam-modules/UnlockTotp.h"
#include "pam-modules/UnlockBridgeProtocol.h"
#include <fic/core/process/ProcessExecutor.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <cstdlib>
#include <cstring>
#include <string>

#define FIC_PAM_EXPORT __attribute__((visibility("default")))

namespace {
namespace bridge = fic::identity::pam::unlock;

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

// Runs the privileged helper with a bounded request body and returns its exact
// reply. Any helper failure, any diagnostic output and any oversized answer is
// a failed attempt: nothing falls through to a weaker path.
bool runHelper(const std::string& request, std::string& reply) {
    Input input;
    auto& options = input.options;
    options.clearEnvironment = true;
    // One bounded window for the whole helper invocation; the helper never waits
    // for a UI, so this only covers the fixed work it performs.
    options.timeout = std::chrono::seconds(bridge::timeoutSeconds + 1);
    options.maxOutputBytes = 4096;
    options.standardInput = request;
    const auto result = ProcessExecutor::execute(bridge::helperPath().string(), {}, options);
    if (!result.success() || !result.standardError.empty()) return false;
    reply = result.standardOutput;
    return !reply.empty() && reply.size() <= 2 * bridge::maxFrameBytes;
}

// Duplex (v2) attempt: the mode is negotiated BEFORE any credential is
// prompted, from the trusted side only. The adapter never derives a mode from
// the credentials it already holds and never re-interprets them when the
// applicability changes: a changed decision rejects the attempt.
int duplexAuthenticate(pam_handle_t* pamh, bool forward) {
    std::string reply;
    std::string error;
    if (!runHelper(bridge::formatModeRequest(), reply)) return PAM_AUTH_ERR;
    bridge::BridgeReply mode = bridge::BridgeReply::Deny;
    if (!bridge::parseModeReply(reply, mode, error) ||
        mode == bridge::BridgeReply::Deny)
        return PAM_AUTH_ERR;
    if (mode == bridge::BridgeReply::Password) {
        // Password-only unlock: the OTP is not requested, and the Primary of the
        // same envelope still verifies the password. No trust is created here.
        Response password;
        if (pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &password.value, "%s",
                       "Password: ") != PAM_SUCCESS ||
            !password.value)
            return PAM_AUTH_ERR;
        if (pam_set_item(pamh, PAM_AUTHTOK, password.value) != PAM_SUCCESS)
            return PAM_AUTH_ERR;
        // Re-check the decision as late as possible: grace may have expired
        // while the password was being typed.
        bridge::BridgeReply confirmed = bridge::BridgeReply::Deny;
        if (!runHelper(bridge::formatModeRequest(), reply) ||
            !bridge::parseModeReply(reply, confirmed, error) ||
            confirmed != bridge::BridgeReply::Password)
            return PAM_AUTH_ERR;
        return PAM_SUCCESS;
    }
    Response input;
    const char* prompt = forward ? "Password & verification code: "
                                 : "Verification code: ";
    if (pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &input.value, "%s", prompt) !=
            PAM_SUCCESS ||
        !input.value)
        return PAM_AUTH_ERR;
    const auto length = ::strnlen(input.value, PAM_MAX_RESP_SIZE);
    if (length >= PAM_MAX_RESP_SIZE || length < 6 || (!forward && length != 6))
        return PAM_AUTH_ERR;
    char* otp = input.value + length - 6;
    const std::string_view otpView(otp, 6);
    if (!bridge::validOtpFrame(otpView)) return PAM_AUTH_ERR;
    const std::string request =
        bridge::formatModeRequest() + bridge::formatOtpRequest(otpView);
    ::explicit_bzero(otp, 6);
    if (!runHelper(request, reply)) return PAM_AUTH_ERR;
    // The reply must be exactly the full-mode answer plus a verified OTP of this
    // attempt: a mode that changed between the two evaluations is not accepted.
    const std::string expected = bridge::formatModeReply(bridge::BridgeReply::FullMfa) +
                                 bridge::formatOtpReply(true);
    if (reply != expected) return PAM_AUTH_ERR;
    if (forward && pam_set_item(pamh, PAM_AUTHTOK, input.value) != PAM_SUCCESS)
        return PAM_AUTH_ERR;
    return PAM_SUCCESS;
}

} // namespace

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
        if (bridge::duplexNegotiationEnabled)
            return duplexAuthenticate(pamh, forward);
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
