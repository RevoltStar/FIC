#include "pam-modules/UnlockTotp.h"
#include "pam-modules/UnlockBridgeProtocol.h"
#include "pam-modules/UnlockBridgeTransport.h"
#include "pam-modules/UnlockPamContext.h"
#include "pam-modules/RootDmPamContext.h"
#include "pam-modules/UnlockStageGuard.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
#include <fic/core/process/ProcessExecutor.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#define FIC_PAM_EXPORT __attribute__((visibility("default")))

namespace {
namespace bridge = fic::identity::pam::unlock;
#ifdef FIC_UNLOCK_EXPERIMENT
constexpr bool experimental = true;
#else
constexpr bool experimental = false;
#endif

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

// One helper process carries the whole attempt: mode decision, conversation and
// the privileged PAM transaction. The adapter never re-runs the helper and never
// decides the mode itself.
int transactionalAuthenticate(pam_handle_t* pamh, const char* managedUser = nullptr) {
    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
        return PAM_AUTH_ERR;
    const std::string helper = bridge::helperPath().string();
    const pid_t child = ::fork();
    if (child < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return PAM_AUTH_ERR;
    }
    if (child == 0) {
        ::close(fds[0]);
        if (::dup2(fds[1], STDIN_FILENO) < 0 || ::dup2(fds[1], STDOUT_FILENO) < 0)
            ::_exit(127);
        if (fds[1] > STDERR_FILENO) ::close(fds[1]);
        char* const argv[] = {const_cast<char*>(helper.c_str()),
                             managedUser ? const_cast<char*>("managed-vnc") : nullptr, nullptr};
        char* const envp[] = {nullptr};
        ::execve(helper.c_str(), argv, envp);
        ::_exit(127);
    }
    ::close(fds[1]);
    const int fd = fds[0];
    const void *service = nullptr;
    bool success = false;
    std::string password;
    if (pam_get_item(pamh, PAM_SERVICE, &service) == PAM_SUCCESS && service) {
        const bool single = managedUser || bridge::singleInputService(static_cast<const char *>(service));
        bridge::UnlockBridgeChannel channel(fd, fd);
        success = (!managedUser || channel.write(managedUser)) && bridge::runUnlockBridgeClient(
            channel, single, [&](bridge::BridgeControl control, std::string &answer) {
                Response response;
                const auto digits = bridge::combinedDigits(control);
                const bool otp = control == bridge::BridgeControl::PromptOtp;
                const char *text = digits ? "Password & verification code: "
                                   : otp    ? "Verification code: "
                                            : "Password: ";
                if (pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &response.value, "%s", text) !=
                        PAM_SUCCESS ||
                    !response.value)
                    return false;
                const auto size = ::strnlen(response.value, PAM_MAX_RESP_SIZE);
                if (size >= PAM_MAX_RESP_SIZE)
                    return false;
                answer.assign(response.value, size);
                if (digits) {
                    if (size <= digits || std::string_view(answer).substr(size - digits)
                            .find_first_not_of("0123456789") != std::string_view::npos)
                        return false;
                    password.assign(answer, 0, size - digits);
                } else if (!otp)
                    password = answer;
                return true;
            }, experimental);
    }
    ::close(fd);
    success = bridge::finishUnlockBridgeChild(child, success);
    if (success && !managedUser && pam_set_item(pamh, PAM_AUTHTOK, password.c_str()) != PAM_SUCCESS)
        success = false;
    ::explicit_bzero(password.data(), password.size());
    const int result = success ? PAM_SUCCESS : PAM_AUTH_ERR;
    return result;
}

#ifdef FIC_MFA_VNC_TESTS
constexpr char managedVncReceipt[] = "fic.system.v2.tigervnc-verified";

void freeManagedVncReceipt(pam_handle_t*,void* data,int) {
    delete static_cast<std::string*>(data);
}

int authenticateManagedVnc(pam_handle_t* handle, int argc,const char** argv) {
    if (argc != 2 || std::strcmp(argv[0],"transaction") || std::strcmp(argv[1],"forward_pass") ||
        geteuid() != getuid()) return PAM_AUTH_ERR;
    const void* previous = nullptr;
    if (pam_get_data(handle,managedVncReceipt,&previous) == PAM_SUCCESS && previous &&
        pam_set_data(handle,managedVncReceipt,nullptr,nullptr) != PAM_SUCCESS) return PAM_AUTH_ERR;
    std::string error;
    const char* user = nullptr;
    if (!bridge::trustedObject(bridge::helperPath(),04755,error) ||
        pam_get_user(handle,&user,nullptr) != PAM_SUCCESS || !user || strnlen(user,33) > 32)
        return PAM_AUTH_ERR;
    auto receipt = std::make_unique<std::string>(user);
    const int result = transactionalAuthenticate(handle,receipt->c_str());
    if (result != PAM_SUCCESS) return result;
    if (pam_set_data(handle,managedVncReceipt,receipt.get(),freeManagedVncReceipt) != PAM_SUCCESS)
        return PAM_AUTH_ERR;
    receipt.release();
    return PAM_SUCCESS;
}
#endif

// Root side of a privileged transaction: the helper's own password-only skip
// decision, or the established in-process Google path.
#ifndef FIC_UNLOCK_EXPERIMENT
int rootSide(pam_handle_t* pamh) {
    std::string error;
    if (!bridge::trustedHelperProcess(error)) {
        auto* root = fic::identity::pam::rootDmPamContext(pamh);
        if (!root || !root->admitted) return PAM_IGNORE;
        if (!fic::identity::pam::rootDmContextCurrent(pamh, *root)) return PAM_AUTH_ERR;
        if (root->mode.mode == fic::identity::pam::UnlockAuthenticationMode::PasswordOnly)
            return root->phase == fic::identity::pam::RootDmPhase::Begun ? PAM_SUCCESS : PAM_AUTH_ERR;
        return root->markOtpStage() ? PAM_IGNORE : PAM_AUTH_ERR;
    }
    auto *context = bridge::unlockPamContext(pamh);
    if (!context)
        return PAM_AUTH_ERR;
    if (context->passwordOnly)
        return PAM_SUCCESS;
    // This fixed common-auth gate is immediately before Google; conversation
    // classifies the factor by this root-local stage, never by prompt text.
    context->otpStage = true;
    return PAM_IGNORE;
}
#endif

} // namespace

extern "C" FIC_PAM_EXPORT int pam_sm_authenticate(pam_handle_t* pamh, int,
                                                  int argc, const char** argv) {
    namespace bridge = fic::identity::pam::unlock;
    if (!pamh || !bridge::validOptions(argc, argv)) return PAM_SERVICE_ERR;
    const void* service = nullptr;
    if (pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS || !service)
        return PAM_SERVICE_ERR;
#ifdef FIC_UNLOCK_EXPERIMENT
    if (::geteuid() == 0) return PAM_AUTH_ERR;
#else
    if (::geteuid() == 0) return rootSide(pamh);
#endif
#ifdef FIC_MFA_VNC_TESTS
    if (std::strcmp(static_cast<const char*>(service),"tigervnc") == 0) {
        try { return authenticateManagedVnc(pamh,argc,argv); } catch (...) { return PAM_AUTH_ERR; }
    }
#endif
    // GDM and every root PAM client keep the existing in-process Google path.
    if (!bridge::controlsService(static_cast<const char*>(service)))
        return PAM_IGNORE;
    try {
        const bool transaction = argc > 0 && std::strcmp(argv[0], "transaction") == 0;
        const bool forward = transaction ? argc == 2 : argc == 1;
        if (forward != bridge::singleInputService(static_cast<const char*>(service)))
            return PAM_AUTH_ERR;
        const auto caller = bridge::callerName(::getuid());
        const char* user = nullptr;
        std::string error;
        if (!caller || ::geteuid() != ::getuid() ||
            pam_get_user(pamh, &user, nullptr) != PAM_SUCCESS || !user ||
            *caller != user ||
            !bridge::trustedObject(bridge::helperPath(), 04755, error))
            return PAM_AUTH_ERR;
        if (transaction)
            return transactionalAuthenticate(pamh);
#ifdef FIC_UNLOCK_EXPERIMENT
        return PAM_AUTH_ERR;
#else
        Response response;
        const int prompt =
            pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &response.value, "%s",
                       forward ? "Password & verification code: " : "Verification code: ");
        Input input;
        auto &options = input.options;
        options.clearEnvironment = true;
        options.timeout = std::chrono::seconds(bridge::timeoutSeconds + 1);
        options.maxOutputBytes = 4096;
        if (prompt != PAM_SUCCESS || !response.value)
            return PAM_AUTH_ERR;
        const auto length = ::strnlen(response.value, PAM_MAX_RESP_SIZE);
        if (length >= PAM_MAX_RESP_SIZE || length < 6 || (!forward && length != 6))
            return PAM_AUTH_ERR;
        char *otp = response.value + length - 6;
        if (!bridge::validOtp(std::string_view(otp, 6)))
            return PAM_AUTH_ERR;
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
#endif
    } catch (...) {
        return PAM_AUTH_ERR;
    }
}

extern "C" FIC_PAM_EXPORT int pam_sm_setcred(pam_handle_t*, int, int argc, const char** argv) {
    return fic::identity::pam::unlock::validOptions(argc, argv) ? PAM_IGNORE : PAM_SERVICE_ERR;
}

#ifdef FIC_MFA_VNC_TESTS
extern "C" FIC_PAM_EXPORT int pam_sm_acct_mgmt(pam_handle_t* handle,int,int argc,const char** argv) {
    if (!handle || argc != 1 || !argv || !argv[0] || std::strcmp(argv[0],"transaction")) return PAM_SERVICE_ERR;
    const void *service = nullptr, *user = nullptr, *receipt = nullptr;
    if (pam_get_item(handle,PAM_SERVICE,&service) != PAM_SUCCESS || !service ||
        std::strcmp(static_cast<const char*>(service),"tigervnc") ||
        pam_get_item(handle,PAM_USER,&user) != PAM_SUCCESS || !user ||
        pam_get_data(handle,managedVncReceipt,&receipt) != PAM_SUCCESS || !receipt ||
        *static_cast<const std::string*>(receipt) != static_cast<const char*>(user)) return PAM_PERM_DENIED;
    return pam_set_data(handle,managedVncReceipt,nullptr,nullptr);
}
#endif
