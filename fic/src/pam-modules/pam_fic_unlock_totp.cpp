#include "pam-modules/UnlockTotp.h"
#include "pam-modules/UnlockBridgeProtocol.h"
#include "pam-modules/UnlockStageGuard.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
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
#include <string>

#define FIC_PAM_EXPORT __attribute__((visibility("default")))

namespace {
namespace bridge = fic::identity::pam::unlock;

constexpr std::size_t maxLineBytes = 640;
constexpr int dialogueSeconds = 200;

struct Response {
    char* value = nullptr;
    ~Response() {
        if (value) { ::explicit_bzero(value, std::strlen(value)); std::free(value); }
    }
};

// One bounded line from the helper.
bool readLine(int fd, std::string& line) {
    line.clear();
    char byte = 0;
    for (;;) {
        pollfd entry{fd, POLLIN, 0};
        const int ready = ::poll(&entry, 1, dialogueSeconds * 1000);
        if (ready <= 0) return false;
        const auto n = ::read(fd, &byte, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        if (byte == '\n') return true;
        if (line.size() >= maxLineBytes) return false;
        line.push_back(byte);
    }
}

bool writeLine(int fd, const std::string& line) {
    std::string frame = line + '\n';
    std::size_t written = 0;
    while (written < frame.size()) {
        const auto n = ::write(fd, frame.data() + written, frame.size() - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        written += static_cast<std::size_t>(n);
    }
    return true;
}

// Answers one privileged prompt. The adapter owns the user conversation; it
// decides what to type into which prompt, but never what the result means.
struct Prompt {
    pam_handle_t* pamh = nullptr;
    bool single = false;
    std::string password;  // zeroed on destruction
    bool havePassword = false;
    ~Prompt() {
        if (!password.empty()) ::explicit_bzero(password.data(), password.size());
    }
};

int answerPrompt(Prompt& state, int fd, bool otp) {
    if (otp && !state.havePassword) return PAM_AUTH_ERR;
    Response answer;
    const char* text = otp ? (state.single ? "Password & verification code: "
                                           : "Verification code: ")
                           : "Password: ";
    if (pam_prompt(state.pamh, PAM_PROMPT_ECHO_OFF, &answer.value, "%s", text) !=
            PAM_SUCCESS ||
        !answer.value)
        return PAM_AUTH_ERR;
    const auto length = ::strnlen(answer.value, PAM_MAX_RESP_SIZE);
    if (length >= PAM_MAX_RESP_SIZE || length == 0) return PAM_AUTH_ERR;
    if (!bridge::validBridgeAnswer(std::string_view(answer.value, length)) ||
        !writeLine(fd, std::string(answer.value, length)))
        return PAM_AUTH_ERR;
    if (!otp) {
        state.password.assign(answer.value, length);
        state.havePassword = true;
    }
    ::explicit_bzero(answer.value, std::strlen(answer.value));
    return PAM_SUCCESS;
}

// One helper process carries the whole attempt: mode decision, conversation and
// the privileged PAM transaction. The adapter never re-runs the helper and never
// decides the mode itself.
int transactionalAuthenticate(pam_handle_t* pamh) {
    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) return PAM_AUTH_ERR;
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
        char* const argv[] = {const_cast<char*>(helper.c_str()), nullptr};
        char* const envp[] = {nullptr};
        ::execve(helper.c_str(), argv, envp);
        ::_exit(127);
    }
    ::close(fds[1]);
    const int fd = fds[0];
    Prompt state;
    state.pamh = pamh;
    int result = PAM_AUTH_ERR;
    std::string line;
    do {
        if (!writeLine(fd, bridge::formatBridgeControl(bridge::BridgeControl::ModeQuery)) ||
        !readLine(fd, line))
        break;
        bridge::BridgeControl mode = bridge::BridgeControl::ModeQuery;
        if (!bridge::parseBridgeControl(line, mode)) break;
        const bool only = mode == bridge::BridgeControl::ModePassword;
        if (!only && mode != bridge::BridgeControl::ModeFull) break;
        const void* service = nullptr;
        if (pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS || !service)
            break;
        const bool single =
            bridge::singleInputService(static_cast<const char*>(service));
        state.single = single;
        const auto style = bridge::formatBridgeControl(
            single ? bridge::BridgeControl::StyleSingle
                   : bridge::BridgeControl::StyleInteractive);
        if (!writeLine(fd, style)) break;
        while (readLine(fd, line)) {
            bridge::BridgeControl control = bridge::BridgeControl::ModeQuery;
            if (!bridge::parseBridgeControl(line, control)) break;
            if (control == bridge::BridgeControl::PromptPassword) {
                if (answerPrompt(state, fd, false) != PAM_SUCCESS) break;
            } else if (control == bridge::BridgeControl::PromptOtp) {
                if (answerPrompt(state, fd, true) != PAM_SUCCESS) break;
            } else if (control == bridge::BridgeControl::ResultOk) {
                result = PAM_SUCCESS;
                break;
            } else if (control == bridge::BridgeControl::ResultFail) {
                break;
            } else {
                break;
            }
        }
    } while (false);
    ::close(fd);
    int status = 0;
    ::waitpid(child, &status, 0);
    if (result == PAM_SUCCESS && state.havePassword) {
        // Optional wallet consumers receive the plain password through
        // PAM_AUTHTOK. That is a convenience value, never authentication proof.
        (void)pam_set_item(pamh, PAM_AUTHTOK, state.password.c_str());
    }
    return result;
}

// Root side of a privileged transaction: the helper's own password-only skip
// decision, or the established in-process Google path.
int rootSide(pam_handle_t* pamh) {
    std::string error;
    if (!bridge::trustedHelperProcess(error)) return PAM_IGNORE;
    const void* marker = nullptr;
    if (pam_get_data(pamh, fic::identity::pam::unlockSkipDataName, &marker) !=
            PAM_SUCCESS ||
        !marker)
        return PAM_IGNORE;
    // Returning success here jumps over the Google line of the System MFA gate
    // (`[success=1 ignore=ignore default=die]`): the Primary in the same chain
    // still has to succeed.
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
    if (::geteuid() == 0) return rootSide(pamh);
    // GDM and every root PAM client keep the existing in-process Google path.
    if (!bridge::controlsService(static_cast<const char*>(service)))
        return PAM_IGNORE;
    try {
        const bool forward = argc == 1;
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
        return transactionalAuthenticate(pamh);
    } catch (...) {
        return PAM_AUTH_ERR;
    }
}

extern "C" FIC_PAM_EXPORT int pam_sm_setcred(pam_handle_t*, int, int argc, const char** argv) {
    return fic::identity::pam::unlock::validOptions(argc, argv) ? PAM_IGNORE : PAM_SERVICE_ERR;
}
