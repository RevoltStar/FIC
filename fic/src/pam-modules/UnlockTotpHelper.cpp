#include "pam-modules/UnlockTotp.h"
#include "pam-modules/UnlockBridgeMode.h"
#include "pam-modules/UnlockBridgeProtocol.h"
#include "modules/identity_access/pam/PamMfaCredential.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamUnlockGraceState.h"
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"
#include <security/pam_appl.h>
#include <array>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <grp.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>

namespace {
namespace bridge = fic::identity::pam::unlock;
namespace pam = fic::identity::pam;
struct Credential {
    std::array<char, 9> bytes{};
    bool prompted = false;
    ~Credential() { ::explicit_bzero(bytes.data(), bytes.size()); }
};
int conversation(int count, const pam_message** messages, pam_response** replies, void* data) {
    auto& credential = *static_cast<Credential*>(data);
    if (count != 1 || !messages || !messages[0] || !replies) return PAM_CONV_ERR;
    *replies = nullptr;
    const auto& message = *messages[0];
    if (message.msg_style != PAM_TEXT_INFO && message.msg_style != PAM_ERROR_MSG &&
        (message.msg_style != PAM_PROMPT_ECHO_OFF || credential.prompted || !message.msg ||
         std::strcmp(message.msg, "Verification code: ") != 0)) return PAM_CONV_ERR;
    auto* response = static_cast<pam_response*>(std::calloc(1, sizeof(pam_response)));
    if (!response) return PAM_BUF_ERR;
    if (message.msg_style == PAM_PROMPT_ECHO_OFF) {
        response->resp = ::strdup(credential.bytes.data());
        if (!response->resp) { std::free(response); return PAM_BUF_ERR; }
        credential.prompted = true;
    }
    *replies = response;
    return PAM_SUCCESS;
}

// One serial verification lane per real UID, at most one evaluation per three
// seconds. Publish admission before PAM: killing the helper cannot bypass it.
// This is ephemeral exclusion, not an MFA success cache or a journal owner.
int attemptLock(uid_t uid) {
    std::string error;
    const auto runtime = bridge::runtimeDirectory();
    const int run = fic::core::openRootControlledDirectory(runtime.parent_path(), error);
    if (run < 0) return -1;
    const int made = ::mkdirat(run, runtime.filename().c_str(), 0700);
    const int saved = errno;
    ::close(run);
    if (made != 0 && saved != EEXIST) return -1;
    const int directory = fic::core::openRootControlledDirectory(runtime, error);
    if (directory < 0) return -1;
    struct stat info{};
    if (::fstat(directory, &info) != 0 || (info.st_mode & 07777) != 0700) {
        ::close(directory); return -1;
    }
    const auto name = std::to_string(uid);
    const int fd = ::openat(directory, name.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    ::close(directory);
    if (fd < 0) return -1;
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 ||
        info.st_gid != 0 || info.st_nlink != 1 || (info.st_mode & 07777) != 0600 ||
        ::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        ::close(fd); return -1;
    }
    std::uint64_t next = 0;
    timespec clock{};
    const auto size = ::pread(fd, &next, sizeof(next), 0);
    if (::clock_gettime(CLOCK_BOOTTIME, &clock) != 0 ||
        (size != 0 && size != sizeof(next)) ||
        (info.st_size != 0 && info.st_size != sizeof(next))) {
        ::close(fd); return -1;
    }
    const auto now = static_cast<std::uint64_t>(clock.tv_sec) * 1000000000U + clock.tv_nsec;
    if (now < next) { ::close(fd); return -1; }
    next = now + static_cast<std::uint64_t>(bridge::failureDelaySeconds) * 1000000000U;
    if (::pwrite(fd, &next, sizeof(next), 0) != sizeof(next) ||
        ::ftruncate(fd, sizeof(next)) != 0) { ::close(fd); return -1; }
    return fd;
}

// Reads at most one bounded request body from stdin. The adapter writes the
// whole request before the helper starts, so nothing here waits for a UI.
bool readRequestBody(std::string& body) {
    char buffer[bridge::maxRequestBodyBytes + 1];
    std::size_t length = 0;
    while (length < sizeof(buffer)) {
        const auto n = ::read(STDIN_FILENO, buffer + length, sizeof(buffer) - length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        length += static_cast<std::size_t>(n);
    }
    if (length == 0 || length > bridge::maxRequestBodyBytes) return false;
    body.assign(buffer, length);
    ::explicit_bzero(buffer, sizeof(buffer));
    return true;
}

bool writeFrame(const std::string& frame) {
    if (frame.empty() || frame.size() > bridge::maxFrameBytes) return false;
    std::size_t written = 0;
    while (written < frame.size()) {
        const auto n = ::write(STDOUT_FILENO, frame.data() + written, frame.size() - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        written += static_cast<std::size_t>(n);
    }
    return true;
}

// Verifies ONE OTP of THIS attempt against the fixed private service. The
// password of the same attempt is verified by the PAM stack that owns the
// adapter, so a successful return here is one factor, not aggregate success and
// not a trust record.
int verifyOtp(std::string_view otp, uid_t caller) {
    if (!bridge::validOtp(otp)) return 1;
    Credential credential;
    std::memcpy(credential.bytes.data(), otp.data(), otp.size());
    credential.bytes[otp.size()] = 0;
    const auto name = bridge::callerName(caller);
    std::string error;
    if (!name || !bridge::proveService(error)) return 1;
    const int store = fic::core::openRootControlledDirectory("/etc/security/fic-mfa", error);
    if (store < 0) return 1;
    struct stat metadata{};
    const bool privateStore = ::fstat(store, &metadata) == 0 &&
        (metadata.st_mode & 07777) == 0700;
    ::close(store);
    if (!privateStore) return 1;
    const auto registration = fic::identity::pam::readTrustedPamFile(
        std::filesystem::path("/etc/security/fic-mfa") / ("totp-" + *name), 0600, 1024, error);
    if (registration.status != fic::core::SecureStateReadStatus::Proven ||
        !fic::identity::pam::validGoogleTotpCredential(registration.content)) return 1;
    // The admission lane is taken only for the verification itself: it is never
    // held while a user is typing.
    const int lock = attemptLock(caller);
    if (lock < 0) return 1;
    pam_conv conv{conversation, &credential};
    pam_handle_t* handle = nullptr;
    int status = pam_start_confdir(bridge::service, name->c_str(), &conv,
                                   bridge::serviceDirectory().c_str(), &handle);
    if (status == PAM_SUCCESS) {
        status = pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
        const int end = pam_end(handle, status);
        if (end != PAM_SUCCESS || !credential.prompted) status = PAM_AUTH_ERR;
    }
    ::explicit_bzero(credential.bytes.data(), credential.bytes.size());
    ::close(lock);
    return status == PAM_SUCCESS ? 0 : 1;
}

int authenticate() {
    const uid_t caller = ::getuid();
    if (caller == 0 || ::geteuid() != 0) return 1;
    struct stat input{};
    if (::fstat(STDIN_FILENO, &input) != 0 || !S_ISFIFO(input.st_mode)) return 1;
    std::string body;
    if (!readRequestBody(body)) return 1;
    std::vector<bridge::BridgeRequest> requests;
    std::string error;
    const bool parsed = bridge::parseBridgeRequestBody(body, requests, error);
    ::explicit_bzero(body.data(), body.size());
    if (!parsed) return 1;
    if (requests.front().kind == bridge::BridgeRequestKind::OtpOnly) {
        // Legacy request: OTP only, silent, result in the exit status.
        return verifyOtp(requests.front().otp, caller);
    }
    // v2: the mode is chosen BEFORE any prompt, from the authoritative applied
    // state, the session binding and the G1 decision.
    bridge::UnlockBridgeModeResult resolved;
    try {
        auto sessions = pam::makeSystemdUnlockSessionSource();
        resolved = bridge::resolveUnlockBridgeMode(
            caller, ::getpid(), *sessions, pam::MfaActivationPaths::production(),
            pam::UnlockGraceStorePaths::production(), "/etc/pam.d");
    } catch (...) {
        return 1;
    }
    const bool full = resolved.mode == pam::UnlockAuthenticationMode::FullMfa;
    if (!writeFrame(bridge::formatModeReply(full ? bridge::BridgeReply::FullMfa
                                                 : bridge::BridgeReply::Password)))
        return 1;
    if (requests.size() == 1) return 0;
    if (!full) return 1;  // an OTP may not be submitted for a PASSWORD attempt
    const int verified = verifyOtp(requests.back().otp, caller) == 0;
    return writeFrame(bridge::formatOtpReply(verified)) ? 0 : 1;
}
} // namespace

int main(int argc, char**) {
    if (argc != 1 || ::geteuid() != 0 || ::getuid() == 0) return 1;
    // Keep real UID for subject binding and kernel per-user process limits.
    // No command execution, user environment, inherited descriptors or dumps.
    const rlimit noCore{0, 0};
    if (::clearenv() != 0 || ::setrlimit(RLIMIT_CORE, &noCore) != 0 ||
        ::setgroups(0, nullptr) != 0 || ::setresgid(0, 0, 0) != 0 ||
        ::prctl(PR_SET_DUMPABLE, 0) != 0 || ::chdir("/") != 0 ||
        ::syscall(SYS_close_range, 3U, UINT_MAX, 0U) != 0) return 1;
    ::umask(0077);
    sigset_t empty;
    ::sigemptyset(&empty);
    if (::signal(SIGALRM, SIG_DFL) == SIG_ERR ||
        ::sigprocmask(SIG_SETMASK, &empty, nullptr) != 0) return 1;
    ::alarm(bridge::timeoutSeconds);
    try { return authenticate(); } catch (...) { return 1; }
}
