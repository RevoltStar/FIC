#include "pam-modules/UnlockTotp.h"
#include "pam-modules/UnlockBridgeMode.h"
#include "pam-modules/UnlockBridgeProtocol.h"
#include "modules/identity_access/pam/PamMfaCredential.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamUnlockGraceState.h"
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"

#include <memory>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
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

// ---- privileged authentication transaction -------------------------------
//
// One process performs ONE unlock attempt: it decides the mode before any
// credential is requested, runs the fixed private envelope with the live
// shared common-auth chain through pam_authenticate(), obtains the aggregate
// result itself, reads the transaction-local OTP receipt of the same handle and
// only then completes grace. The unprivileged adapter only carries the
// conversation; it never supplies a trusted fact.
namespace wire {

constexpr std::size_t maxAnswerBytes = 512;
constexpr std::size_t maxControlFrameBytes = 48;
constexpr unsigned dialogueSeconds = 180;

bool writeLine(const std::string& line) {
    if (line.empty() || line.size() > maxAnswerBytes) return false;
    std::size_t written = 0;
    while (written < line.size()) {
        const auto n = ::write(STDOUT_FILENO, line.data() + written, line.size() - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        written += static_cast<std::size_t>(n);
    }
    return true;
}

// Reads one line without the terminator; bounded, no embedded NUL.
bool readLine(std::string& line, std::size_t limit) {
    line.clear();
    char byte = 0;
    while (line.size() <= limit) {
        const auto n = ::read(STDIN_FILENO, &byte, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        if (byte == '\n') return true;
        if (byte == '\0' || byte == '\r') return false;
        line.push_back(byte);
    }
    return false;
}

} // namespace wire

// PAM conversation of the privileged transaction: the prompt kind is decided
// from the module text, the admission lane is taken at the actual OTP stage,
// and nothing is cached between stages.
struct Conversation {
    uid_t subject = 0;
    bool single = false;
    int lane = -1;
    bool otpStage = false;
    int otpPrompts = 0;
    std::vector<std::string> answers;
    ~Conversation() {
        if (lane >= 0) ::close(lane);
    }
};

int transactionalConversation(int count, const pam_message** messages,
                             pam_response** replies, void* data) {
    auto& state = *static_cast<Conversation*>(data);
    if (count != 1 || !messages || !messages[0] || !replies) return PAM_CONV_ERR;
    *replies = nullptr;
    const auto& message = *messages[0];
    if (message.msg_style == PAM_TEXT_INFO || message.msg_style == PAM_ERROR_MSG) {
        auto* response = static_cast<pam_response*>(std::calloc(1, sizeof(pam_response)));
        if (!response) return PAM_BUF_ERR;
        *replies = response;
        return PAM_SUCCESS;
    }
    if (message.msg_style != PAM_PROMPT_ECHO_OFF || !message.msg) return PAM_CONV_ERR;
    const bool otp = std::strstr(message.msg, "Verification") != nullptr;
    if (otp) {
        // The OTP stage of THIS attempt: admit it exactly once.
        if (++state.otpPrompts > 1) return PAM_CONV_ERR;
        if ((state.lane = attemptLock(state.subject)) < 0) return PAM_CONV_ERR;
        state.otpStage = true;
    }
    if (!wire::writeLine(otp ? "v2 prompt otp" : "v2 prompt password")) return PAM_CONV_ERR;
    std::string answer;
    if (!wire::readLine(answer, wire::maxAnswerBytes)) return PAM_CONV_ERR;
    if (otp && !bridge::validOtp(answer)) return PAM_CONV_ERR;
    state.answers.push_back(answer);
    auto* response = static_cast<pam_response*>(std::calloc(1, sizeof(pam_response)));
    if (!response) return PAM_BUF_ERR;
    response->resp = ::strdup(answer.c_str());
    ::explicit_bzero(answer.data(), answer.size());
    if (!response->resp) {
        std::free(response);
        return PAM_BUF_ERR;
    }
    *replies = response;
    return PAM_SUCCESS;
}

// Runs one private envelope: the aggregate result of the whole chain (Primary
// plus the mandatory OTP gate) is produced here, inside the privileged process.
int runEnvelope(const std::string& confdir, const std::string& service,
                const std::string& user, bool single, uid_t subject,
                bool& receipt) {
    Conversation conversation;
    conversation.subject = subject;
    conversation.single = single;
    pam_conv conv{transactionalConversation, &conversation};
    pam_handle_t* handle = nullptr;
    int status = pam_start_confdir(service.c_str(), user.c_str(), &conv,
                                  confdir.c_str(), &handle);
    if (status != PAM_SUCCESS || !handle) return PAM_AUTH_ERR;
    status = pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
    const void* marker = nullptr;
    receipt = pam_get_data(handle, pam::unlockReceiptDataName, &marker) == PAM_SUCCESS &&
              marker != nullptr;
    const int end = pam_end(handle, status);
    for (auto& answer : conversation.answers)
        ::explicit_bzero(answer.data(), answer.size());
    if (end != PAM_SUCCESS) return PAM_AUTH_ERR;
    return status == PAM_SUCCESS ? PAM_SUCCESS : PAM_AUTH_ERR;
}

int authenticate() {
    const uid_t caller = ::getuid();
    if (caller == 0 || ::geteuid() != 0) return 1;
    struct stat input{};
    if (::fstat(STDIN_FILENO, &input) != 0 ||
        (!S_ISFIFO(input.st_mode) && !S_ISSOCK(input.st_mode)))
        return 1;
    const auto name = bridge::callerName(caller);
    if (!name) return 1;
    std::string line;
    if (!wire::readLine(line, wire::maxControlFrameBytes)) return 1;
    // ---- legacy OTP-only request (unchanged production contract) ----------
    if (bridge::validOtp(line)) return verifyOtp(line, caller);
    if (line != "v2 mode") return 1;

    // ---- mode decision, before any prompt --------------------------------
    bridge::UnlockBridgeModeResult resolved;
    std::unique_ptr<pam::UnlockSessionSource> sessions;
    try {
        sessions = pam::makeSystemdUnlockSessionSource();
        resolved = bridge::resolveUnlockBridgeMode(
            caller, ::getpid(), *sessions, pam::MfaActivationPaths::production(),
            pam::UnlockGraceStorePaths::production(),
            pam::MfaAuthGraphPaths::production());
    } catch (...) {
        return 1;
    }
    const bool only = resolved.mode == pam::UnlockAuthenticationMode::PasswordOnly;
    if (!wire::writeLine(only ? "v2 mode password" : "v2 mode full")) return 1;
    if (!wire::readLine(line, wire::maxControlFrameBytes)) return 1;
    const bool single = line == "v2 style single";
    if (!single && line != "v2 style interactive") return 1;
    ::alarm(wire::dialogueSeconds);

    // ---- one privileged authentication transaction ------------------------
    const std::string route =
        single ? pam::unlockEnvelopeKde : pam::unlockEnvelopeXfce;
    const std::string confdir =
        (std::filesystem::path(::fic::core::path_defaults::SHARE_DIR) /
         (only ? pam::unlockEnvelopePasswordDirectoryName
               : pam::unlockEnvelopeDirectoryName))
            .string();
    bool receipt = false;
    const int status =
        runEnvelope(confdir, route, *name, single, caller, receipt);
    if (!wire::writeLine(status == PAM_SUCCESS ? "v2 result ok" : "v2 result fail"))
        return 1;
    if (status != PAM_SUCCESS) return 0;

    // ---- trusted completion ----------------------------------------------
    if (only) {
        // Password-only: never creates or extends trust, but the decision must
        // still hold for the same identity and unchanged applied context.
        const auto completion = bridge::completePasswordOnlyAttempt(
            resolved.transaction, caller, ::getpid(), *sessions,
            pam::MfaActivationPaths::production(),
            pam::UnlockGraceStorePaths::production(),
            pam::MfaAuthGraphPaths::production());
        if (!completion.consistent) {
            (void)wire::writeLine("v2 result fail");
            return 0;
        }
        return 0;
    }
    resolved.transaction.otpReceipt = receipt;
    const auto trust = bridge::publishUnlockBridgeTrust(
        resolved.transaction, *sessions, pam::MfaActivationPaths::production(),
        pam::UnlockGraceStorePaths::production(),
        pam::MfaAuthGraphPaths::production());
    if (trust.fatal) {
        // The attempt is not a proven full MFA: it must not be accepted.
        (void)wire::writeLine("v2 result fail");
        return 0;
    }
    return 0;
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
