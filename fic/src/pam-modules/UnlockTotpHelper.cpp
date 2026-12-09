#include "pam-modules/UnlockTotp.h"
#include "pam-modules/UnlockBridgeMode.h"
#include "pam-modules/UnlockBridgeProtocol.h"
#include "pam-modules/UnlockBridgeTransport.h"
#include "pam-modules/UnlockPamContext.h"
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
#include <type_traits>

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

bool proveRegistration(const std::string &name) {
    std::string error;
    const int store = fic::core::openRootControlledDirectory("/etc/security/fic-mfa", error);
    if (store < 0)
        return false;
    struct stat metadata{};
    const bool privateStore = ::fstat(store, &metadata) == 0 && (metadata.st_mode & 07777) == 0700;
    ::close(store);
    if (!privateStore)
        return false;
    const auto registration = fic::identity::pam::readTrustedPamFile(
        std::filesystem::path("/etc/security/fic-mfa") / ("totp-" + name), 0600, 1024, error);
    if (registration.status != fic::core::SecureStateReadStatus::Proven ||
        !fic::identity::pam::validGoogleTotpCredential(registration.content))
        return false;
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
    if (!proveRegistration(*name))
        return 1;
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
struct Conversation {
    // First member: modules access this exact application-owned object through
    // PAM_CONV only after proving the installed helper's inode/credentials.
    bridge::UnlockPamContext context;
    bridge::UnlockBridgeChannel *channel = nullptr;
    uid_t subject = 0;
    bool single = false;
    int lane = -1;
    bool otpAnswered = false;
    bool havePassword = false;
    std::string password, combined;
    ~Conversation() {
        if (lane >= 0) ::close(lane);
        ::explicit_bzero(password.data(), password.size());
        ::explicit_bzero(combined.data(), combined.size());
    }
};

static_assert(std::is_standard_layout_v<Conversation>,
              "PAM context must remain the first interconvertible member");

int transactionalConversation(int count, const pam_message** messages,
                             pam_response** replies, void* data) {
    auto &state = *static_cast<Conversation *>(data);
    if (count != 1 || !messages || !messages[0] || !replies) return PAM_CONV_ERR;
    *replies = nullptr;
    const auto style = messages[0]->msg_style;
    if (style != PAM_TEXT_INFO && style != PAM_ERROR_MSG && style != PAM_PROMPT_ECHO_OFF)
        return PAM_CONV_ERR;
    auto *response = static_cast<pam_response *>(std::calloc(1, sizeof(pam_response)));
    if (!response) return PAM_BUF_ERR;
    if (style == PAM_TEXT_INFO || style == PAM_ERROR_MSG) {
        *replies = response;
        return PAM_SUCCESS;
    }
    const bool otp = state.context.otpStage && !state.context.passwordOnly;
    std::string answer;
    bool ok = true;
    if (otp) {
        if (state.otpAnswered)
            ok = false;
        else if (state.single) {
            ok = state.channel->control(bridge::BridgeControl::PromptCombined) &&
                 state.channel->read(answer, bridge::maxAnswerBytes) && answer.size() > 6 &&
                 bridge::validOtp(std::string_view(answer).substr(answer.size() - 6));
            if (ok) {
                state.password.assign(answer, 0, answer.size() - 6);
                state.combined = answer;
                state.havePassword = true;
            }
        } else {
            ok = state.havePassword && state.channel->control(bridge::BridgeControl::PromptOtp) &&
                 state.channel->read(answer, bridge::maxAnswerBytes) && bridge::validOtp(answer);
        }
        // Admission happens after user input, immediately before OTP verification.
        if (ok) {
            const auto name = bridge::callerName(state.subject);
            ok = name && proveRegistration(*name) && (state.lane = attemptLock(state.subject)) >= 0;
        }
        state.otpAnswered = true;
    } else if (state.havePassword)
        answer = state.password;
    else {
        // The admitted domain route reaches Primary without an OTP stage.
        ok = state.channel->control(bridge::BridgeControl::PromptPassword) &&
             state.channel->read(answer, bridge::maxAnswerBytes);
        if (ok) {
            state.password = answer;
            state.havePassword = true;
        }
    }
    if (ok)
        response->resp = ::strdup(answer.c_str());
    ::explicit_bzero(answer.data(), answer.size());
    if (!ok || !response->resp) {
        std::free(response);
        return PAM_CONV_ERR;
    }
    *replies = response;
    return PAM_SUCCESS;
}

// Runs one private envelope: the aggregate result of the whole chain (Primary
// plus the mandatory OTP gate) is produced here, inside the privileged process.
int runEnvelope(const std::string &confdir, const std::string &service, const std::string &user,
                bool single, uid_t subject, bool only, bridge::UnlockBridgeChannel &channel,
                bool &receipt, bool &domainReceipt) {
    Conversation conversation;
    conversation.subject = subject;
    conversation.context.passwordOnly = only;
    conversation.channel = &channel;
    conversation.single = single;
    pam_conv conv{transactionalConversation, &conversation};
    pam_handle_t* handle = nullptr;
    int status = pam_start_confdir(service.c_str(), user.c_str(), &conv,
                                  confdir.c_str(), &handle);
    if (status != PAM_SUCCESS || !handle) return PAM_AUTH_ERR;
    status = pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
    const void *actual = nullptr;
    if (status == PAM_SUCCESS) {
        bool sameUid = false;
        if (pam_get_item(handle, PAM_USER, &actual) == PAM_SUCCESS && actual) {
            std::vector<char> buffer(16384);
            passwd entry{};
            passwd *found = nullptr;
            int error;
            do {
                error = ::getpwnam_r(static_cast<const char *>(actual), &entry, buffer.data(),
                                     buffer.size(), &found);
                if (error != ERANGE || buffer.size() >= 4U * 1024U * 1024U)
                    break;
                buffer.resize(buffer.size() * 2);
            } while (true);
            sameUid = error == 0 && found && found->pw_uid == subject;
        }
        if (!sameUid)
            status = PAM_AUTH_ERR;
    }
    receipt = conversation.context.otpReceipt && conversation.otpAnswered && conversation.lane >= 0;
    domainReceipt = conversation.context.domainReceipt &&
                    !conversation.context.otpStage && !conversation.otpAnswered &&
                    conversation.havePassword;
    const int end = pam_end(handle, status);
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
    // The established request uses a pipe; the transaction uses a socketpair.
    char byte = 0;
    while (line.size() <= bridge::maxControlFrameBytes) {
        const auto n = ::read(STDIN_FILENO, &byte, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n != 1 || byte == '\0' || byte == '\r')
            return 1;
        if (byte == '\n')
            break;
        line += byte;
    }
    if (byte != '\n')
        return 1;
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
    if (!resolved.transaction.authenticationGraphProven)
        return 1;
    const bool only = resolved.mode == pam::UnlockAuthenticationMode::PasswordOnly;
    bridge::UnlockBridgeChannel channel(STDIN_FILENO, STDOUT_FILENO);
    ::alarm(180);
    const bool sent = bridge::runUnlockBridgeServer(channel, only, [&](bool single) {
        const std::string route = single ? pam::unlockEnvelopeKde : pam::unlockEnvelopeXfce;
        if (std::find(resolved.transaction.transactionServices.begin(),
                      resolved.transaction.transactionServices.end(),
                      route) == resolved.transaction.transactionServices.end())
            return bridge::BridgeControl::ResultFail;
        const auto confdir =
            (std::filesystem::path(::fic::core::path_defaults::DATA_DIR) /
             (only ? pam::unlockEnvelopePasswordDirectoryName : pam::unlockEnvelopeDirectoryName))
                .string();
        bool receipt = false;
        bool domainReceipt = false;
        if (runEnvelope(confdir, route, *name, single, caller, only, channel, receipt, domainReceipt) !=
            PAM_SUCCESS)
            return bridge::BridgeControl::ResultFail;
        if (domainReceipt) {
            const auto checked = bridge::recheckUnlockBridgeContext(
                resolved.transaction, *sessions, pam::MfaActivationPaths::production(),
                pam::MfaAuthGraphPaths::production());
            return checked.consistent ? bridge::BridgeControl::ResultDomain
                                      : bridge::BridgeControl::ResultFail;
        }
        if (only)
            return bridge::completePasswordOnlyAttempt(resolved.transaction, caller, ::getpid(),
                                                       *sessions,
                                                       pam::MfaActivationPaths::production(),
                                                       pam::UnlockGraceStorePaths::production(),
                                                       pam::MfaAuthGraphPaths::production())
                .consistent ? bridge::BridgeControl::ResultOk
                            : bridge::BridgeControl::ResultFail;
        resolved.transaction.otpReceipt = receipt;
        const auto trust = bridge::publishUnlockBridgeTrust(
            resolved.transaction, *sessions, pam::MfaActivationPaths::production(),
            pam::UnlockGraceStorePaths::production(), pam::MfaAuthGraphPaths::production());
        return trust.fatal ? bridge::BridgeControl::ResultFail
                           : bridge::BridgeControl::ResultOk;
    });
    return sent ? 0 : 1;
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
