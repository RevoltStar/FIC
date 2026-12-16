#include "Authority.h"
#include "LoginEnrollment.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <openssl/crypto.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <fcntl.h>
#include <termios.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <array>
#include <cstdlib>
#include <string_view>
#include <cstring>

namespace {
using namespace fic::identity::pam::mfa_v2;
using fic::identity::pam::mfa_v2::admin::Authority;

const char* item(pam_handle_t* handle, int key) {
    const void* value = nullptr;
    return pam_get_item(handle,key,&value) == PAM_SUCCESS ? static_cast<const char*>(value) : nullptr;
}

bool trustedLogin(pam_handle_t* handle) {
    if (getuid() || geteuid() || !isatty(STDIN_FILENO) ||
        tcgetsid(STDIN_FILENO) != getsid(0) || tcgetpgrp(STDIN_FILENO) != getpgrp()) return false;
    std::array<char, 128> terminal{};
    if (ttyname_r(STDIN_FILENO,terminal.data(),terminal.size()) != 0) return false;
    std::string_view tty(terminal.data());
    constexpr std::string_view prefix = "/dev/tty";
    if (tty.substr(0,prefix.size()) != prefix) return false;
    auto number = tty.substr(prefix.size());
    if (!number.empty() && number.front() == 'S') number.remove_prefix(1);
    if (number.empty() || number.find_first_not_of("0123456789") != number.npos) return false;
    const char* pamTty = item(handle,PAM_TTY);
    if (!pamTty || (tty != pamTty && tty.substr(5) != pamTty)) return false;
    const char* service = item(handle,PAM_SERVICE);
    const char* remote = item(handle,PAM_RHOST);
    const char* token = item(handle,PAM_AUTHTOK);
    if (!service || std::strcmp(service,"login") || (remote && *remote) || !token || !*token) return false;

    // Check the actual executable against the protected Debian binary.
    std::string error;
    const int dir = fic::core::openRootControlledDirectory("/usr/bin",error);
    if (dir < 0) return false;
    struct stat installed{}, running{};
    const bool valid = fstatat(dir,"login",&installed,AT_SYMLINK_NOFOLLOW) == 0 &&
        stat("/proc/self/exe",&running) == 0 && S_ISREG(installed.st_mode) &&
        installed.st_uid == 0 && installed.st_gid == 0 && !(installed.st_mode & 07022) &&
        installed.st_dev == running.st_dev && installed.st_ino == running.st_ino;
    close(dir);
    return valid;
}

struct Answer {
    char* data = nullptr;
    ~Answer() {
        if (data) {
            OPENSSL_cleanse(data,std::strlen(data));
            std::free(data);
        }
    }
};

int authenticate(pam_handle_t* handle) {
    if (!trustedLogin(handle)) return PAM_AUTH_ERR;
    const char* user = item(handle,PAM_USER);
    if (!user || !*user) return PAM_AUTH_ERR;
    const std::string name(user);
    Authority authority;
    const auto initial = authority.read();
    if (initial.facts.lifecycle != Lifecycle::Applied || initial.appliedGraph.empty()) return PAM_AUTH_ERR;
    MfaSubjectStore store(authority.paths,initial.profile);
    const auto subject = store.resolve(name);
    if (!subject) return PAM_AUTH_ERR;
    const auto record = store.read(*subject);
    if (record.status != StoreStatus::Ready || !record.snapshot) return PAM_AUTH_ERR;

    const auto liveLogin = [&] {
        if (!trustedLogin(handle)) return false;
        const char* currentUser = item(handle,PAM_USER);
        return currentUser && name == currentUser;
    };
    const PinVerification pin = [&]() -> std::shared_ptr<void> {
        auto lease = authority.lease(false);
        if (!lease || !liveLogin()) return {};
        const auto current = authority.read();
        if (current.facts.lifecycle != Lifecycle::Applied ||
            current.generation != initial.generation || current.fingerprint != initial.fingerprint ||
            current.appliedGraph != initial.appliedGraph) return {};
        return lease;
    };

    if (std::holds_alternative<Grant>(record.snapshot->record.data.state))
        return enrollSystemLogin(handle,authority,initial,store,*record.snapshot,pin,liveLogin);
    if (!std::holds_alternative<Confirmed>(record.snapshot->record.data.state)) return PAM_AUTH_ERR;

    if (capabilities(initial.profile).localDevice) {
        if (pam_info(handle,"Touch your registered security key.") != PAM_SUCCESS) return PAM_CONV_ERR;
        std::atomic_uint64_t generation{initial.generation};
        MfaFido factor(store,*subject,initial.rp,generation);
        return std::holds_alternative<Verified>(factor.verify(pin).completion) ? PAM_SUCCESS : PAM_AUTH_ERR;
    }
    Answer answer;
    if (pam_prompt(handle,PAM_PROMPT_ECHO_OFF,&answer.data,"Verification code: ") != PAM_SUCCESS ||
        !answer.data) return PAM_CONV_ERR;
    return std::holds_alternative<Verified>(
        MfaOtp(store).verify(*record.snapshot,answer.data,pin).completion) ? PAM_SUCCESS : PAM_AUTH_ERR;
}
}

extern "C" __attribute__((visibility("default")))
int pam_sm_authenticate(pam_handle_t* handle, int, int argc, const char**) {
    if (!handle || argc != 0) return PAM_SERVICE_ERR;
    int result = PAM_AUTH_ERR;
    try { result = authenticate(handle); } catch (...) {}
    pam_syslog(handle,result == PAM_SUCCESS ? LOG_INFO : LOG_NOTICE,
               "FIC System MFA v2 verification: %s",result == PAM_SUCCESS ? "verified" : "denied");
    return result;
}

extern "C" __attribute__((visibility("default")))
int pam_sm_setcred(pam_handle_t*, int, int argc, const char**) {
    return argc == 0 ? PAM_SUCCESS : PAM_SERVICE_ERR;
}
