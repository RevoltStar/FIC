#include "Authority.h"
#include "LoginEnrollment.h"
#include "SystemLogin.h"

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

bool privateLoginTerminal(pam_handle_t* handle) {
    if (getuid() || !isatty(STDIN_FILENO) ||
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
    return pamTty && (tty == pamTty || tty.substr(5) == pamTty);
}

bool trustedRoute(pam_handle_t* handle, const std::string& service) {
    const char* current = item(handle,PAM_SERVICE);
    const char* remote = item(handle,PAM_RHOST);
    const char* token = item(handle,PAM_AUTHTOK);
    if (geteuid() != 0 || !current || service != current || (remote && *remote) || !token || !*token) return false;
    const char* binary = nullptr;
    if (service == "login" && privateLoginTerminal(handle)) binary = "login";
    if (service == "sudo" || service == "sudo-i") binary = "sudo";
    if (service == "su" || service == "su-l") binary = "su";
    if (service == "polkit-1") binary = "polkit-agent-helper-1";
    if (!binary) return false;

    // Check the actual executable against the protected Debian binary.
    std::string error;
    const int dir = fic::core::openRootControlledDirectory(
        service == "polkit-1" ? "/usr/lib/polkit-1" : "/usr/bin",error);
    if (dir < 0) return false;
    struct stat installed{}, running{};
    const bool valid = fstatat(dir,binary,&installed,AT_SYMLINK_NOFOLLOW) == 0 &&
        stat("/proc/self/exe",&running) == 0 && S_ISREG(installed.st_mode) &&
        installed.st_uid == 0 && installed.st_gid == 0 && !(installed.st_mode & 03022) &&
        (service != "login" || !(installed.st_mode & S_ISUID)) &&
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

int authenticate(pam_handle_t* handle, const char*& phase) {
    const char* currentService = item(handle,PAM_SERVICE);
    if (!currentService) return PAM_AUTH_ERR;
    const std::string service(currentService);
    if (!trustedRoute(handle,service)) return PAM_AUTH_ERR;
    const char* user = item(handle,PAM_USER);
    if (!user || !*user) return PAM_AUTH_ERR;
    const std::string name(user);
    phase = "authority";
    Authority authority;
    const auto initial = authority.read();
    if (initial.facts.lifecycle != Lifecycle::Applied || initial.appliedGraph.empty() ||
        !admin::SystemLogin::covers(authority.root,initial.generation,service)) return PAM_AUTH_ERR;
    phase = "registration";
    MfaSubjectStore store(authority.paths,initial.profile);
    const auto subject = store.resolve(name);
    if (!subject) return PAM_AUTH_ERR;
    const auto record = store.read(*subject);
    if (record.status != StoreStatus::Ready || !record.snapshot) return PAM_AUTH_ERR;

    const auto liveLogin = [&] {
        if (!trustedRoute(handle,service)) return false;
        const char* currentUser = item(handle,PAM_USER);
        return currentUser && name == currentUser;
    };
    const PinVerification pin = [&]() -> std::shared_ptr<void> {
        const char* previousPhase = phase;
        phase = "authority";
        auto lease = authority.lease(false);
        if (!lease || !liveLogin()) return {};
        const auto current = authority.read();
        if (current.facts.lifecycle != Lifecycle::Applied ||
            current.generation != initial.generation || current.fingerprint != initial.fingerprint ||
            current.appliedGraph != initial.appliedGraph ||
            !admin::SystemLogin::covers(authority.root,current.generation,service)) return {};
        phase = previousPhase;
        return lease;
    };

    if (service == "login" && std::holds_alternative<Grant>(record.snapshot->record.data.state)) {
        phase = "enrollment";
        return enrollSystemLogin(handle,authority,initial,store,*record.snapshot,pin,liveLogin);
    }
    if (!std::holds_alternative<Confirmed>(record.snapshot->record.data.state)) return PAM_AUTH_ERR;

    phase = "factor";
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
    const char* phase = "route";
    try { result = authenticate(handle,phase); } catch (...) {}
    pam_syslog(handle,result == PAM_SUCCESS ? LOG_INFO : LOG_NOTICE,
               "FIC System MFA v2 verification: %s (%s)",
               result == PAM_SUCCESS ? "verified" : "denied",result == PAM_CONV_ERR ? "conversation" : phase);
    return result;
}

extern "C" __attribute__((visibility("default")))
int pam_sm_setcred(pam_handle_t*, int, int argc, const char**) {
    return argc == 0 ? PAM_SUCCESS : PAM_SERVICE_ERR;
}
