#include "Authority.h"
#include "LoginEnrollment.h"
#include "SystemLogin.h"
#ifdef FIC_MFA_SSH_TESTS
#include "SshIdentityScope.h"
#endif
#include "pam-modules/FicSshPrimaryEvidence.h"
#include <pwd.h>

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
#include <memory>
#include <string_view>
#include <cstring>

namespace {
using namespace fic::identity::pam::mfa_v2;
using fic::identity::pam::mfa_v2::admin::Authority;
using fic::identity::pam::mfa_v2::admin::State;

#ifdef FIC_MFA_SSH_TESTS
constexpr char sshPasswordBindingKey[] = "fic.ssh.v2.password-binding";

struct SshPasswordBinding {
    Subject subject;
    std::uint64_t generation;
    std::string fingerprint, systemGraph, sshGraph;
    SshScopeEvidence identity;

    bool matches(const Subject& target, const State& state, const SshScopeEvidence& observed) const {
        if (identity.scope != observed.scope || identity.witness.empty() ||
            identity.witness != observed.witness) return false;
        return subject.uid == target.uid && subject.name == target.name &&
            generation == state.generation && fingerprint == state.fingerprint &&
            systemGraph == state.appliedGraph && sshGraph == state.appliedSshGraph;
    }
};

void releaseSshPasswordBinding(pam_handle_t*, void* data, int) {
    delete static_cast<SshPasswordBinding*>(data);
}

bool clearSshPasswordBinding(pam_handle_t* handle) {
    const void* data = nullptr;
    const auto result = pam_get_data(handle,sshPasswordBindingKey,&data);
    return result == PAM_NO_MODULE_DATA ||
        (result == PAM_SUCCESS && (!data ||
            pam_set_data(handle,sshPasswordBindingKey,nullptr,nullptr) == PAM_SUCCESS));
}
#endif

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

#ifdef FIC_MFA_SSH_TESTS
bool trustedSsh(pam_handle_t* handle) {
    const char* service = item(handle,PAM_SERVICE);
    const char* host = item(handle,PAM_RHOST);
    if (getuid() != 0 || geteuid() != 0 || !service || std::strcmp(service,"fic-sshd-mfa") ||
        !host || !*host) return false;

    std::string error;
    const int dir = fic::core::openRootControlledDirectory("/usr/lib/openssh",error);
    if (dir < 0) return false;
    struct stat running{}, installed{};
    const bool runningTrusted = stat("/proc/self/exe",&running) == 0;
    bool matched = false;
    for (const char* worker : {"sshd-session","sshd-auth"}) {
        if (runningTrusted && fstatat(dir,worker,&installed,AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(installed.st_mode) && installed.st_uid == 0 && installed.st_gid == 0 &&
            !(installed.st_mode & 06022) && installed.st_dev == running.st_dev &&
            installed.st_ino == running.st_ino) matched = true;
    }
    close(dir);
    return matched;
}

std::optional<Subject> sshNssTarget(const char* name) {
    std::array<char,16384> storage{};
    passwd entry{}, *found = nullptr;
    if (!name || !*name || getpwnam_r(name,&entry,storage.data(),storage.size(),&found) ||
        !found || !found->pw_name || std::strcmp(found->pw_name,name)) return {};
    return Subject{found->pw_uid,name};
}

int authenticateSsh(pam_handle_t* handle, const char*& phase, bool domain) {
    if (!trustedSsh(handle)) return PAM_AUTH_ERR;
    const void* opaque = nullptr;
    if (pam_get_data(handle,FIC_SSH_PRIMARY_DATA_KEY,&opaque) != PAM_SUCCESS || !opaque)
        return PAM_AUTH_ERR;
    const auto proof = *static_cast<const FicSshPrimaryEvidence*>(opaque);
    if (pam_set_data(handle,FIC_SSH_PRIMARY_DATA_KEY,nullptr,nullptr) != PAM_SUCCESS ||
        proof.version != FIC_SSH_PRIMARY_VERSION ||
        (proof.method != FIC_SSH_PRIMARY_PASSWORD && proof.method != FIC_SSH_PRIMARY_ED25519) ||
        !std::memchr(proof.user,'\0',sizeof(proof.user)) || !proof.user[0])
        return PAM_AUTH_ERR;

    const Subject subject{proof.uid,proof.user};
    phase = "authority";
    Authority authority;
    // Domain continuation has no prompt or store transaction. Pin the
    // publication for the whole proof instead of reacquiring after lookup.
    const auto domainLease = domain ? authority.lease(false) : std::shared_ptr<void>{};
    if (domain && !domainLease) return PAM_AUTH_ERR;
    const auto initial = authority.read();
    if (initial.facts.lifecycle != Lifecycle::Applied || initial.appliedGraph.empty() ||
        initial.appliedSshGraph.empty() || (!domain && capabilities(initial.profile).localDevice))
        return PAM_AUTH_ERR;

    MfaSubjectStore store(authority.paths,initial.profile);
    const auto expected = domain ? SshIdentityScope::Domain : SshIdentityScope::Local;
    const auto observed = [&]() -> SshScopeEvidence {
        const auto* user = item(handle,PAM_USER);
        if (!trustedSsh(handle) || !user || subject.name != user) return {};
        return classifySshIdentity(subject,store);
    };
    phase = "identity";
    const auto identity = observed();
    if (identity.scope != expected || identity.witness.empty()) return PAM_AUTH_ERR;
    const auto live = [&] {
        const auto current = observed();
        return current.scope == expected && current.witness == identity.witness;
    };

    // OpenSSH proves the primary method, not the provider selected by PAM.
    // The Debian worker inherits the original password context. Consume its
    // binding, and compare the provider scope and its source witness as well
    // as the target and the protected FIC publication.
    if (proof.method == FIC_SSH_PRIMARY_PASSWORD) {
        phase = "password-binding";
        const void* data = nullptr;
        if (pam_get_data(handle,sshPasswordBindingKey,&data) != PAM_SUCCESS || !data)
            return PAM_AUTH_ERR;
        const bool matches = static_cast<const SshPasswordBinding*>(data)->matches(subject,initial,identity);
        if (!clearSshPasswordBinding(handle) || !matches) return PAM_AUTH_ERR;
    }
    if (domain) {
        // This is continuation, not an extra domain authentication request.
        // Preserve the actual SSH account/session stack; never consult or
        // modify a local registration, request an OTP, or enroll here.
        phase = "domain-continuation";
        return PAM_SUCCESS;
    }
    const PinVerification pin = [&]() -> std::shared_ptr<void> {
        auto lease = authority.lease(false);
        if (!lease || !live()) return {};
        const auto current = authority.read();
        if (current.facts.lifecycle != Lifecycle::Applied ||
            current.generation != initial.generation || current.fingerprint != initial.fingerprint ||
            current.appliedGraph != initial.appliedGraph ||
            current.appliedSshGraph != initial.appliedSshGraph) return {};
        return lease;
    };
    phase = "registration";
    const auto record = store.read(subject);
    if (record.status != StoreStatus::Ready || !record.snapshot) return PAM_AUTH_ERR;

    if (std::holds_alternative<Grant>(record.snapshot->record.data.state)) {
        phase = "enrollment";
        return enrollSsh(handle,authority,initial,store,*record.snapshot,pin,live,
            proof.method == FIC_SSH_PRIMARY_PASSWORD ? Route::SshPassword : Route::SshPublicKey);
    }
    if (!std::holds_alternative<Confirmed>(record.snapshot->record.data.state)) return PAM_AUTH_ERR;
    phase = "factor";
    Answer answer;
    if (pam_prompt(handle,PAM_PROMPT_ECHO_OFF,&answer.data,"Verification code: ") != PAM_SUCCESS ||
        !answer.data) return PAM_CONV_ERR;
    return std::holds_alternative<Verified>(
        MfaOtp(store).verify(*record.snapshot,answer.data,pin).completion) ? PAM_SUCCESS : PAM_AUTH_ERR;
}

// In the mixed graph only the proven domain outcome jumps to pam_sss;
// success is only the local branch. This gate never reads a password or OTP.
int checkSshPrimaryRoute(pam_handle_t* handle, const char*& phase, bool mixed) {
    if (!trustedSsh(handle) || !clearSshPasswordBinding(handle)) return PAM_AUTH_ERR;
    const auto subject = sshNssTarget(item(handle,PAM_USER));
    if (!subject) return PAM_AUTH_ERR;
    phase = "primary-authority-lease";
    Authority authority;
    const auto lease = authority.lease(false);
    if (!lease) return PAM_AUTH_ERR;
    phase = "primary-authority-state";
    const auto state = authority.read();
    if (state.facts.lifecycle != Lifecycle::Applied || state.appliedGraph.empty() ||
        state.appliedSshGraph.empty()) return PAM_AUTH_ERR;
    MfaSubjectStore store(authority.paths,state.profile);
    phase = "primary-identity";
    auto identity = classifySshIdentity(*subject,store);
    const bool domain = identity.scope == SshIdentityScope::Domain;
    if (identity.witness.empty() ||
        (domain ? !mixed : (identity.scope != SshIdentityScope::Local || capabilities(state.profile).localDevice)))
        return PAM_AUTH_ERR;

    auto binding = std::make_unique<SshPasswordBinding>(SshPasswordBinding{
        *subject,state.generation,state.fingerprint,state.appliedGraph,state.appliedSshGraph,std::move(identity)});
    if (pam_set_data(handle,sshPasswordBindingKey,binding.get(),releaseSshPasswordBinding) != PAM_SUCCESS)
        return PAM_AUTH_ERR;
    binding.release();
    return domain ? PAM_IGNORE : PAM_SUCCESS;
}

bool sshArgument(int argc, const char** argv, const char* name) {
    return argc == 1 && argv && argv[0] && std::strcmp(argv[0],name) == 0;
}
#endif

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
int pam_sm_authenticate(pam_handle_t* handle, int, int argc, const char** argv) {
    if (!handle) return PAM_SERVICE_ERR;
    int result = PAM_AUTH_ERR;
    const char* phase = "route";
#ifdef FIC_MFA_SSH_TESTS
    const bool primary = sshArgument(argc,argv,"ssh-primary");
    const bool mixed = sshArgument(argc,argv,"ssh-primary-mixed");
    const bool local = sshArgument(argc,argv,"ssh");
    const bool domain = sshArgument(argc,argv,"ssh-domain");
    if (argc != 0 && !primary && !mixed && !local && !domain) return PAM_SERVICE_ERR;
    try {
        if (primary || mixed) result = checkSshPrimaryRoute(handle,phase,mixed);
        else if (local || domain) result = authenticateSsh(handle,phase,domain);
        else result = authenticate(handle,phase);
    } catch (...) {}
    if (primary || mixed) {
        if (result != PAM_SUCCESS && !(mixed && result == PAM_IGNORE))
            pam_syslog(handle,LOG_NOTICE,"FIC SSH v2 primary admission denied (%s)",phase);
        return result;
    }
#else
    if (argc != 0) return PAM_SERVICE_ERR;
    try { result = authenticate(handle,phase); } catch (...) {}
#endif
    pam_syslog(handle,result == PAM_SUCCESS ? LOG_INFO : LOG_NOTICE,
               "FIC System MFA v2 verification: %s (%s)",
               result == PAM_SUCCESS ? "verified" : "denied",result == PAM_CONV_ERR ? "conversation" : phase);
    return result;
}

extern "C" __attribute__((visibility("default")))
int pam_sm_setcred(pam_handle_t*, int, int argc, const char** argv) {
#ifdef FIC_MFA_SSH_TESTS
    for (const char* name : {"ssh","ssh-primary","ssh-domain","ssh-primary-mixed"})
        if (sshArgument(argc,argv,name)) return PAM_SUCCESS;
#else
    (void)argv;
#endif
    return argc == 0 ? PAM_SUCCESS : PAM_SERVICE_ERR;
}
