#include "Authority.h"
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
#include "PolkitRuntime.h"
#endif
#include "LoginEnrollment.h"
#include "LoginEligibility.h"
#include "SystemLogin.h"
#ifdef FIC_MFA_V2_DM
#include "modules/identity_access/pam/PamRootDmLifecycle.h"
#endif
#ifdef FIC_MFA_V2_SSH
#include "SshIdentityScope.h"
#endif
#include "pam-modules/FicSshPrimaryEvidence.h"
#include <pwd.h>

#include <fic/core/fs/RootControlledDirectory.h>
#include <openssl/crypto.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <fcntl.h>
#ifdef FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA
#include <sys/eventfd.h>
#endif
#include <termios.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <array>
#include <algorithm>
#include <cstdlib>
#include <memory>
#include <string_view>
#include <cstring>
#include <type_traits>

#ifdef FIC_MFA_V2_UNLOCK
#include "UnlockGrace.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"
#endif

namespace {
using namespace fic::identity::pam::mfa_v2;
using fic::identity::pam::mfa_v2::admin::Authority;
using fic::identity::pam::mfa_v2::admin::State;

#ifdef FIC_MFA_V2_SSH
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

#ifdef FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA
// OpenSSH 10.2 starts a fresh PAM handle for keyboard-interactive and then
// forks its PAM worker from the same per-connection monitor. The eventfd is
// inherited by that worker and consumed once even across duplicate forks.
// The binding and descriptor are never exported through the PAM environment.
struct SshMonitorBinding {
    SshPasswordBinding binding;
    pid_t monitor;
    int take;
    ~SshMonitorBinding() { if (take >= 0) ::close(take); }
};

std::unique_ptr<SshMonitorBinding> monitorBinding;

bool clearSshPasswordBinding(pam_handle_t*) {
    monitorBinding.reset();
    return true;
}

bool armSshPasswordBinding(pam_handle_t*, SshPasswordBinding binding) {
    auto candidate = std::unique_ptr<SshMonitorBinding>(new SshMonitorBinding{
        std::move(binding), ::getpid(), ::eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK)});
    if (candidate->take < 0) return false;
    monitorBinding = std::move(candidate);
    return true;
}

bool consumeSshPasswordBinding(pam_handle_t*, const Subject& subject, const State& state,
                               const SshScopeEvidence& identity) {
    auto candidate = std::move(monitorBinding);
    if (!candidate || candidate->monitor <= 1 || candidate->monitor != ::getppid()) return false;
    eventfd_t unused{};
    return ::eventfd_read(candidate->take, &unused) == 0 && unused == 1 &&
           candidate->binding.matches(subject,state,identity);
}
#else
constexpr char sshPasswordBindingKey[] = "fic.ssh.v2.password-binding";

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

bool armSshPasswordBinding(pam_handle_t* handle, SshPasswordBinding binding) {
    auto data = std::make_unique<SshPasswordBinding>(std::move(binding));
    if (pam_set_data(handle,sshPasswordBindingKey,data.get(),releaseSshPasswordBinding) != PAM_SUCCESS)
        return false;
    data.release();
    return true;
}

bool consumeSshPasswordBinding(pam_handle_t* handle, const Subject& subject, const State& state,
                               const SshScopeEvidence& identity) {
    const void* data = nullptr;
    if (pam_get_data(handle,sshPasswordBindingKey,&data) != PAM_SUCCESS || !data) return false;
    const bool matches = static_cast<const SshPasswordBinding*>(data)->matches(subject,state,identity);
    return clearSshPasswordBinding(handle) && matches;
}
#endif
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

bool trustedRoute(pam_handle_t* handle, const std::string& service, bool requirePassword = true) {
    const char* current = item(handle,PAM_SERVICE);
    const char* remote = item(handle,PAM_RHOST);
    const char* token = item(handle,PAM_AUTHTOK);
    const bool remoteRoute = service == "xrdp-sesman";
    if (geteuid() != 0 || !current || service != current || remoteRoute != bool(remote && *remote) ||
        (requirePassword && (!token || !*token))) return false;
    const auto trustedExecutable = [&](const std::filesystem::path& path) {
        std::string error;
        const int dir = fic::core::openRootControlledDirectory(path.parent_path(),error);
        if (dir < 0) return false;
        struct stat installed{}, running{};
        const bool valid = fstatat(dir,path.filename().c_str(),&installed,AT_SYMLINK_NOFOLLOW) == 0 &&
            stat("/proc/self/exe",&running) == 0 && S_ISREG(installed.st_mode) &&
            installed.st_uid == 0 && installed.st_gid == 0 && !(installed.st_mode & 03022) &&
            (service != "login" || !(installed.st_mode & S_ISUID)) &&
            installed.st_dev == running.st_dev && installed.st_ino == running.st_ino;
        close(dir);
        return valid;
    };
    const char* binary = nullptr;
    const char* directory = "/usr/bin";
    if (service == "login" && privateLoginTerminal(handle)) binary = "login";
    if (service == "sudo" || service == "sudo-i") {
        const auto platform = fic::platform::makeBuildPlatformProfile();
        if (platform.pam.experimentalSystemMfaLocal) {
            for (const auto& entry : platform.executables.entries) {
                if (entry.id != fic::platform::ExecutableId::Sudo) continue;
                return std::any_of(entry.candidates.begin(), entry.candidates.end(), trustedExecutable);
            }
            return false;
        }
        binary = "sudo";
    }
    if (service == "su" || service == "su-l") binary = "su";
    if (service == "polkit-1") {
        binary = "polkit-agent-helper-1";
        directory = "/usr/lib/polkit-1";
    }
#ifdef FIC_MFA_V2_DM
    if (service == "gdm-password") {
        std::string error;
        const auto* route = fic::identity::pam::rootDmRoute(service);
        return route && fic::identity::pam::trustedRootDmProcess(*route,error);
    }
    if (service == "lightdm" && getuid() == 0) {
        binary = "lightdm";
        directory = "/usr/sbin";
    }
    if (service == "sddm" && getuid() == 0) {
        binary = "sddm-helper";
        directory = "/usr/lib/" FIC_SYSTEM_MULTIARCH "/sddm";
    }
    if (remoteRoute && getuid() == 0) {
        const char* tty = item(handle,PAM_TTY);
        if (!tty || service != tty) return false;
        binary = "xrdp-sesexec";
        directory = "/usr/lib/" FIC_SYSTEM_MULTIARCH "/xrdp";
    }
#endif
    return binary && trustedExecutable(std::filesystem::path(directory) / binary);
}

#ifdef FIC_MFA_V2_UNLOCK
using namespace fic::identity::pam;
constexpr char dmFullKey[] = "fic.system.v2.dm-full";

struct DmFullAuthentication {
    std::string service;
    Subject subject;
    MfaActivationState applied;
    std::uint64_t full;
    std::optional<UnlockSessionIdentity> session;
    bool opened = false;
    std::optional<UnlockSessionIdentity> reauthentication;
};

void removeDmTrust(DmFullAuthentication& full) {
    if (!full.session || ::geteuid() != 0) return;
    std::string error;
    if (experimentalUnlockGraceStore().remove(*full.session,error)) full.session.reset();
}

void endDmFull(pam_handle_t*, void* data, int) {
    std::unique_ptr<DmFullAuthentication> full(static_cast<DmFullAuthentication*>(data));
    try { if (full) removeDmTrust(*full); } catch (...) {}
}

DmFullAuthentication* dmFull(pam_handle_t* handle) {
    const void* data = nullptr;
    if (pam_get_data(handle,dmFullKey,&data) != PAM_SUCCESS) return nullptr;
    return const_cast<DmFullAuthentication*>(static_cast<const DmFullAuthentication*>(data));
}

bool unlockSessionArgument(int argc, const char** argv) {
    return argc == 1 && argv && argv[0] && std::strcmp(argv[0],"unlock-session") == 0;
}

UnlockSessionBinding gdmSession(uid_t uid) {
    auto source = makeSystemdUnlockSessionSource();
    return resolveUnlockSessionBinding(*source,::getpid(),uid,UnlockSessionBindingScope::DirectOnly);
}

bool sameGdmSession(const UnlockSessionIdentity& initial) {
    const auto current = gdmSession(initial.uid);
    return current.status == UnlockSessionBindingStatus::Bound &&
        current.identity.uid == initial.uid && current.identity.bootId == initial.bootId &&
        current.identity.sessionId == initial.sessionId &&
        current.identity.sessionIncarnation == initial.sessionIncarnation;
}

bool noGdmEnrollmentSession(uid_t uid) {
    auto source = makeSystemdUnlockSessionSource();
    std::vector<std::string> sessions;
    std::string error;
    return source->sessionsForUser(uid,sessions,error) != UnlockSessionLookup::Error && sessions.empty();
}

bool currentDmTrustAuthority(const State& state, const MfaActivationState& applied) {
    return state.appliedUnlock && state.appliedUnlock->generation == applied.generation &&
        state.appliedUnlock->revision == applied.revision &&
        state.appliedUnlock->graphDigest == applied.graphDigest;
}
#endif

struct Answer {
    char* data = nullptr;
    ~Answer() {
        if (data) {
            OPENSSL_cleanse(data,std::strlen(data));
            std::free(data);
        }
    }
};

#ifdef FIC_MFA_V2_DM
constexpr char combinedKey[] = "fic.system.v2.combined";

bool combinedService(std::string_view service) {
    return service == "sddm" || service == "xrdp-sesman";
}

struct CombinedInput {
    Subject subject;
    std::uint64_t generation;
    std::string fingerprint, graph, code;
    ~CombinedInput() { OPENSSL_cleanse(code.data(), code.size()); }

    bool matches(const Subject& current, const State& state) const {
        return subject.name == current.name && subject.uid == current.uid &&
            generation == state.generation && fingerprint == state.fingerprint &&
            graph == state.appliedGraph;
    }
};

void freeCombined(pam_handle_t*, void* data, int) {
    delete static_cast<CombinedInput*>(data);
}

int collectCombined(pam_handle_t* handle) {
    const auto* service = item(handle,PAM_SERVICE);
    if (!service || !combinedService(service) || !trustedRoute(handle,service,false)) return PAM_AUTH_ERR;
    const auto* user = item(handle,PAM_USER);
    if (!user || !*user) return PAM_AUTH_ERR;
    Authority authority;
    const auto state = authority.read();
    if (state.facts.lifecycle != Lifecycle::Applied || state.appliedGraph.empty() ||
        !admin::SystemLogin::covers(authority.root,state.generation,service)) return PAM_AUTH_ERR;
    const auto subject = MfaSubjectStore(authority.paths,state.profile).resolve(user);
    if (!subject) return PAM_AUTH_ERR;
    // A server-side authenticator does not prove presence at the RDP client.
    if (std::strcmp(service,"xrdp-sesman") == 0 && capabilities(state.profile).localDevice)
        return PAM_AUTH_ERR;
    Answer answer;
    if (pam_prompt(handle,PAM_PROMPT_ECHO_OFF,&answer.data,"Password: ") != PAM_SUCCESS ||
        !answer.data || !*answer.data) return PAM_CONV_ERR;
    auto input = std::make_unique<CombinedInput>(CombinedInput{
        *subject, state.generation, state.fingerprint, state.appliedGraph, {}});
    if (!capabilities(state.profile).localDevice) {
        const auto parameters = state.profile.provisioning();
        const auto digits = std::visit([](const auto& p) -> std::size_t {
            using P = std::decay_t<decltype(p)>;
            if constexpr (std::is_same_v<P,TotpProvisioning> || std::is_same_v<P,HotpProvisioning>)
                return p.digits;
            return 0;
        }, parameters);
        const auto length = std::strlen(answer.data);
        if (!digits || length <= digits) return PAM_AUTH_ERR;
        auto* code = answer.data + length - digits;
        if (std::string_view(code,digits).find_first_not_of("0123456789") != std::string_view::npos)
            return PAM_AUTH_ERR;
        input->code.assign(code,digits);
        OPENSSL_cleanse(code,digits);
    }
    if (pam_set_item(handle,PAM_AUTHTOK,answer.data) != PAM_SUCCESS ||
        pam_set_data(handle,combinedKey,input.get(),freeCombined) != PAM_SUCCESS) return PAM_AUTH_ERR;
    input.release();
    return PAM_SUCCESS;
}

bool combinedArgument(int argc, const char** argv) {
    return argc == 1 && argv && argv[0] && std::strcmp(argv[0],"collect-combined") == 0;
}
#endif

#ifdef FIC_MFA_V2_SSH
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
    // Consume the binding from the password stage, including the provider
    // scope, source witness, target and protected FIC publication.
    if (proof.method == FIC_SSH_PRIMARY_PASSWORD) {
        phase = "password-binding";
        if (!consumeSshPasswordBinding(handle,subject,initial,identity)) return PAM_AUTH_ERR;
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
    if ((!domain && !localPasswordAccount(*subject)) || identity.witness.empty() ||
        (domain ? !mixed : (identity.scope != SshIdentityScope::Local || capabilities(state.profile).localDevice)))
        return PAM_AUTH_ERR;

    if (!armSshPasswordBinding(handle,{*subject,state.generation,state.fingerprint,state.appliedGraph,
                                      state.appliedSshGraph,std::move(identity)}))
        return PAM_AUTH_ERR;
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
#ifdef FIC_MFA_V2_UNLOCK
    const bool graphic = service == "lightdm" || service == "sddm" || service == "gdm-password";
    if (graphic && dmFull(handle) && pam_set_data(handle,dmFullKey,nullptr,nullptr) != PAM_SUCCESS)
        return PAM_AUTH_ERR;
#endif
    const char* user = item(handle,PAM_USER);
    if (!user || !*user) return PAM_AUTH_ERR;
    const std::string name(user);
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
    if (service == "polkit-1") {
        phase = "polkit-runtime";
        return admin::authenticatePolkit(handle,name);
    }
#endif
    phase = "authority";
    Authority authority;
    const auto initial = authority.read();
    if (initial.facts.lifecycle != Lifecycle::Applied || initial.appliedGraph.empty() ||
        !admin::SystemLogin::covers(authority.root,initial.generation,service)) return PAM_AUTH_ERR;
    phase = "registration";
    MfaSubjectStore store(authority.paths,initial.profile);
    const auto subject = store.resolve(name);
    if (!subject || !localPasswordAccount(*subject)) return PAM_AUTH_ERR;
    const auto record = store.read(*subject);
    if (record.status != StoreStatus::Ready || !record.snapshot) return PAM_AUTH_ERR;
#ifdef FIC_MFA_V2_UNLOCK
    std::optional<UnlockSessionIdentity> reauthentication;
    if (service == "gdm-password") {
        const auto bound = gdmSession(subject->uid);
        if (bound.status == UnlockSessionBindingStatus::Bound) reauthentication = bound.identity;
        else pam_syslog(handle,LOG_DEBUG,"FIC GDM MFA v2 auth binding: %s",bound.detail.c_str());
    }
#endif

    Answer answer;
#ifdef FIC_MFA_V2_DM
    const bool combined = combinedService(service);
    if (combined) {
        const void* data = nullptr;
        if (pam_get_data(handle,combinedKey,&data) != PAM_SUCCESS || !data) return PAM_AUTH_ERR;
        const auto& input = *static_cast<const CombinedInput*>(data);
        const bool matches = input.matches(*subject,initial);
        if (matches) answer.data = ::strdup(input.code.c_str());
        if (pam_set_data(handle,combinedKey,nullptr,nullptr) != PAM_SUCCESS ||
            !matches || !answer.data) return PAM_AUTH_ERR;
    }
#endif
    const auto liveLogin = [&] {
        if (!trustedRoute(handle,service)) return false;
#ifdef FIC_MFA_V2_UNLOCK
        if (reauthentication && !sameGdmSession(*reauthentication)) return false;
#endif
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

    const auto finish = [&](int result) {
#ifdef FIC_MFA_V2_UNLOCK
        if (result != PAM_SUCCESS || !graphic || !initial.appliedUnlock) return result;
        const auto lease = pin();
        if (!lease) return PAM_AUTH_ERR;
        const auto current = authority.read();
        if (!current.appliedUnlock || current.appliedUnlock->revision != initial.appliedUnlock->revision)
            return result;
        std::string error;
        const auto now = boottimeNanoseconds(error);
        auto full = std::make_unique<DmFullAuthentication>(DmFullAuthentication{
            service,*subject,*current.appliedUnlock,now.value_or(0),{},false,reauthentication});
        if (pam_set_data(handle,dmFullKey,full.get(),endDmFull) == PAM_SUCCESS) full.release();
#endif
        return result;
    };

    if (service == "login" && std::holds_alternative<Grant>(record.snapshot->record.data.state)) {
        phase = "enrollment";
        return enrollSystemLogin(handle,authority,initial,store,*record.snapshot,pin,liveLogin);
    }
#ifdef FIC_MFA_V2_DM
    if (service == "lightdm" && std::holds_alternative<Grant>(record.snapshot->record.data.state)) {
        phase = "enrollment";
        if (!capabilities(initial.profile).localDevice) {
            pam_info(handle,"Complete MFA enrollment at a text console, then sign in again.");
            return PAM_AUTH_ERR;
        }
        return finish(enrollSystemLogin(handle,authority,initial,store,*record.snapshot,pin,liveLogin,
                                       Route::LightDmPassword));
    }
    if (service == "gdm-password" && std::holds_alternative<Grant>(record.snapshot->record.data.state)) {
#ifdef FIC_MFA_V2_UNLOCK
        if (capabilities(initial.profile).localDevice && !reauthentication && noGdmEnrollmentSession(subject->uid)) {
            phase = "enrollment";
            const auto initialLogin = [&] { return liveLogin() && noGdmEnrollmentSession(subject->uid); };
            const PinVerification enrollmentPin = [&]() -> std::shared_ptr<void> {
                if (!initialLogin()) return {};
                auto lease = pin();
                return lease && initialLogin() ? lease : nullptr;
            };
            return finish(enrollSystemLogin(handle,authority,initial,store,*record.snapshot,enrollmentPin,
                                           initialLogin,Route::GdmPassword));
        }
#endif
        pam_info(handle,"Complete MFA enrollment at a text console, then sign in again.");
        return PAM_AUTH_ERR;
    }
#endif
    if (!std::holds_alternative<Confirmed>(record.snapshot->record.data.state)) return PAM_AUTH_ERR;

#ifdef FIC_MFA_V2_UNLOCK
    if (reauthentication && initial.appliedUnlock) {
        const auto grace = experimentalUnlockGraceStore();
        const auto facts = [&] { return unlockGraceFacts(grace,*reauthentication,*initial.appliedUnlock); };
        const auto decision = decideUnlockAuthentication(facts());
        if (decision.mode == UnlockAuthenticationMode::PasswordOnly) {
            const auto lease = pin();
            if (!lease || !currentDmTrustAuthority(authority.read(),*initial.appliedUnlock) ||
                !recheckUnlockGrace(decision,facts()).applicable) return PAM_AUTH_ERR;
            phase = "grace-password";
            return PAM_SUCCESS;
        }
    }
#endif
    phase = "factor";
    if (capabilities(initial.profile).localDevice) {
        if (pam_info(handle,"Touch your registered security key.") != PAM_SUCCESS) return PAM_CONV_ERR;
        std::atomic_uint64_t generation{initial.generation};
        MfaFido factor(store,*subject,initial.rp,generation);
        const auto verified = factor.verify(pin);
        if (service == "gdm-password" && !std::holds_alternative<Verified>(verified.completion))
            pam_syslog(handle,LOG_DEBUG,"FIC GDM MFA v2 FIDO completion: reason=%d store=%d",
                       static_cast<int>(verified.reason),static_cast<int>(verified.storage));
        return finish(std::holds_alternative<Verified>(verified.completion) ? PAM_SUCCESS : PAM_AUTH_ERR);
    }
#ifdef FIC_MFA_V2_DM
    if (combined) {
        return finish(std::holds_alternative<Verified>(
            MfaOtp(store).verify(*record.snapshot,answer.data,pin).completion) ? PAM_SUCCESS : PAM_AUTH_ERR);
    }
#endif
    if (pam_prompt(handle,PAM_PROMPT_ECHO_OFF,&answer.data,"Verification code: ") != PAM_SUCCESS ||
        !answer.data) return PAM_CONV_ERR;
    return finish(std::holds_alternative<Verified>(
        MfaOtp(store).verify(*record.snapshot,answer.data,pin).completion) ? PAM_SUCCESS : PAM_AUTH_ERR);
}
}

extern "C" __attribute__((visibility("default")))
int pam_sm_authenticate(pam_handle_t* handle, int, int argc, const char** argv) {
    if (!handle) return PAM_SERVICE_ERR;
#ifdef FIC_MFA_V2_DM
    if (combinedArgument(argc,argv)) {
        try { return collectCombined(handle); } catch (...) { return PAM_AUTH_ERR; }
    }
#endif
    int result = PAM_AUTH_ERR;
    const char* phase = "route";
#ifdef FIC_MFA_V2_SSH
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
int pam_sm_setcred(pam_handle_t* handle, int flags, int argc, const char** argv) {
#ifdef FIC_MFA_V2_UNLOCK
    if (handle && argc == 0 && (flags & PAM_REINITIALIZE_CRED)) {
        try {
            auto* full = dmFull(handle);
            if (full && full->reauthentication && !full->opened) {
                full->opened = true;
                const char* user = item(handle,PAM_USER);
                Authority authority;
                const auto lease = authority.lease(false);
                if (lease && user && full->subject.name == user && trustedRoute(handle,full->service,false) &&
                    sameGdmSession(*full->reauthentication) && currentDmTrustAuthority(authority.read(),full->applied)) {
                    const bool written = recordFullUnlock({*full->reauthentication,full->applied.generation,full->full});
                    pam_syslog(handle,LOG_DEBUG,"FIC GDM MFA v2 trust refresh: %s",written ? "recorded" : "not recorded");
                }
            }
        } catch (...) {}
    }
#else
    (void)handle;
    (void)flags;
#endif
#ifdef FIC_MFA_V2_DM
    if (combinedArgument(argc,argv)) return PAM_SUCCESS;
#endif
#ifdef FIC_MFA_V2_SSH
    for (const char* name : {"ssh","ssh-primary","ssh-domain","ssh-primary-mixed"})
        if (sshArgument(argc,argv,name)) return PAM_SUCCESS;
#else
    (void)argv;
#endif
    return argc == 0 ? PAM_SUCCESS : PAM_SERVICE_ERR;
}

#ifdef FIC_MFA_V2_UNLOCK
extern "C" __attribute__((visibility("default")))
int pam_sm_open_session(pam_handle_t* handle, int, int argc, const char** argv) {
    if (!handle || !unlockSessionArgument(argc,argv)) return PAM_SERVICE_ERR;
    try {
        auto* full = dmFull(handle);
        if (!full || full->opened || full->reauthentication) return PAM_SUCCESS;
        full->opened = true;
        const char* user = item(handle,PAM_USER);
        if (!user || full->subject.name != user || !trustedRoute(handle,full->service,false))
            return PAM_SUCCESS;
        Authority authority;
        const auto lease = authority.lease(false);
        if (!lease) return PAM_SUCCESS;
        const auto state = authority.read();
        if (!currentDmTrustAuthority(state,full->applied)) return PAM_SUCCESS;
        auto source = makeSystemdUnlockSessionSource();
        const auto bound = resolveUnlockSessionBinding(*source,::getpid(),full->subject.uid,
                                                       UnlockSessionBindingScope::DirectOnly);
        if (bound.status == UnlockSessionBindingStatus::Bound) {
            full->session = bound.identity;
            const bool written = recordFullUnlock({*full->session,full->applied.generation,full->full});
            if (full->service == "gdm-password")
                pam_syslog(handle,LOG_DEBUG,"FIC GDM MFA v2 initial trust: %s",written ? "recorded" : "not recorded");
        } else if (full->service == "gdm-password") {
            pam_syslog(handle,LOG_DEBUG,"FIC GDM MFA v2 session binding: %s",bound.detail.c_str());
        }
    } catch (...) {}
    return PAM_SUCCESS;
}

extern "C" __attribute__((visibility("default")))
int pam_sm_close_session(pam_handle_t* handle, int, int argc, const char** argv) {
    if (!handle || !unlockSessionArgument(argc,argv)) return PAM_SERVICE_ERR;
    try {
        if (auto* full = dmFull(handle)) removeDmTrust(*full);
    } catch (...) {}
    return PAM_SUCCESS;
}
#endif
