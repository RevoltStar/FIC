#include "Authority.h"
#include "SystemLogin.h"
#include "UnlockGrace.h"
#include "LoginEligibility.h"
#ifdef FIC_MFA_V2_VNC
#include "ManagedVnc.h"
#include <sys/socket.h>
#endif
#include "modules/identity_access/pam/MfaFido.h"
#include "modules/identity_access/pam/MfaOtp.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"
#include "pam-modules/UnlockBridgeTransport.h"
#include "pam-modules/UnlockPamTransaction.h"
#include "pam-modules/UnlockTotp.h"

#include <fic/core/runtime/FicRuntimePaths.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <sys/file.h>
#include <syslog.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
namespace bridge = fic::identity::pam::unlock;
using bridge::BridgeControl;

struct Secret {
    std::string value;
    ~Secret() { ::explicit_bzero(value.data(),value.size()); }
};

struct Conversation {
    bridge::UnlockBridgeChannel& channel;
    std::size_t digits;
    bool single;
    bool answered = false;
    Secret code;
};

BridgeControl combinedPrompt(std::size_t digits) {
    if (digits == 7) return BridgeControl::PromptCombined7;
    if (digits == 8) return BridgeControl::PromptCombined8;
    return BridgeControl::PromptCombined;
}

int converse(int count, const pam_message** messages, pam_response** replies, void* data) {
    if (count != 1 || !messages || !messages[0] || !replies || !data) return PAM_CONV_ERR;
    *replies = nullptr;
    const auto style = messages[0]->msg_style;
    if (style != PAM_TEXT_INFO && style != PAM_ERROR_MSG && style != PAM_PROMPT_ECHO_OFF)
        return PAM_CONV_ERR;
    auto& conversation = *static_cast<Conversation*>(data);
    Secret answer;
    if (style == PAM_PROMPT_ECHO_OFF) {
        if (conversation.answered) return PAM_CONV_ERR;
        const auto digits = conversation.single ? conversation.digits : 0;
        if (!conversation.channel.control(digits ? combinedPrompt(digits) : BridgeControl::PromptPassword) ||
            !conversation.channel.read(answer.value,bridge::maxAnswerBytes) ||
            !bridge::validBridgeAnswer(answer.value) || answer.value.size() <= digits)
            return PAM_CONV_ERR;
        if (digits) {
            const auto offset = answer.value.size() - digits;
            conversation.code.value.assign(answer.value,offset,digits);
            ::explicit_bzero(answer.value.data() + offset,digits);
            answer.value.resize(offset);
        }
        conversation.answered = true;
    }
    auto* response = static_cast<pam_response*>(std::calloc(1,sizeof(pam_response)));
    if (!response) return PAM_BUF_ERR;
    if (style == PAM_PROMPT_ECHO_OFF) {
        response->resp = ::strdup(answer.value.c_str());
        if (!response->resp) {
            std::free(response);
            return PAM_BUF_ERR;
        }
    }
    *replies = response;
    return PAM_SUCCESS;
}

struct PrivateEnvelope {
    std::filesystem::path directory;
    std::string file;
    int descriptor = -1;

    bool write(uid_t uid, const std::string& service, const std::string& body) {
        const auto runtimeDir = fic::core::FicProductPaths::production().runtimeDir;
        std::string error;
        const int trusted = fic::core::openRootControlledDirectory(runtimeDir,error);
        if (trusted < 0) return false;
        const auto name = "mfa-v2-unlock-" + std::to_string(uid);
        const int made = ::mkdirat(trusted,name.c_str(),0700);
        const int saved = errno;
        directory = runtimeDir / name;
        if (made == 0 || saved == EEXIST)
            descriptor = ::openat(trusted,name.c_str(),O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(trusted);
        struct stat info{};
        if (descriptor < 0 || ::fstat(descriptor,&info) != 0 || info.st_uid != 0 ||
            info.st_gid != 0 || (info.st_mode & 07777) != 0700 ||
            ::flock(descriptor,LOCK_EX | LOCK_NB) != 0) return false;
        // A killed helper can leave the fixed private file behind. Reclaim it
        // under the same per-UID lock before starting another PAM handle.
        if (::unlinkat(descriptor,service.c_str(),0) != 0 && errno != ENOENT) return false;
        const int out = ::openat(descriptor,service.c_str(),O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,0600);
        if (out < 0) return false;
        file = service;
        std::string_view remaining(body);
        while (!remaining.empty()) {
            const auto sent = ::write(out,remaining.data(),remaining.size());
            if (sent < 0 && errno == EINTR) continue;
            if (sent <= 0) break;
            remaining.remove_prefix(static_cast<std::size_t>(sent));
        }
        const bool closed = ::close(out) == 0;
        return closed && remaining.empty();
    }
    ~PrivateEnvelope() {
        if (descriptor < 0) return;
        if (!file.empty()) ::unlinkat(descriptor,file.c_str(),0);
        ::close(descriptor);
    }
};

bool sameBinding(const UnlockSessionBinding& current, const UnlockSessionBinding& before) {
    return current.status == UnlockSessionBindingStatus::Bound &&
        current.usedOwnUidFallback == before.usedOwnUidFallback &&
        current.identity.uid == before.identity.uid &&
        current.identity.bootId == before.identity.bootId &&
        current.identity.sessionId == before.identity.sessionId &&
        current.identity.sessionIncarnation == before.identity.sessionIncarnation;
}

}

int runUnlockTransaction(bool managedVnc) {
    bridge::UnlockBridgeChannel channel(STDIN_FILENO,STDOUT_FILENO);
    ::alarm(180);
    const auto uid = ::getuid();
    auto name = bridge::callerName(uid);
    std::function<bool()> remoteBinding;
#ifdef FIC_MFA_V2_VNC
    if (managedVnc) {
        std::string user;
        ucred peer{};
        socklen_t size = sizeof(peer);
        if (!channel.read(user,32) || getsockopt(STDIN_FILENO,SOL_SOCKET,SO_PEERCRED,&peer,&size) != 0 ||
            size != sizeof(peer) || peer.uid != uid || peer.pid != ::getppid()) return 1;
        const auto initial = proveManagedVncPeer(peer.pid,uid,user);
        if (!initial) return 1;
        remoteBinding = [peer,uid,user,initial] {
            return peer.pid == ::getppid() && proveManagedVncPeer(peer.pid,uid,user) == initial;
        };
        name = std::move(user);
    }
#endif
    if (!channel.expect(BridgeControl::ModeQuery) || (managedVnc && !remoteBinding)) return 1;
    if (!name) return 1;
    auto sessions = managedVnc ? nullptr : makeSystemdUnlockSessionSource();
    const auto binding = [&] {
        return resolveUnlockSessionBinding(*sessions,::getpid(),uid,
                                         UnlockSessionBindingScope::OwnUidUnlockFallback);
    };
    const auto before = managedVnc ? UnlockSessionBinding{} : binding();
    if (!managedVnc && before.status != UnlockSessionBindingStatus::Bound) {
        syslog(LOG_NOTICE,"FIC MFA v2 unlock: session binding unavailable");
        return 1;
    }
    const auto unchanged = [&] { return managedVnc ? remoteBinding() : sameBinding(binding(),before); };
    admin::Authority authority;
    const auto initial = authority.read();
    if (!initial.appliedUnlock) return 1;
    MfaSubjectStore store(authority.paths,initial.profile);
    const auto subject = store.resolve(*name);
    const bool domain = !subject && !managedVnc;
    if ((!subject && managedVnc) || (subject && !managedVnc && subject->uid != uid)) return 1;
    if (subject && !localPasswordAccount(*subject)) return 1;
    const auto registration = subject ? store.read(*subject) : StoreRead{};
    if (!domain && (registration.status != StoreStatus::Ready || !registration.snapshot ||
        !std::holds_alternative<Confirmed>(registration.snapshot->record.data.state))) return 1;

    const auto grace = experimentalUnlockGraceStore();
    const auto& applied = *initial.appliedUnlock;
    const auto decision = managedVnc || domain ? UnlockAuthenticationDecision{} :
        decideUnlockAuthentication(unlockGraceFacts(grace,before.identity,applied));
    const bool passwordOnly = decision.mode == UnlockAuthenticationMode::PasswordOnly;
    const auto provisioning = initial.profile.provisioning();
    const bool device = !domain && capabilities(initial.profile).localDevice;
    if (device && managedVnc) return 1;
    const auto digits = std::visit([](const auto& parameters) -> std::size_t {
        using T = std::decay_t<decltype(parameters)>;
        if constexpr (std::is_same_v<T,TotpProvisioning> || std::is_same_v<T,HotpProvisioning>)
            return parameters.digits;
        return 0;
    },provisioning);
    if (!domain && !device && (digits < 6 || digits > 8)) return 1;

    std::shared_ptr<void> completionLease;
    const auto mode = passwordOnly ? BridgeControl::ModePassword :
        device ? BridgeControl::ModeDevice : BridgeControl::ModeFull;
    const bool sent = bridge::runUnlockBridgeServer(channel,mode,[&](bool single) {
            if (managedVnc && !single) return BridgeControl::ResultFail;
            const std::string service = managedVnc ? "tigervnc" : single ? "kde" : "xfce4-screensaver";
            PrivateEnvelope privateEnvelope;
            const PinVerification pin = [&]() -> std::shared_ptr<void> {
                auto lease = authority.lease(false);
                if (!lease || !unchanged()) return {};
                const auto current = authority.read();
                if (!current.appliedUnlock || current.generation != initial.generation ||
                    current.appliedUnlock->generation != applied.generation ||
                    current.appliedUnlock->revision != applied.revision ||
                    current.fingerprint != initial.fingerprint || current.appliedGraph != initial.appliedGraph ||
                    current.appliedSshGraph != initial.appliedSshGraph) return {};
                return lease;
            };
            {
                const auto lease = pin();
                if (!lease) return BridgeControl::ResultFail;
                const auto envelope =
                    admin::SystemLogin::unlockEnvelope(authority.root,initial.generation,service,domain);
                if (!envelope || !privateEnvelope.write(uid,service,*envelope)) return BridgeControl::ResultFail;
            }
            Conversation conversation{channel,passwordOnly || domain ? 0 : digits,single,false,{}};
            const pam_conv conv{converse,&conversation};
            const int result = bridge::authenticateUnlockEnvelope(
                privateEnvelope.directory,service,*name,subject ? subject->uid : uid,conv,[&](pam_handle_t* handle) {
                    const void* actual = nullptr;
                    if (!conversation.answered || pam_get_item(handle,PAM_USER,&actual) != PAM_SUCCESS ||
                        !actual || *name != static_cast<const char*>(actual) || !pin()) return false;
                    if (managedVnc && (pam_acct_mgmt(handle,0) != PAM_SUCCESS ||
                        pam_get_item(handle,PAM_USER,&actual) != PAM_SUCCESS || !actual ||
                        *name != static_cast<const char*>(actual))) return false;
                    if (domain) {
                        completionLease = pin();
                        // The private domain stack also requires pam_localuser
                        // to reject the name before calling pam_sss.
                        return completionLease && !store.resolve(*name);
                    }
                    if (passwordOnly) {
                        completionLease = pin();
                        return completionLease &&
                            recheckUnlockGrace(decision,unlockGraceFacts(grace,before.identity,applied)).applicable;
                    }
                    bool verified;
                    if (device) {
                        std::atomic_uint64_t generation{initial.generation};
                        MfaFido factor(store,*subject,initial.rp,generation);
                        verified = std::holds_alternative<Verified>(factor.verify(pin).completion);
                    } else {
                        if (!single && (!channel.control(BridgeControl::PromptOtp) ||
                            !channel.read(conversation.code.value,bridge::maxAnswerBytes))) return false;
                        if (conversation.code.value.size() != digits) return false;
                        verified = std::holds_alternative<Verified>(
                            MfaOtp(store).verify(*registration.snapshot,conversation.code.value,pin).completion);
                    }
                    return verified && bool(completionLease = pin());
                });
            bool accepted = result == PAM_SUCCESS && completionLease && unchanged();
            if (accepted && passwordOnly)
                accepted = recheckUnlockGrace(decision,unlockGraceFacts(grace,before.identity,applied)).applicable;
            if (accepted && !passwordOnly && !managedVnc && !domain) {
                std::string error;
                const auto now = boottimeNanoseconds(error);
                if (now) recordFullUnlock({before.identity,applied.generation,*now});
            }
            syslog(accepted ? LOG_INFO : LOG_NOTICE,
                   "FIC MFA v2 unlock %s: %s%s",service.c_str(),
                   accepted ? "verified" : "denied",domain ? " DOMAIN" : passwordOnly ? " PASSWORD" : " FULL");
            if (accepted && domain) return BridgeControl::ResultDomain;
            return accepted ? BridgeControl::ResultOk : BridgeControl::ResultFail;
        });
    return sent ? 0 : 1;
}
} // namespace fic::identity::pam::mfa_v2
