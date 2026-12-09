#include "modules/identity_access/pam/PamRootDmLifecycle.h"
#include <stdexcept>
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x))                                                                                  \
            throw std::runtime_error("root lifecycle check failed: " #x);                          \
    } while (false)
#include <iostream>
using namespace fic::identity::pam;
unlock::UnlockBridgeModeResult context(bool bound = false, bool password = false) {
    unlock::UnlockBridgeModeResult r;
    auto &t = r.transaction;
    t.authenticationGraphProven = t.mfaApplied = true;
    t.callerUid = 1000;
    t.transactionServices = {"sddm", "lightdm", "gdm-password"};
    t.bindingScope = UnlockSessionBindingScope::DirectOnly;
    t.sessionBound = bound;
    t.bindingStatus =
        bound ? UnlockSessionBindingStatus::Bound : UnlockSessionBindingStatus::Unbound;
    r.mode = t.decision.mode =
        password ? UnlockAuthenticationMode::PasswordOnly : UnlockAuthenticationMode::FullMfa;
    return r;
}
int main() {
    std::string e;
    for (const auto *name : {"sddm", "lightdm", "gdm-password"}) {
        RootDmHandleState s;
        CHECK(s.begin(name, 1000, context(), e));
        CHECK(!s.consumeInitial()); // session before aggregate cannot resurrect
        CHECK(!s.markOtpStage());
        CHECK(!s.authTail(23));
        CHECK(s.credentials(RootDmCredentialStep::Establish) == RootDmCredentialAction::None);
        CHECK(!s.consumeInitial());
        RootDmHandleState good;
        CHECK(good.begin(name, 1000, context(), e));
        CHECK(good.markOtpStage());
        CHECK(!good.markOtpStage());
        CHECK(good.authTail(12));
        CHECK(!good.authTail(13));
        CHECK(good.credentials(RootDmCredentialStep::Other) == RootDmCredentialAction::None);
        CHECK(good.credentials(RootDmCredentialStep::Establish) ==
              RootDmCredentialAction::InitialEligible);
        CHECK(good.consumeInitial());
        CHECK(!good.consumeInitial());
        CHECK(good.begin(name, 1000, context(), e));
        CHECK(good.operation == RootDmOperation::FullWithoutTrust);
        CHECK(!good.otpReceipt);
    }
    RootDmHandleState domain;
    CHECK(domain.begin("gdm-password", 1000, context(true), e));
    CHECK(domain.markDomainAuthentication());
    CHECK(!domain.markOtpStage());
    CHECK(domain.authTail(12));
    CHECK(!domain.otpReceipt && domain.fullTimestamp == 0);
    CHECK(domain.credentials(RootDmCredentialStep::Reinitialize) ==
          RootDmCredentialAction::None);
    CHECK(domain.begin("gdm-password", 1000, context(true), e));
    CHECK(domain.markOtpStage());
    CHECK(!domain.markDomainAuthentication());
    RootDmHandleState noCache;
    CHECK(noCache.begin("gdm-password",1000,context(),e));
    CHECK(noCache.markOtpStage());CHECK(noCache.authTail(0));
    CHECK(noCache.credentials(RootDmCredentialStep::Establish)==RootDmCredentialAction::InitialEligible);
    CHECK(noCache.consumeInitial()); // lifecycle ownership survives optional no-trust
    CHECK(noCache.fullTimestamp==0); // publication remains prohibited
    RootDmHandleState retry;
    CHECK(retry.begin("lightdm", 1000, context(), e));
    CHECK(retry.markOtpStage());
    CHECK(retry.authTail(42)); // pam_authenticate aggregate failure => no setcred
    CHECK(retry.begin("lightdm", 1000, context(), e));
    CHECK(!retry.otpReceipt);
    CHECK(retry.credentials(RootDmCredentialStep::Establish) == RootDmCredentialAction::None);
    CHECK(!retry.consumeInitial());
    RootDmHandleState reauth;
    CHECK(reauth.begin("gdm-password", 1000, context(true, true), e));
    CHECK(reauth.operation == RootDmOperation::Reauthentication);
    CHECK(!reauth.markOtpStage());
    CHECK(reauth.authTail(100));
    CHECK(reauth.credentials(RootDmCredentialStep::Reinitialize) == RootDmCredentialAction::None);
    CHECK(!reauth.consumeInitial());
    CHECK(!reauth.ownedSession);
    CHECK(reauth.begin("gdm-password", 1000, context(true), e));
    CHECK(reauth.markOtpStage());
    CHECK(reauth.authTail(200));
    CHECK(reauth.credentials(RootDmCredentialStep::Reinitialize) ==
          RootDmCredentialAction::Refresh);
    CHECK(reauth.credentials(RootDmCredentialStep::Reinitialize) == RootDmCredentialAction::None);
    RootDmHandleState invalid;
    auto fallback = context();
    fallback.transaction.bindingScope = UnlockSessionBindingScope::OwnUidUnlockFallback;
    CHECK(!invalid.begin("sddm", 1000, std::move(fallback), e));
    auto unknownGraph=context();unknownGraph.transaction.authenticationGraphProven=false;
    CHECK(!invalid.begin("gdm-password",1000,std::move(unknownGraph),e));
    CHECK(!invalid.begin("invented", 1000, context(), e));
    CHECK(!invalid.begin("sddm", 0, context(), e));
    CHECK(!invalid.begin("sddm", 1001, context(), e)); // canonical subject mismatch
    CHECK(invalid.begin("lightdm",1000,context(),e));
    CHECK(!invalid.authTail(12)); // no actual OTP-stage receipt
    CHECK(invalid.credentials(RootDmCredentialStep::Establish)==RootDmCredentialAction::None);
    CHECK(!invalid.consumeInitial());
    CHECK(invalid.begin("sddm", 1000, context(true, true), e));
    CHECK(invalid.mode.mode == UnlockAuthenticationMode::FullMfa);
    std::cout << "root DM same-handle lifecycle contracts PASS\n";
}
