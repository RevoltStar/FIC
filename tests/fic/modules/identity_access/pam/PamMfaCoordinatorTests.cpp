#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include <iostream>
#include <stdexcept>
#include <vector>
#include <future>
#include "modules/identity_access/pam/PamProviderManagedLock.h"
using namespace fic::identity::pam;
namespace {
void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
struct Fixture {
    MfaLifecycleOperations operations;
    std::vector<std::string> calls;
    std::string fail;
    bool enabled=true, ssh=false, pam=false, sshOwner=false, pamOwner=false, awaiting=false;
    unsigned sshPublications=0, pamPublications=0;
    Fixture() {
        operations.checkAuthority=[](auto&) { return true; };
        operations.ensureSsh=[&](auto& e) { return step("ssh",e,[&] {if(!ssh){++sshPublications;ssh=sshOwner=true;}}); };
        operations.ensurePam=[&](auto& e) { return step("pam",e,[&] {if(!pam){++pamPublications;pam=pamOwner=true;}}); };
        operations.verifySsh=[&](auto& e) { return step("proof-ssh",e,[]{}); };
        operations.verifyPam=[&](auto& e) { return step("proof-pam",e,[]{}); };
        operations.prepareRelease=[&](auto& e) { return step("prepare",e,[]{}); };
        operations.saveDisable=[&](auto& e) { return step("save",e,[&]{enabled=false;}); };
        operations.releaseSsh=[&](auto& e) { return step("release-ssh",e,[&]{require(!enabled,"release before DISABLE");ssh=false;awaiting=sshOwner;}); };
        operations.acknowledgeSsh=[&](auto& e) { return step("ack",e,[&]{require(!enabled&&!ssh,"premature ACK");awaiting=sshOwner=false;}); };
        operations.releasePam=[&](auto& e) { return step("release-pam",e,[&]{require(!ssh&&!awaiting,"PAM released before SSH proof/ACK");pam=pamOwner=false;}); };
    }
    template<class F> bool step(const char* name,std::string& error,F effect) {
        calls.push_back(name); if(fail==name){error="injected";return false;} effect();return true;
    }
};
}
int main() { try {
    const std::string base = "dpkg\tinstalled\n";
    require(!sshRequired(base, false, false), "clean system without sshd");
    require(sshRequired(base+"openssh-server\tinstalled\n", false, false), "installed but broken SSH must be checked");
    const auto removed = base + "openssh-server\tconfig-files\n";
    require(!sshRequired(removed, false, false, true), "regular remove must allow retained configuration");
    require(sshRequired(base+"openssh-server\tinstalled\n",false,false,true),"stopped server skipped");
    for (int i=0; i<3; ++i) {
        bool refused=false;
        try { sshRequired(i ? removed : base, i==1, i==2, true); }
        catch (const std::runtime_error&) { refused=true; }
        require(refused,"configuration without provenance or active ownership accepted");
    }
    for (int i=0; i<5; ++i) {
        bool rejected = false;
        try {
            sshRequired(i==0 ? "" : i==1 ? base+"openssh-server\tunpacked\n" :
                        i==2 ? base+"invalid" : base, i==3, i==4);
        } catch (const std::runtime_error&) { rejected=true; }
        require(rejected,"unproven SSH absence accepted");
    }
    {
        std::string error; PamProviderManagedLock::Handle outer, nested;
        require(PamProviderManagedLock::acquire(outer,error),"outer PAM lock");
        require(PamProviderManagedLock::tryAcquire(nested,error),"same-thread nested PAM lock deadlock");
        require(!std::async(std::launch::async, [] {
            PamProviderManagedLock::Handle other;std::string detail;
            return PamProviderManagedLock::tryAcquire(other,detail);
        }).get(),"another thread entered a coordinated PAM transaction");
    }
    for(int state=0;state<4;++state) {
        Fixture f; f.ssh=f.sshOwner=state&1;f.pam=f.pamOwner=state&2;
        const auto result=runMfaEnable(f.operations);
        require(result.ok&&result.applied,"enable/reapply failed");
        require(f.calls==std::vector<std::string>{"ssh","pam","proof-pam","proof-ssh"},"enable order/stale final closure");
        require(f.sshPublications==unsigned(!(state&1))&&f.pamPublications==unsigned(!(state&2)),"republished already active backend");
    }
    for(const auto* fault:{"ssh","pam","proof-ssh","proof-pam"}) {
        Fixture f;f.fail=fault;const auto result=runMfaEnable(f.operations);
        require(!result.ok&&!result.applied,"partial enable reported success");
        if(f.fail=="ssh")require(!f.pam&&!f.sshOwner,"PAM ran after SSH failure");
        else require(f.ssh&&f.sshOwner,"cross-backend compensation weakened SSH");
        f.fail.clear();require(runMfaEnable(f.operations).ok,"partial enable cannot continue");
        require(f.sshPublications==1&&f.pamPublications==1,"retry duplicated backend publication");
    }
    for(const auto* fault:{"prepare","save","release-ssh","ack","release-pam",""}) {
        Fixture f;f.ssh=f.pam=f.sshOwner=f.pamOwner=true;f.fail=fault;
        const auto result=runMfaDisable(f.operations);
        require(result.ok==f.fail.empty(),"wrong disable result");
        if(f.fail=="prepare"||f.fail=="save")require(!result.saved&&f.ssh&&f.pam,"save failure physically released backend");
        else require(result.saved&&!f.enabled,"disable was not durable before physical release");
        if(f.fail=="release-ssh")require(f.pam&&f.pamOwner&&f.sshOwner,"SSH failure released PAM/lost ownership");
        if(f.fail=="ack")require(!f.ssh&&f.awaiting&&f.sshOwner&&f.pamOwner,"failed ACK lost release provenance");
        if(f.fail=="release-pam")require(!f.ssh&&!f.sshOwner&&f.pamOwner,"PAM failure restored SSH or lost ownership");
        f.fail.clear();require(runMfaDisable(f.operations).ok,"partial disable cannot continue");
        require(!f.sshOwner&&!f.pamOwner&&!f.awaiting,"completed disable retained owners");
        require(runMfaDisable(f.operations).ok,"repeated DISABLE does not prove absence");
    }
    Fixture addedSsh;
    addedSsh.operations.existingSystemOwner=true;
    addedSsh.pam=addedSsh.pamOwner=true;
    addedSsh.fail="ssh";
    const auto partial=runMfaEnable(addedSsh.operations);
    require(!partial.ok && !partial.applied && addedSsh.pamOwner &&
            partial.detail.find("Partial application")!=std::string::npos,"SSH installation masked partial apply");
    addedSsh.fail.clear();
    require(runMfaEnable(addedSsh.operations).ok && addedSsh.pamPublications==0,"SSH retry republished System");
    Fixture absent;
    absent.operations.sshPresent=false;
    absent.operations.ensureSsh=absent.operations.verifySsh=[](auto&){return true;};
    absent.fail="pam";
    auto failed=runMfaEnable(absent.operations);
    require(!failed.ok && failed.detail.find("retained")==std::string::npos,"absent SSH was claimed");
    absent.fail.clear();
    require(runMfaEnable(absent.operations).ok && absent.pam && !absent.ssh,"system-only enable failed");
    Fixture drift;unsigned checks=0;
    drift.operations.checkAuthority=[&](auto& e){if(++checks==5){e="common-auth/config generation changed";return false;}return true;};
    require(!runMfaEnable(drift.operations).ok,"authority/input drift accepted");
    std::cout<<"PASS: enable/reapply, fresh final proof, partial ownership, durable disable, ACK/retry and authority drift\n";
} catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;} }
