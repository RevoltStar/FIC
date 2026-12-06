// Dedicated authorized VM harness, never installed or exposed by the product.
// Calls the real coordinator/configuration authority and production journal.
#include "daemon/DaemonInstanceLock.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/net/ssh/SshMfaPolicy.h"
#include "platform/PlatformProfile.h"
#include "rollback/DaemonMutationJournal.h"
#include <fic/core/config/ModuleConfigFileHandler.h>
#include <fic/core/config/ConfigAuthority.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <nlohmann/json.hpp>
#include <fstream>
#include <iostream>
#include <memory>
#include <locale>
#include <clocale>
#include <sys/utsname.h>
#include <unistd.h>
namespace {
void require(bool ok,const std::string& message){if(!ok)throw std::runtime_error(message);}
}
int main(int argc,char** argv) {
    try {
        struct utsname host{};
        require(::geteuid()==0&&::uname(&host)==0&&std::string(host.nodename)=="debian13m2"&&
                (std::filesystem::exists("/root/fic-g2e-baseline/baseline.json") ||
                 std::filesystem::exists("/root/fic-g3-baseline/baseline.json")),
                "requires the authorized disposable VM and captured native baseline");
        require(argc==2 || argc==3,"enable|apply|apply-grace|apply-busy|disable|capture|configure-grace VALUE|save-grace VALUE");
        const std::string command=argv[1];
        const bool configure=command=="configure-grace" || command=="save-grace";
        require(configure ? argc==3 : argc==2,"invalid arguments");
        require(configure || command=="enable" || command=="apply" || command=="apply-grace" || command=="apply-busy" ||
                command=="disable" || command=="capture","unknown command");
        // Match the real daemon environment, including locale-sensitive proofs.
        try { std::locale::global(std::locale("ru_RU.UTF-8")); }
        catch(const std::exception&) { std::setlocale(LC_ALL, ""); }
        std::string error;
        require(fic::core::FicRuntimePaths::initializeProduction(error),error);
        fic::daemon::DaemonInstanceLock guard;
        require(guard.tryAcquire(fic::core::FicRuntimePaths::get().runtimeDir,error),error);
        const auto profile=fic::platform::makeBuildPlatformProfile();
        require(profile.id=="debian-13","Debian13 only");
        const fic::platform::PlatformExecutableResolver resolver(profile.executables);
        auto* journal=fic::rollback::DaemonMutationJournal::instance().tryGet(error);
        require(journal!=nullptr,error);
        if(command=="enable") {
            const auto before=fic::ssh::captureMfaConfiguration();
            FileHandlerOptions options;options.writeOptions.expectedTargetState=before.identity;
            options.writeOptions.rejectSymlink=true;options.writeOptions.createIfMissing=false;
            ModuleConfigFileHandler configuration("IDENTITY_ACCESS",options);
            require(configuration.loadConfig()&&configuration.enablePolicy("mfa_required")&&
                    configuration.saveConfig(),"authoritative ENABLE save failed");
        }
        bool saved=false;
        if(configure) {
            // Deliberately allow an invalid desired value for fail-closed tests.
            // Save with the existing authority/CAS; never write applied state.
            fic::core::ConfigAuthorityIdentity authority;
            const auto directory=fic::core::FicRuntimePaths::get().configDir;
            require(fic::core::productionConfigAuthority(authority,error) &&
                    fic::core::proveConfigDirectory(directory,authority,error),error);
            const auto before=fic::core::readSecureFileBounded(directory/"IDENTITY_ACCESS.conf",
                fic::core::configAuthorityExpectation(authority),fic::core::MAX_WORKING_CONFIG_BYTES);
            require(before.status==fic::core::SecureStateReadStatus::Proven,before.detail);
            FileHandlerOptions options;options.writeOptions.expectedTargetState=before.targetState;
            options.writeOptions.rejectSymlink=true;options.writeOptions.createIfMissing=false;
            ModuleConfigFileHandler configuration("IDENTITY_ACCESS",options);
            require(configuration.loadConfig() &&
                    configuration.setPolicyValue("mfa_unlock_grace_period",argv[2]) &&
                    configuration.saveConfig(),"authoritative Grace save failed");
            saved=true;
        }
        // A test-only held completion lease exercises the real System publisher
        // refusal; no hook bypasses verification or changes the applied record.
        std::unique_ptr<fic::identity::pam::MfaActivationContextLease> busy;
        if(command=="apply-busy") {
            busy=std::make_unique<fic::identity::pam::MfaActivationContextLease>(
                fic::identity::pam::MfaActivationPaths::production(),false,error);
            require(busy->held(),error);
        }
        fic::identity::pam::MfaLifecycleResult result;
        std::optional<fic::ssh::MfaConfiguration> captured;
        try {
            const auto desired=fic::ssh::captureMfaConfiguration();
            captured=desired;
            if(command=="capture" || command=="save-grace") {
                result.ok=true;result.detail="validated desired value; no apply requested while MFA disabled";
            } else if(configure || command=="apply-grace" || command=="apply-busy") {
                result=fic::identity::pam::applyMfaUnlockGracePeriod(profile,*journal);
            } else result=command=="disable"?
                fic::identity::pam::disableMfa(profile,resolver,*journal):
                fic::identity::pam::applyMfa(profile,resolver,*journal);
        } catch(const std::exception& e) {result.detail=e.what();}
        result.saved=result.saved || saved;
        nlohmann::json output={{"ok",result.ok},{"saved",result.saved},
                              {"applied",result.applied},{"detail",result.detail}};
        if(captured) output["desired"]={{"enabled",captured->enabled},
                                       {"grace",captured->unlockGraceMinutes ? nlohmann::json(*captured->unlockGraceMinutes) : nlohmann::json(nullptr)}};
        const auto state=fic::identity::pam::MfaActivationStore(
            fic::identity::pam::MfaActivationPaths::production()).read();
        if(state.state)output["activation"]={{"generation",state.state->generation},
                                            {"revision",state.state->revision},
                                            {"grace",state.state->graceMinutes}};
        std::cout<<output.dump(2)<<'\n';
        return result.ok?0:1;
    } catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
