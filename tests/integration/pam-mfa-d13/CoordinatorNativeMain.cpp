// Dedicated authorized VM harness, never installed or exposed by the product.
// Calls the real coordinator/configuration authority and production journal.
#include "daemon/DaemonInstanceLock.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/net/ssh/SshMfaPolicy.h"
#include "platform/PlatformProfile.h"
#include "rollback/DaemonMutationJournal.h"
#include <fic/core/config/ModuleConfigFileHandler.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <nlohmann/json.hpp>
#include <fstream>
#include <iostream>
#include <sys/utsname.h>
#include <unistd.h>
namespace {
void require(bool ok,const std::string& message){if(!ok)throw std::runtime_error(message);}
}
int main(int argc,char** argv) {
    try {
        struct utsname host{};
        require(::geteuid()==0&&::uname(&host)==0&&std::string(host.nodename)=="debian13m2"&&
                std::filesystem::exists("/root/fic-g2e-baseline/baseline.json"),
                "requires the authorized disposable VM and captured G2-E baseline");
        require(argc==2,"enable|apply|disable");
        const std::string command=argv[1];
        require(command=="enable"||command=="apply"||command=="disable","unknown command");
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
        const auto result=command=="disable"?
            fic::identity::pam::disableMfa(profile,resolver,*journal):
            fic::identity::pam::applyMfa(profile,resolver,*journal);
        nlohmann::json output={{"ok",result.ok},{"saved",result.saved},
                              {"applied",result.applied},{"detail",result.detail}};
        const auto state=fic::identity::pam::MfaActivationStore(
            fic::identity::pam::MfaActivationPaths::production()).read();
        if(state.state)output["activation"]={{"generation",state.state->generation},
                                            {"revision",state.state->revision},
                                            {"grace",state.state->graceMinutes}};
        std::cout<<output.dump(2)<<'\n';
        return result.ok?0:1;
    } catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
