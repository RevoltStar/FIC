#include "modules/net/ssh/policies/NET_ssh_port.h"
#include "modules/net/ssh/policies/NET_ssh_root_login.h"
#include "modules/net/ssh/policies/NET_ssh_use_pam.h"
#include "modules/net/ssh/policies/NET_ssh_pubkey_auth.h"
#include "modules/net/ssh/policies/NET_ssh_max_auth_tries.h"
#include "rollback/DaemonMutationJournal.h"
#include "rollback/RollbackExecutor.h"
#include "policy/registry/PolicyRegistry.h"
#include "daemon/PolicyDisableFlow.h"
#include "modules/net/ssh/SshConfigTransaction.h"
#include "modules/net/ssh/SshResourceLock.h"
#include "modules/identity_access/pam/PamMfaTopology.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "modules/net/ssh/SshMfaPolicy.h"
#include "daemon/DaemonInstanceLock.h"
#include <fic/core/config/ModuleConfigFileHandler.h>
#include <fic/core/logging/Logger.h>
#include "service/ssh/SshVerifiedActivationTestAccess.h"
#include "service/ssh/SshListenerProof.h"
// Test-only real OpenSSH adapter. Never installed or linked into FIC.
#include "service/VerifiedConfigServiceActivator.h"
#include "service/VerifiedConfigServiceActivatorTestAccess.h"
#include "service/VerifiedConfigSystemd.h"
#include "service/VerifiedConfigLaunchContract.h"
#include "modules/net/ssh/SshConfigAudit.h"
#include "platform/PlatformExecutableResolver.h"

#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/integrity/CommandHashStore.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/process/ProcessExecutor.h>
#include <nlohmann/json.hpp>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <signal.h>
#include <poll.h>
#include <sched.h>
#include <unistd.h>
#include <fstream>
#include <iostream>
#include <locale>
namespace fs = std::filesystem;
namespace d = fic::service::detail;
using namespace fic::service;
using J = nlohmann::json;
const std::string work = "/run/fic-openssh-work";
std::string text(const std::string& p) { std::ifstream f(p); return {std::istreambuf_iterator<char>(f), {}}; }
void check(bool b, const std::string& e) { if (!b) throw std::runtime_error(e); }
void write(const std::string& p, const std::string& s) { std::ofstream f(p); f << s; check(bool(f), "fixture write failed"); }
void guard() {
    const char* host = ::getenv("FIC_OPENSSH_HOST_MNT");
    const char* token = ::getenv("FIC_OPENSSH_DISPOSABLE");
    const char* hostRoot = ::getenv("FIC_OPENSSH_HOST_ROOT"); struct stat root{};
    check(::stat("/", &root) == 0 && hostRoot &&
          std::to_string(root.st_dev) + ":" + std::to_string(root.st_ino) != hostRoot,
          "refuse caller's root filesystem");
    check(::geteuid() == 0 && token && host &&
          fs::exists("/.dockerenv") && fs::exists(work + "/runner-marker") &&
          text(work + "/runner-marker") == token &&
          text("/proc/1/comm") == "systemd\n" && d::namespaceIdentity(1) == d::namespaceIdentity(::getpid()) &&
          d::namespaceIdentity(1) != host, "refuse non-disposable environment");
    unsigned interfaces = 0;
    for (const auto& e : fs::directory_iterator("/sys/class/net")) { check(e.path().filename() == "lo", "network must be loopback only"); ++interfaces; }
    check(interfaces == 1, "loopback network absent");
}
void ctl(const std::vector<std::string>& args) {
    ProcessOptions o; o.timeout = std::chrono::seconds(10); o.clearEnvironment = true;
    check(ProcessExecutor::execute("/usr/bin/systemctl", args, o).success(), "fixture systemctl failed");
}
std::vector<d::MountRecord> leftovers() {
    std::vector<d::MountRecord> out;
    for (const auto& m : d::readMountInfo()) if (m.source.rfind("fic-vcsa.", 0) == 0) out.push_back(m);
    return out;
}
template<class T> struct ModulePolicy : T {
    ModulePolicy(const fic::platform::SshPlatformConfig& config,
                 const fic::platform::PlatformExecutableResolver& resolver,
                 std::function<void()> beforeWrite) : T(config,resolver) {
        this->beforeWriteHook_=std::move(beforeWrite);
    }
};
int main(int argc, char** argv) {
    J output;
    bool guarded = false;
    try {
        guard(); guarded = true; check(argc >= 3, "action and request required");
        std::string error;
        const std::string action = argv[1];
        const bool unified = action.rfind("unified-mfa-",0)==0;
        auto paths = fic::core::FicProductPaths::production();
        if (!unified) {
            paths.configDir = work + "/config"; paths.logDir = work + "/logs";
            paths.dataDir = work + "/state"; paths.commandHashFile = work + "/hashes";
            paths.runtimeDir = "/run/fic"; paths.lockDebugLogFile = work + "/logs/locks";
        }
        fic::daemon::DaemonInstanceLock daemonLock;
        if (unified) check(daemonLock.tryAcquire(paths.runtimeDir,error),error);
        fs::create_directories(paths.configDir); fs::create_directories(paths.logDir); fs::create_directories(paths.dataDir);
        check(fic::core::FicRuntimePaths::initialize(paths, error), error);
        auto profile = fic::platform::makeBuildPlatformProfile();
        fic::platform::PlatformExecutableResolver resolver(profile.executables); fs::path systemctl;
        check(resolver.resolve(fic::platform::ExecutableId::Systemctl, systemctl, error), error);
        // Explicit fixture provisioning, only after guard. Never production enrollment.
        check(CommandHashStore::saveHash(systemctl, error), error);
        fs::path sshd; check(resolver.resolve(fic::platform::ExecutableId::Sshd, sshd, error), error);
        check(CommandHashStore::saveHash(sshd, error), error);
        const bool ubuntu=profile.id=="ubuntu-24.04"||profile.id=="ubuntu-26.04";
        const bool alt=profile.id=="alt-p11";
        const auto mainPath=profile.ssh.configPath.string(),basePath=profile.ssh.includeBasePath.string(),includeDirectory=profile.ssh.verifiedIncludeDirectory.string(),envPath=profile.ssh.optionFile.string();
        const auto serviceUnit=profile.ssh.serviceUnits.at(0);
        const auto activationProfile=ubuntu?d::ActivationProfile::UbuntuSshSocket:alt?d::ActivationProfile::AltSshSimple:d::ActivationProfile::ActiveNotifyService;
        if(alt) {fs::path keygen;check(resolver.resolve(fic::platform::ExecutableId::SshKeygen,keygen,error),error);check(CommandHashStore::saveHash(keygen,error),error);}
        if(ubuntu) {fs::path generator;check(resolver.resolve(fic::platform::ExecutableId::SshSocketGenerator,generator,error),error);check(CommandHashStore::saveHash(generator,error),error);}
        const auto input = J::parse(text(argv[2]));
        if(alt&&input.value("untrusted_keygen",false))check(CommandHashStore::updateHashes({}, {"/usr/bin/ssh-keygen"},error),error);
        if (input.value("untrusted_sshd", false)) check(CommandHashStore::updateHashes({}, {sshd.string()}, error), error);
        ActivationRequest r; r.unit = serviceUnit;
        r.timeout = std::chrono::milliseconds(input.value("timeout_ms", 10000));
        for (const auto& p : input.at("paths")) {
            ControlledPath c; c.path = p.at("path").get<std::string>();
            c.kind = p.value("directory", false) ? ControlledPathKind::Directory : ControlledPathKind::File;
            c.sha256 = p.value("sha256", "");
            if (p.contains("manifest")) c.manifest = p.at("manifest").get<FileManifest>();
            if (p.contains("directories")) c.directories = p.at("directories").get<std::set<std::string>>();
            r.paths.push_back(c);
        }
        if (unified) {
            fs::path pamUpdate;
            check(resolver.resolve(fic::platform::ExecutableId::PamAuthUpdate,pamUpdate,error),error);
            check(CommandHashStore::saveHash(pamUpdate,error),error);
            auto* journal=fic::rollback::DaemonMutationJournal::instance().tryGet(error);
            check(journal,error);
            if(action=="unified-mfa-enable") {
                const auto before=fic::ssh::captureMfaConfiguration();
                FileHandlerOptions options;options.writeOptions.expectedTargetState=before.identity;
                options.writeOptions.rejectSymlink=true;options.writeOptions.createIfMissing=false;
                ModuleConfigFileHandler config("IDENTITY_ACCESS",options);
                check(config.loadConfig()&&config.enablePolicy("mfa_required")&&config.saveConfig(),"fixture ENABLE save failed");
            }
            const auto injected = input.value("fault", "");
            fic::identity::pam::setMfaCoordinatorStepHookForTests([&](const char* step,std::string& detail) {
                if(injected!=step)return true;
                detail="native injected "+injected;return false;
            });
            const auto outcome=action=="unified-mfa-disable"
                ? fic::identity::pam::disableMfa(profile,resolver,*journal)
                : fic::identity::pam::applyMfa(profile,resolver,*journal);
            output={{"success",outcome.ok},{"saved",outcome.saved},{"applied",outcome.applied},{"detail",outcome.detail}};
            output["owners"]=J::array();
            for(const auto& record:journal->records()) {
                if(record.policy==PolicyRef{"NET","SshEdit",fic::rollback::sshMfaPolicy} ||
                   record.policy==PolicyRef{"IDENTITY_ACCESS","PAM","mfa_required"})
                    output["owners"].push_back({{"id",record.id},{"policy",formatPolicyRef(record.policy)},
                                               {"active",record.isActive()},
                                               {"status",fic::rollback::mutationStatusToString(record.status)},
                                               {"ssh_phase",std::holds_alternative<fic::rollback::UndoReleaseSshMfa>(record.undo.payload)
                                                   ? static_cast<int>(std::get<fic::rollback::UndoReleaseSshMfa>(record.undo.payload).phase) : -1}});
            }
        } else if (action == "mfa-reference") {
            namespace ssh = fic::service::ssh;
            ssh::SshMfaReference mfa{{input.value("sssd", false),
                fic::platform::PamFaillockStrategy::PreauthRequired}, {}};
            const auto sha = input.at("main_after").get<std::string>();
            try {
                if (input.value("discover_pam", false)) {
                    mfa = ssh::SshVerifiedActivationAdapter::captureMfaPamSources(mfa.requirement);
                } else {
                    for (const auto& path : r.paths)
                        if (path.path.string().rfind("/etc/ssh/", 0) != 0 && path.path != "/etc/default/ssh")
                            mfa.pamInputs.push_back(path);
                }
                const auto port = ssh::SshVerifiedActivationAdapter::capturePortSources(sha, {}, &mfa);
                ssh::SshVerifiedActivationAdapter::validatePortPlan(
                    port, {}, {}, ssh::SshActivationIntent::ConfigurationRelease);
                SshConfigFileHandler candidate(mainPath);
                bool changed = false;
                check(candidate.loadConfig(), "Port candidate source unavailable");
                check(upsertSshManagedPolicyBlock(candidate.lines(), "ssh_port", "Port 2222",
                                                  changed, error) && changed, error);
                ssh::SshVerifiedActivationAdapter::validatePortPlan(
                    port, {{mainPath, candidate.pendingContent()}}, {{"ssh_port", "2222"}},
                    ssh::SshActivationIntent::SelectedPolicies);
                const auto selected = ssh::SshVerifiedActivationAdapter::captureReference(
                    {{"ssh_use_pam", "yes"}}, sha, ssh::SshActivationIntent::SelectedPolicies, &mfa);
                output["success"] = selected.mfa.has_value() && port.reference.mfa == selected.mfa;
            } catch (const std::exception& failure) {
                output["success"] = false;
                output["diagnostic"] = failure.what();
            }
        } else if (action == "mfa-plan" || action == "mfa-cas") {
            const std::lock_guard<std::mutex> lock(sshResourceMutex());
            SshConfigFileHandler handler(mainPath);
            check(profile.id == "debian-13" && handler.loadConfig() && handler.loadSnapshot(),
                  "Debian 13 SSH snapshot unavailable");
            const auto& before = *handler.loadSnapshot();
            check(fic::core::ContentDigest::sha256Hex(before.content) == input.at("main_before"),
                  "MFA plan input drifted");
            const bool enable = input.value("enable", true);
            const bool previouslyOwned = input.value("previously_owned", false);
            check(planSshMfaManagedBlock(handler.lines(), previouslyOwned, enable, error), error);
            const auto planned = handler.pendingContent();
            namespace ssh = fic::service::ssh;
            ssh::SshVerifiedActivationRequest current;
            current.reference = r;
            current.intent = ssh::SshActivationIntent::ConfigurationRelease;
            current.policies = input.at("policies").get<std::map<std::string, std::string>>();
            const ssh::SshVerifiedActivationRequest::MfaRequirement fixture{
                input.value("sssd", false), fic::platform::PamFaillockStrategy::PreauthRequired};
            if (previouslyOwned) current.mfa = fixture;
            if (input.value("discover_pam", false)) {
                current = ssh::SshVerifiedActivationAdapter::captureFirstMfaReference(
                    current.policies, input.at("main_before"),
                    ssh::SshVerifiedActivationAdapter::captureMfaPamSources(fixture));
            }
            const auto admission = ssh::SshVerifiedActivationAdapter::admitMfaPlan(current);
            std::optional<fic::identity::pam::PamSshMfaCandidate> candidate;
            if (input.value("project_pam", false)) {
                check(action == "mfa-plan", "PAM projection is a read-only test");
                candidate.emplace();
                if (!fic::identity::pam::buildDebian13SshMfaCandidate(
                        profile, fixture.sssd, fixture.faillock, *candidate, error)) {
                    std::cout << J{{"success", false}, {"diagnostic", error}}.dump() << '\n';
                    return 0;
                }
                if (input.value("mutate_candidate", false))
                    candidate->authSlot += "auth sufficient pam_permit.so\n";
            }
            const auto validation = ssh::SshVerifiedActivationAdapter::validateMfaPlan(
                current, admission, planned, enable ? std::optional{fixture} : std::nullopt,
                candidate ? &*candidate : nullptr);
            output["success"] = validation.success();
            output["diagnostic"] = validation.diagnostic;
            if (validation.success()) {
                const auto digest = fic::core::ContentDigest::sha256Hex(planned);
                output["sha256"] = digest;
                if (action == "mfa-cas") {
                    check(digest == input.at("main_after"), "MFA plan changed since validation");
                    const auto outcome = restoreSshConfigContentIfCurrentState(mainPath, planned, before, error);
                    check(outcome.installed && outcome.durable, error);
                }
            }
        } else if(action=="module") {
            if(alt)std::locale::global(std::locale("ru_RU.UTF-8")); // production daemon locale, not only C fixture
            auto& journalOwner=fic::rollback::DaemonMutationJournal::instance();
            fs::create_directories(work+"/module-state");
            write(paths.configDir.string()+"/AUDIT.conf","log_level.status=ENABLE\nlog_level.value=ERROR\n");
            journalOwner.setOverridePath(work+"/module-state/journal.json");
            const auto observe=[&] {
                try { return d::SystemdActivation(serviceUnit,std::chrono::steady_clock::now()+std::chrono::seconds(10),r.paths,activationProfile).current(); }
                catch(const d::Failure&) { d::ServiceState absent;absent.properties={{"MainPID","0"},{"InvocationID",""}};return absent; }
            };
            // Daemon normally initializes its journal before policy passes.
            // Initialize the isolated real journal, without fabricated ownership.
            check(journalOwner.tryGet(error)!=nullptr,error);
            const auto makeRegistry=[&] {
                PolicyRegistry registry;check(registry.addModule("NET",ModuleView::Standard,0,error),error);
                check(registry.addPolicy(std::make_unique<NET_ssh_root_login>(profile.ssh,resolver),error),error);
                check(registry.addPolicy(std::make_unique<NET_ssh_pubkey_auth>(profile.ssh,resolver),error),error);
                check(registry.addPolicy(std::make_unique<NET_ssh_use_pam>(profile.ssh,resolver),error),error);
                check(registry.addPolicy(std::make_unique<NET_ssh_max_auth_tries>(profile.ssh,resolver),error),error);
                check(registry.addPolicy(std::make_unique<NET_ssh_port>(profile.ssh,resolver),error),error);
                return registry;
            };
            bool journalFault=false;
            output["module"]=J::array();
            for(const auto& operation:input.at("operations")) {
                const auto operationStarted=std::chrono::steady_clock::now();
                const auto beforeAction=operation.value("before","");
                if(beforeAction=="legacy-journal"||beforeAction.rfind("legacy-wrapper-",0)==0) {
                    const auto path=work+"/module-state/journal.json";
                    auto legacy=J::parse(text(path));legacy["schema_version"]=2;
                    for(auto& record:legacy["records"])if(record["backend"]=="ssh")
                        for(const auto* key:{"ownership_version","wrapper_fingerprints","operation_sequence","transition"})record["undo"].erase(key);
                    write(path,legacy.dump());journalOwner.setOverridePath(path);
                }
                if(beforeAction.rfind("legacy-wrapper-",0)==0||beforeAction=="fingerprinted-wrapper-edit") {
                    auto bytes=text(mainPath);const auto marker=bytes.find("#@FIC_DISABLED_LINE@Port 22");
                    check(marker!=std::string::npos,"Port wrapper fixture missing");
                    std::string replacement="PermitRootLogin yes";
                    if(beforeAction=="legacy-wrapper-syntax")replacement="FicInvalidDirective yes";
                    if(beforeAction=="legacy-wrapper-include")replacement="Include /opt/foreign.conf";
                    bytes.replace(marker,std::string("#@FIC_DISABLED_LINE@Port 22").size(),"#@FIC_DISABLED_LINE@"+replacement);
                    write(mainPath,bytes);
                }
                if(beforeAction=="wrong-main-resource") {
                    const auto path=work+"/module-state/journal.json";auto doc=J::parse(text(path));
                    for(auto& record:doc["records"])if(record["policy"]["policy"]=="ssh_port") {
                        record["resource"]="ssh:"+mainPath+".other:Port";
                        record["undo"].erase("transition");record["undo"]["operation_sequence"]=0u;
                    }
                    write(path,doc.dump());journalOwner.setOverridePath(path);
                }
                const auto adminFragment=includeDirectory+"/10-admin.conf";
                if(beforeAction=="new-port-fragment")write(includeDirectory+"/30-new.conf","# new administrator input\nPort 2022\n");
                if(beforeAction=="fragment-comment")write(adminFragment,text(adminFragment)+"\n# foreign annotation");
                if(beforeAction=="fragment-drift") {
                    auto bytes=text(adminFragment);const auto pos=bytes.find("Port 2222");check(pos!=std::string::npos,"fixture expected wrapper body");
                    bytes.replace(pos,9,"Port 9999");write(adminFragment,bytes);
                }
                if(beforeAction=="fragment-disconnect") {
                    auto bytes=text(mainPath);const auto line="Include "+adminFragment+"\n";
                    const auto pos=bytes.find(line);check(pos!=std::string::npos,"fixture literal Include");
                    bytes.replace(pos,line.size(),"# administrator removed Include\n");write(mainPath,bytes);
                }
                if(beforeAction=="fragment-wrapper-gone")write(adminFragment,"# externally removed wrapper\n");
                if(beforeAction=="fragment-file-gone")fs::remove(adminFragment);
                if(beforeAction=="restart") ctl({"restart",serviceUnit});
                if(beforeAction=="main-comment") write(mainPath,text(mainPath)+"# administrative annotation\n");
                if(beforeAction=="owned-drift"||beforeAction=="malformed-marker") {
                    auto bytes=text(mainPath);
                    if(beforeAction=="owned-drift") {
                        const auto pos=bytes.find("MaxAuthTries 3");check(pos!=std::string::npos,"owned fixture line missing");
                        bytes.replace(pos,std::string("MaxAuthTries 3").size(),"MaxAuthTries 4");
                    } else bytes+="#@FIC_POLICY_BEGIN name=ssh_max_auth_tries@\n";
                    write(mainPath,bytes);
                }
                if(beforeAction=="missing-block") {
                    auto bytes=text(mainPath);const auto begin=bytes.find("#@FIC_POLICY_BEGIN name=ssh_max_auth_tries@\n");
                    const std::string endMarker="#@FIC_POLICY_END name=ssh_max_auth_tries@\n";
                    const auto end=bytes.find(endMarker,begin);check(begin!=std::string::npos&&end!=std::string::npos,"owned block missing in fixture");
                    bytes.erase(begin,end+endMarker.size()-begin);write(mainPath,bytes);
                }
                if(beforeAction=="missing-owner") {
                    const auto path=work+"/module-state/journal.json";auto doc=J::parse(text(path));
                    auto& records=doc["records"];
                    records.erase(std::remove_if(records.begin(),records.end(),[](const auto& record){return record["policy"]["policy"]=="ssh_max_auth_tries";}),records.end());
                    write(path,doc.dump());journalOwner.setOverridePath(path);
                }
                const auto id=operation.at("policy").get<std::string>();
                const auto desired=operation.at("value").get<std::string>();
                std::map<std::string,std::string> configured;
                for(const auto& planned:input.at("operations")) configured[planned.at("policy").get<std::string>()]=planned.at("value").get<std::string>();
                configured[id]=desired;std::string policyConfig;
                for(const auto& [name,value]:configured) policyConfig+=name+".status=ENABLE\n"+name+".value="+value+"\n";
                if(!operation.value("keep_policy_config",false))write(paths.configDir.string()+"/NET.conf",policyConfig);
                if(operation.value("offline",false)) {
                    if(ubuntu)ctl({"stop",serviceUnit,"ssh.socket"});else ctl({"stop",serviceUnit});
                }
                auto before=observe();
                const auto socketProof=[&] {
                    try {return ubuntu?fic::core::ContentDigest::sha256Hex(J(d::readSshSocketContract(std::chrono::steady_clock::now()+std::chrono::seconds(10))).dump()):std::string();}
                    catch(const d::Failure&) {return std::string("unavailable");}
                };
                const auto socketBefore=socketProof();
                const auto listenerEvidence=[&](const auto& state) {
                    J evidence;
                    try {
                        evidence["kernel"]=fic::service::ssh::detail::listener::kernelListeners();
                        evidence["pid1_fds"]=fic::service::ssh::detail::listener::descriptors(1);
                        if(state.at("MainPID")!="0")evidence["main_fds"]=fic::service::ssh::detail::listener::descriptors(std::stoul(state.at("MainPID")));
                    } catch(...) {evidence["unproven"]=true;}
                    return evidence;
                };
                const auto listenersBefore=listenerEvidence(before);

                const auto fault=operation.value("fault","");
                auto hook=[&] {
                    if(fault=="before-save-crash") ::kill(::getpid(),SIGKILL);
                    if(fault=="disable") ctl({"disable",ubuntu?"ssh.socket":serviceUnit});
                    else if(fault=="foreign-input") write((includeDirectory+"/99-raced.conf"),"LogLevel VERBOSE\n");
                    else if(fault=="main-cas") write(mainPath,text(mainPath)+"# foreign CAS edit\n");
                    else if(fault=="first-cas"||fault=="second-cas")AtomicFileWriter::setPreInstallHookForTests([&](const std::string& target){
                        if(target==(fault=="first-cas"?mainPath:adminFragment))write(target,text(target)+"\n# exact CAS race");
                    });
                    else if(fault=="fragment-remove")fs::remove(adminFragment);
                    else if(fault=="fragment-durability")AtomicFileWriter::setDirectoryFsyncHookForTests([&](const std::string& target){return target!=adminFragment;});
                    else if(fault=="journal-prepare")AtomicFileWriter::setDirectoryFsyncHookForTests([&](const std::string& target){return target!=work+"/module-state/journal.json";});
                };
                std::unique_ptr<Policy> policy;
#define MODULE_CASE(name, type) if(id==name) policy=std::make_unique<ModulePolicy<type>>(profile.ssh,resolver,hook)
                MODULE_CASE("ssh_port",NET_ssh_port);
                MODULE_CASE("ssh_root_login",NET_ssh_root_login);
                MODULE_CASE("ssh_use_pam",NET_ssh_use_pam);
                MODULE_CASE("ssh_pubkey_auth",NET_ssh_pubkey_auth);
                MODULE_CASE("ssh_max_auth_tries",NET_ssh_max_auth_tries);
#undef MODULE_CASE
                check(bool(policy),"unknown fixture policy");
                fic::service::ssh::detail::AdapterTestHooks policyHooks;
                bool restartQueued=false;
                std::map<std::size_t,unsigned> cleanupCalls, cleanupRoundCalls;
                if(fault=="cleanup")policyHooks.activation.fault=[](const std::string& action,std::size_t){return action=="umount"?EBUSY:0;};
                if(fault=="cleanup-transient" || fault=="release-cleanup-transient") {
                    policyHooks.activation.checkpoint=[&](d::TestPhase phase,const std::string&){if(phase==d::TestPhase::RestartQueued)restartQueued=true;if(phase==d::TestPhase::BeforeCleanup)cleanupRoundCalls.clear();};
                    policyHooks.activation.fault=[&](const std::string& action,std::size_t index){
                        if(action!="umount" || (fault!="cleanup-transient" && !restartQueued))return 0;
                        ++cleanupCalls[index];
                        return ++cleanupRoundCalls[index]==1 ? EBUSY : 0;
                    };
                }
                if(fault=="release-cleanup") {
                    policyHooks.activation.checkpoint=[&](d::TestPhase phase,const std::string&){if(phase==d::TestPhase::RestartQueued)restartQueued=true;};
                    policyHooks.activation.fault=[&](const std::string& action,std::size_t){return action=="umount"&&restartQueued?EBUSY:0;};
                }
                if(fault=="runtime-crash")policyHooks.beforeFinalConfirmation=[] {::kill(::getpid(),SIGKILL);};
                fic::service::ssh::detail::setPolicyAdapterHooksForTests(
                    fault=="cleanup"||fault=="cleanup-transient"||fault=="release-cleanup-transient"||fault=="release-cleanup"||fault=="runtime-crash"?&policyHooks:nullptr);
                setSshSaveOutcomeHookForTests([&](FileHandler::FileSaveOutcome& saved) {
                    if(fault=="after-save-crash")::kill(::getpid(),SIGKILL);
                    if(fault=="after-save-fragment")write(adminFragment,text(adminFragment)+"\n# foreign CAS race");
                    if(fault=="after-save-stop") ctl({"stop",ubuntu?"ssh.socket":serviceUnit});
                    else if(fault=="after-save-disable") ctl({"disable",ubuntu?"ssh.socket":serviceUnit});
                    else if(fault=="after-save-input") write((includeDirectory+"/99-raced.conf"),"LogLevel VERBOSE\n");
                    else if(fault=="after-save-main") write(mainPath,text(mainPath)+"# foreign saved edit\n");
                    else if(fault=="durability") {saved.result=FileHandler::FileSaveResult::Failed; saved.durabilityConfirmed=false;}
                    else if(fault=="unknown-writer") throw std::runtime_error("fixture lost writer observation");
                    else if(fault=="journal-commit") {
                        journalFault=true;
                        AtomicFileWriter::setDirectoryFsyncHookForTests([&](const std::string& target){return target!=work+"/module-state/journal.json";});
                    }
                });
                const auto fragments=[&] {
                    J files=J::object();
                    if(fs::exists(includeDirectory))for(const auto& file:fs::recursive_directory_iterator(includeDirectory))if(file.is_regular_file()) {
                        struct stat st{};check(::stat(file.path().c_str(),&st)==0,"fixture fragment stat");
                        files[file.path().string()]={{"content",text(file.path())},{"inode",st.st_ino},{"device",st.st_dev}};
                    }
                    return files;
                };
                const auto fragmentsBefore=fragments();
                if(fault=="journal-prepare") {journalFault=true;AtomicFileWriter::setDirectoryFsyncHookForTests([&](const std::string& target){return target!=work+"/module-state/journal.json";});}
                const auto mainBefore=text(mainPath);
                const auto journalBefore=text(work+"/module-state/journal.json");
                auto* const operationJournal=journalOwner.tryGet(error);
                Logger::ScopedCapture logCapture;
                bool applied;
                bool staleApplied=false,staleUnchanged=true;
                std::string releaseMessage;
                if(operation.value("rollback",false)) {
                    auto registry=makeRegistry();auto deps=fic::rollback::productionRollbackDeps(profile,resolver,&registry);
                    const auto configuredOptions=deps.sshOptions;
                    deps.sshOptions=[&,configuredOptions]{auto options=configuredOptions();options.beforeWrite=hook;return options;};
                    if(fault=="disable-save")AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto& path){return path!=paths.configDir.string()+"/NET.conf";});
                    const auto released=fic::daemon::disablePolicyAfterLookup(policy->policyRef(),static_cast<Ssh*>(policy.get())->managedResource(),deps);
                    applied=released.ok;releaseMessage=released.detail;
                    if(applied&&fault=="registry-rebuild") {applied=false;releaseMessage="fixture registry rebuild interrupted; release awaits acknowledgement";}
                    if(applied) {
                        registry=makeRegistry();deps=fic::rollback::productionRollbackDeps(profile,resolver,&registry);
                        const auto confirmed=fic::rollback::rollbackPolicyBeforeDisable(policy->policyRef(),static_cast<Ssh*>(policy.get())->managedResource(),deps);
                        applied=confirmed.rollbackCompleted();if(!applied)releaseMessage=confirmed.message;
                        if(applied&&fault=="disable-journal-ack") {
                            journalFault=true;AtomicFileWriter::setDirectoryFsyncHookForTests([&](const auto& path){return path!=work+"/module-state/journal.json";});
                        }
                        if(applied) {std::string acknowledgement;applied=acknowledgeSshPolicyDisable(policy->policyRef(),registry,acknowledgement);if(!applied)releaseMessage=acknowledgement;}
                    }
                    if(applied&&operation.value("stale_after_disable",false)) {
                        const auto main=text(mainPath),journal=text(work+"/module-state/journal.json");const auto invocation=observe().at("InvocationID");
                        staleApplied=policy->apply();staleUnchanged=main==text(mainPath)&&journal==text(work+"/module-state/journal.json")&&invocation==observe().at("InvocationID");
                    }
                } else applied=policy->apply();
                const auto captured = logCapture.finish();
                J logs=J::array();
                for(const auto& record:captured.records)
                    logs.push_back({{"level",Logger::level_to_string(record.level)},{"message",record.message}});
                const bool journalUnusableAtReturn=!operationJournal||!operationJournal->usable();
                AtomicFileWriter::setDirectoryFsyncHookForTests({});
                AtomicFileWriter::setPreInstallHookForTests({});
                fic::service::ssh::detail::setPolicyAdapterHooksForTests(nullptr);
                setSshSaveOutcomeHookForTests({});
                const auto after=observe();
                auto* journal=journalOwner.tryGet(error);check(journal||journalFault,error);
                J records=J::array();
                if(journal) for(const auto& record:journal->records())records.push_back({{"policy",record.policy.policyName},{"status",int(record.status)}});
                output["module"].push_back({{"policy",id},{"applied",applied},{"release_message",releaseMessage},{"logs",logs},{"cleanup_umount_calls",cleanupCalls},
                    {"policy_config",text(paths.configDir.string()+"/NET.conf")},{"stale_applied",staleApplied},{"stale_unchanged",staleUnchanged},
                    {"duration_ms",std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-operationStarted).count()},
                    {"main_before",mainBefore},{"main_after",text(mainPath)},{"fragments_before",fragmentsBefore},{"fragments_after",fragments()},
                    {"journal_before",J::parse(journalBefore)},{"journal_after",J::parse(text(work+"/module-state/journal.json"))},
                    {"listeners_before",listenersBefore},{"listeners_after",listenerEvidence(after)},
                    {"socket_before",socketBefore},{"socket_after",socketProof()},{"before_pid",before.at("MainPID")},{"after_pid",after.at("MainPID")},
                    {"before_invocation",before.at("InvocationID")},{"after_invocation",after.at("InvocationID")},
                    {"main_unchanged",mainBefore==text(mainPath)},{"records",records},
                    {"journal_unusable_at_return",journalUnusableAtReturn},{"journal_unusable",journal==nullptr},{"journal_unchanged",journalBefore==text(work+"/module-state/journal.json")},{"journal_sha",fic::core::ContentDigest::sha256Hex(text(work+"/module-state/journal.json"))}});
            }
            AtomicFileWriter::setDirectoryFsyncHookForTests({});
            journalOwner.resetOverride();
        } else if (action == "cleanup") {
            // Explicit fixture administrator cleanup, never activator crash adoption.
            for (unsigned round = 0; round < 10 && !leftovers().empty(); ++round) {
                auto mounts = leftovers();
                for (auto it = mounts.rbegin(); it != mounts.rend(); ++it) {
                    check(it->target.rfind((basePath+"/"), 0) == 0 || it->target == envPath ||
                          it->target.rfind("/run/fic/verified-config-activator/", 0) == 0, "unexpected residual target");
                    ::umount(it->target.c_str());
                }
            }
            check(leftovers().empty(), "fixture cleanup failed"); output["clean"] = true;
        } else if(action=="plan-release") {
            using Adapter=fic::service::ssh::SshVerifiedActivationAdapter;
            using Intent=fic::service::ssh::SshActivationIntent;
            const auto before=text(mainPath);
            auto reference=Adapter::captureReference(input.at("policies").get<std::map<std::string,std::string>>(),
                fic::core::ContentDigest::sha256Hex(before),Intent::ConfigurationRelease);
            const auto admitted=Adapter::releaseAdmission(reference);
            const auto beforeService=d::SystemdActivation(serviceUnit,std::chrono::steady_clock::now()+std::chrono::seconds(10),r.paths,activationProfile).current().properties;
            fic::service::ssh::detail::AdapterTestHooks cleanupHooks;
            std::map<std::size_t,unsigned> cleanupCalls;
            cleanupHooks.activation.fault=[&](const std::string& action,std::size_t index){return action=="umount" && (!input.value("cleanup_transient",false) || ++cleanupCalls[index]==1)?EBUSY:0;};
            if(input.value("cleanup_fault",false)||input.value("cleanup_transient",false))fic::service::ssh::detail::setPolicyAdapterHooksForTests(&cleanupHooks);
            const auto result=Adapter::validateReleasePlan(reference,admitted,input.at("planned_main").get<std::string>());
            fic::service::ssh::detail::setPolicyAdapterHooksForTests(nullptr);
            // A residual published snapshot deliberately blocks new input admission.
            // Observe the service directly instead of hiding the failed cleanup
            // behind that expected secondary refusal in this test driver.
            const auto afterService=d::SystemdActivation(serviceUnit,std::chrono::steady_clock::now()+std::chrono::seconds(10),r.paths,activationProfile).current().properties;
            bool serviceUnchanged=beforeService==afterService;
            if(result.snapshot.status!=ActivationStatus::CleanupFailed)
                serviceUnchanged=serviceUnchanged && admitted.service==Adapter::releaseAdmission(reference).service;
            output={{"validated",result.success()},{"cleanup_umount_calls",cleanupCalls},{"offline",admitted.offline},
                {"main_unchanged",text(mainPath)==before},{"service_unchanged",serviceUnchanged},
                {"readinessConfirmed",result.snapshot.readinessConfirmed},
                {"status",activationStatusName(result.snapshot.status)},{"diagnostic",result.diagnostic}};
        } else if(action=="capture-reference") {
            output["reference_capture_succeeded"]=false;
            std::string expected;
            for(const auto& p:r.paths)if(p.path==mainPath)expected=p.sha256;
            const auto policies=input.value("policies",std::map<std::string,std::string>{{"ssh_root_login","no"},{"ssh_pubkey_auth","yes"},{"ssh_use_pam","yes"},{"ssh_max_auth_tries","3"},{"ssh_port","2222"}});
            const auto admitted=fic::service::ssh::SshVerifiedActivationAdapter::serviceAdmission();
            const auto request=fic::service::ssh::SshVerifiedActivationAdapter::captureReference(policies,expected);
            output["reference_capture_succeeded"]=true;output["reference"]=J{{"timeout_ms",request.reference.timeout.count()},{"paths",J::array()},{"policies",policies},{"observed_metadata",request.observedMetadata},{"expected_service",admitted}};
            for(const auto& p:request.reference.paths) {
                J target{{"path",p.path.string()}};
                if(p.kind==ControlledPathKind::Directory){target["directory"]=true;target["manifest"]=p.manifest;}
                else target["sha256"]=p.sha256;
                output["reference"]["paths"].push_back(target);
            }
        } else if (action == "preflight") {
            const auto launch = d::readLaunchContract(r.unit, std::chrono::steady_clock::now() + std::chrono::seconds(10));
            for (const auto& key : {"FragmentPath", "DropInPaths", "EnvironmentFiles", "ExecStartEx", "ExecStartPreEx", "ExecStartPostEx", "TriggeredBy"})
                output[key] = J::parse(launch.at("launch." + std::string(key)));
            d::SystemdActivation service(r.unit, std::chrono::steady_clock::now() + r.timeout, r.paths,activationProfile);
            auto state = service.preflight();
            output["status"] = "SUPPORTED";
            for (const auto& key : {"Type", "NotifyAccess", "MainPID", "InvocationID", "ActiveState", "SubState", "Job"}) output[key] = state.at(key);
            for (const auto& p : r.paths) {
                d::requireSafePublicationParent(p.path, false, ActivationStatus::UnsupportedConfiguration);
                auto fd = d::openAbsolute(p.path, O_RDONLY);
                char names[4096]; const auto count = ::flistxattr(fd.get(), names, sizeof names);
                J attrs = J::array();
                if (count > 0) for (ssize_t i = 0; i < count; ) { std::string name(names+i); attrs.push_back(name); i += name.size()+1; }
                output["input_metadata"].push_back({{"path", p.path.string()}, {"xattr_names", attrs},
                    {"xattr_size_query", ::flistxattr(fd.get(), nullptr, 0)}, {"xattr_list_count", count}});
                try { d::verifyTree(fd.get(), p, r.maxSnapshotBytes); }
                catch (const d::Failure& e) { throw d::Failure(e.status, p.path.string() + ": " + e.what()); }
            }
            d::requireSafePublicationParent("/run/fic/verified-config-activator/future", true, ActivationStatus::UnsupportedConfiguration);
            SshConfigAudit audit({mainPath, basePath, 16, 256, true}); std::string identity;
            check(audit.sourceIdentity(identity, error), error); output["include_identity"] = identity;
        } else {
            const bool adapter = action.rfind("adapter", 0) == 0;
            d::LaunchContract launchBefore;
            try { launchBefore=d::readLaunchContract(r.unit,std::chrono::steady_clock::now()+std::chrono::seconds(10)); }
            catch(const d::Failure& e) {
                if(!adapter)throw;
                // Inactive units can be garbage-collected. Instrumentation
                // must not preempt the production adapter's own refusal.
                output["pre_launch_probe_error"]=e.what();
            }
            const std::string fault = action == "activate" || action == "adapter" ? "" : adapter ? action.substr(8) : action;
            pid_t stoppedService=-1;bool serviceTraced=false;
            const auto originalMain=text(mainPath);
            if(fault.rfind("pending-",0)==0) {
                stoppedService=std::stoi(d::SystemdActivation(r.unit,std::chrono::steady_clock::now()+std::chrono::seconds(10),r.paths,activationProfile).current().at("MainPID"));
                // A plain SIGSTOP is not a barrier: systemd sends SIGCONT while
                // stopping a unit. Hold a real ptrace event-stop instead.
                check(stoppedService>1&&::ptrace(PTRACE_SEIZE,stoppedService,nullptr,nullptr)==0,"seize fixture-owned sshd");
                serviceTraced=true;
                check(::ptrace(PTRACE_INTERRUPT,stoppedService,nullptr,nullptr)==0,"interrupt fixture-owned sshd");
                const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
                int status=0;pid_t observed=0;
                while((observed=::waitpid(stoppedService,&status,__WALL|WNOHANG))==0) {
                    check(std::chrono::steady_clock::now()<deadline,"ptrace event-stop deadline");::sched_yield();
                }
                check(observed==stoppedService&&WIFSTOPPED(status),"ptrace event-stop barrier");
                ctl({"restart","--no-block",serviceUnit});
                while(d::SystemdActivation(r.unit,deadline,r.paths,activationProfile).current().at("ActiveState")!="deactivating") {
                    check(std::chrono::steady_clock::now()<deadline,"pending restart barrier deadline");::sched_yield();
                }
                if(fault=="pending-timeout")r.timeout=std::chrono::milliseconds(500);
            }
            d::Fd key(::open((basePath+"/ssh_host_ed25519_key").c_str(), O_RDONLY|O_CLOEXEC));
            d::TestHooks hooks; d::Fd busy, original(::open(mainPath.c_str(), O_RDWR|O_CLOEXEC));
            const auto globDirectory = input.value("glob_dir", includeDirectory);
            d::Fd directory(::open(globDirectory.c_str(), O_RDONLY|O_DIRECTORY|O_CLOEXEC));
            pid_t blocked = -1; bool foreign = false; d::Fd fifoReady;
            output["checkpoints"] = J::array();
            const auto managerFault=[&](const char* stage) {
                if(fault!=std::string("manager-")+stage)return;
                for(const auto& assignment:input.at("manager_set"))ctl({"set-environment",assignment.get<std::string>()});
                for(const auto& name:input.at("manager_unset"))ctl({"unset-environment",name.get<std::string>()});
            };
            hooks.checkpoint = [&](d::TestPhase phase, const std::string& snapshot) {
                if (phase == d::TestPhase::SnapshotReadOnly && fault == "inode") {
                    fs::rename(mainPath, (basePath+"/.fic-native-old"));
                    write(mainPath, text((basePath+"/.fic-native-old")));
                }
                if (phase == d::TestPhase::Watching) {
                    managerFault("watching");
                    J evidence = J::array();
                    for (const auto& p : r.paths) {
                        auto fd = d::openAbsolute(p.path, O_RDONLY); const auto id = d::identity(fd.get());
                        d::verifyTree(fd.get(), p, r.maxSnapshotBytes);
                        evidence.push_back({{"path", p.path.string()}, {"mount", id.mount}, {"inode", id.inode}});
                    }
                    output["published"] = evidence;
                    if (fault == "key-xattr") check(::fsetxattr(key.get(), "user.fic-test", "x", 1, 0)==0, "original key xattr");
                    if (fault == "key-mode") check(::fchmod(key.get(), 0644) == 0, "original private key mode");
                    if (fault == "config-mode") check(::fchmod(original.get(), 0600) == 0, "original config mode");
                    if (fault == "config-uid") check(::fchown(original.get(), 123, -1) == 0, "original config UID");
                    if (fault == "config-gid") check(::fchown(original.get(), -1, 123) == 0, "original config GID");
                    if (fault == "directory-mode") check(::fchmod(directory.get(), 0700) == 0, "original Include directory mode");
                    if (fault == "included-inode") {
                        check(::renameat(directory.get(), "10-inode.conf", directory.get(), "old.inc") == 0, "rename original Include child");
                        d::Fd old(::openat(directory.get(), "old.inc", O_RDONLY|O_CLOEXEC));
                        struct stat st{}; check(old && ::fstat(old.get(), &st) == 0, "old Include identity");
                        d::Fd replacement(::openat(directory.get(), "10-inode.conf", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, st.st_mode & 0777));
                        const std::string bytes = "# identical inode fixture\n";
                        check(replacement && ::write(replacement.get(), bytes.data(), bytes.size()) == ssize_t(bytes.size()) &&
                              ::fchown(replacement.get(), st.st_uid, st.st_gid) == 0, "replace Include inode");
                        struct stat now{}; check(::fstat(replacement.get(), &now)==0 && now.st_ino != st.st_ino, "new inode required");
                        check(::unlinkat(directory.get(), "old.inc", 0)==0, "remove displaced fixture");
                    }
                    if (fault == "original-write") {
                        const auto bytes = text(work + "/mutation.conf");
                        check(::ftruncate(original.get(), 0) == 0 && ::write(original.get(), bytes.data(), bytes.size()) == ssize_t(bytes.size()), "original FD write");
                    }
                    if (fault == "new-glob") {
                        d::Fd f(::openat(directory.get(), "00-new.conf", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0644));
                        const std::string bytes = "VersionAddendum GLOB\n";
                        check(f && ::write(f.get(), bytes.data(), bytes.size()) == ssize_t(bytes.size()), "original directory FD write");
                    }
                    if (fault == "ro-write") {
                        d::Fd f(::open(mainPath.c_str(), O_WRONLY|O_CLOEXEC));
                        check(!f && errno == EROFS, "RO write unexpectedly allowed"); output["write_errno"] = "EROFS";
                    }
                    if (fault == "aba") {
                        check(::mount((work + "/mutation.conf").c_str(), mainPath.c_str(), nullptr, MS_BIND, nullptr) == 0, "mount ABA bind");
                        check(::umount(mainPath.c_str()) == 0, "mount ABA unmount");
                    }
                    if (fault == "contract-before") ctl({"set-environment", "FIC_OPENSSH_TEST_CHANGE=before"});
                    if (fault == "crash") ::kill(::getpid(), SIGKILL);
                    if (fault == "no-ready") {
                        int ready[2]; check(::pipe2(ready, O_CLOEXEC) == 0, "FIFO barrier pipe");
                        fifoReady = d::Fd(ready[0]); d::Fd notify(ready[1]);
                        blocked = ::fork(); check(blocked >= 0, "fork FIFO writer");
                        if (!blocked) {
                            d::Fd fifo(::open((work + "/blocked.conf").c_str(), O_WRONLY));
                            if (!fifo || ::write(notify.get(), "R", 1) != 1) ::_exit(91);
                            for (;;) ::pause();
                        }
                    }
                }
                if (phase == d::TestPhase::RestartQueued && fault == "no-ready") {
                    pollfd p{fifoReady.get(), POLLIN, 0}; char byte;
                    check(::poll(&p, 1, 3000) > 0 && ::read(fifoReady.get(), &byte, 1) == 1 && byte == 'R', "real sshd FIFO reader barrier");
                    output["fifo_reader_connected"] = true;
                    ProcessOptions opts; opts.timeout = std::chrono::seconds(3); opts.clearEnvironment = true;
                    auto state = ProcessExecutor::execute("/usr/bin/systemctl",
                        {"show", serviceUnit, "--property=MainPID,ActiveState,SubState,InvocationID"}, opts);
                    check(state.success(), "no-ready state collection"); output["blocked_service_state"] = state.standardOutput;
                }
                if(alt&&phase==d::TestPhase::RestartQueued&&fault=="alt-no-ready") {
                    const auto limit=std::chrono::steady_clock::now()+std::chrono::seconds(5);
                    do {
                        const auto current=d::SystemdActivation(serviceUnit,limit,r.paths,activationProfile).current();
                        stoppedService=std::stoi(current.at("MainPID"));
                        if(stoppedService>1)break;
                        check(std::chrono::steady_clock::now()<limit,"new ALT MainPID barrier deadline");::sched_yield();
                    } while(true);
                    check(::ptrace(PTRACE_SEIZE,stoppedService,nullptr,nullptr)==0,"seize new ALT sshd");serviceTraced=true;
                    check(::ptrace(PTRACE_INTERRUPT,stoppedService,nullptr,nullptr)==0,"stop new ALT sshd before protocol probe");
                    int status=0;check(::waitpid(stoppedService,&status,__WALL)==stoppedService&&WIFSTOPPED(status),"new ALT readiness ptrace event");
                    output["readiness_barrier_observed"]=true;
                }
                if(phase==d::TestPhase::RestartQueued&&fault=="foreign-socket-restart")ctl({"restart","ssh.socket"});
                if(phase==d::TestPhase::RestartQueued)managerFault("after");
                if (phase == d::TestPhase::RestartQueued && fault == "contract-after") ctl({"set-environment", "FIC_OPENSSH_TEST_CHANGE=after"});
                if (phase == d::TestPhase::BeforeCleanup) {
                    if(fault=="socket-disable")ctl({"disable","ssh.socket"});
                    if(fault=="generated-drift")write("/run/systemd/generator/ssh.socket.d/addresses.conf",text("/run/systemd/generator/ssh.socket.d/addresses.conf")+"# foreign generated mutation\n");
                    if(fault=="ready-stop") ctl({"stop",serviceUnit});
                    if(fault=="ready-disable") ctl({"disable",serviceUnit});
                    if(fault=="ready-foreign-restart") ctl({"restart",serviceUnit});
                    if (fault == "key-mode" || fault == "config-mode" || fault == "config-uid" || fault == "config-gid" ||
                        fault == "directory-mode" || fault == "included-inode" || fault == "key-xattr") {
                        ProcessOptions opts; opts.timeout = std::chrono::seconds(5); opts.clearEnvironment = true;
                        const auto probe = ProcessExecutor::execute("/usr/bin/ssh-keyscan", {"-T", "2", "-t", "ed25519", "-p", "2222", "127.0.0.1"}, opts);
                        check(probe.success() && (probe.standardError + probe.standardOutput).find("FIC_VERIFIED") != std::string::npos &&
                              !probe.standardOutput.empty(), "protected real SSH handshake");
                        output["protected_handshake_confirmed"] = true;
                    }
                    if (fault == "busy") busy = d::openAbsolute(mainPath, O_RDONLY);
                    if (fault == "foreign") {
                        check(::mount((work + "/mutation.conf").c_str(), mainPath.c_str(), nullptr, MS_BIND, nullptr) == 0, "foreign overlay"); foreign = true;
                    }
                }
            };
            output["activation_invoked"] = true;
            ActivationResult result;
            if (adapter) {
                namespace ssh = fic::service::ssh;
                ssh::SshVerifiedActivationRequest request;
                request.reference = r;
                request.observedMetadata=input.value("observed_metadata",std::map<std::string,std::string>{});
                request.expectedService=input.value("expected_service",std::map<std::string,std::string>{});
                request.policies = input.value("policies", std::map<std::string,std::string>{{"ssh_root_login","no"},{"ssh_pubkey_auth","yes"},{"ssh_use_pam","yes"},{"ssh_max_auth_tries","3"},{"ssh_port","2222"}});
                if (input.contains("mfa")) {
                    const auto& supplied = input.at("mfa");
                    ssh::SshVerifiedActivationRequest::MfaRequirement mfa;
                    mfa.sssd = supplied.value("sssd", false);
                    if (supplied.contains("faillock")) {
                        mfa.faillock = fic::platform::parsePamFaillockStrategy(supplied.at("faillock").get<std::string>());
                        check(mfa.faillock.has_value(), "invalid native MFA faillock input");
                    }
                    request.mfa = mfa;
                }
                ssh::SshVerifiedActivationResult verified;
                if (action == "adapter") verified = ssh::SshVerifiedActivationAdapter::activate(request);
                else {
                    ssh::detail::AdapterTestHooks seam;
                    seam.beforeFinalConfirmation=[&] {
                        if(fault=="final-disable")ctl({"disable",ubuntu?"ssh.socket":serviceUnit});
                        if(fault=="final-restart")ctl({"restart",serviceUnit});
                    };
                    bool admissionObserved=false;
                    seam.admissionWait=[&] {
                        if(stoppedService>1&&!admissionObserved) {
                            admissionObserved=true;output["admission_wait_observed"]=true;
                            if(fault=="pending-failed")write(mainPath,"InvalidFicDirective yes\n");
                            if(fault!="pending-timeout") {
                                check(::ptrace(PTRACE_DETACH,stoppedService,nullptr,reinterpret_cast<void*>(static_cast<intptr_t>(SIGTERM)))==0,"release native admission barrier");
                                serviceTraced=false;
                            }
                        }
                    }; seam.activation = hooks;
                    seam.beforeActivation = [&] {
                        managerFault("before");
                        if (fault == "source-before") write(mainPath, text(work + "/mutation.conf"));
                        if (fault == "source-inode-before") {
                            fs::rename(mainPath, (basePath+"/.fic-native-old"));
                            write(mainPath, text((basePath+"/.fic-native-old")));
                        }
                        if (fault == "source-mode-before") check(::chmod(mainPath.c_str(), 0600) == 0, "source mode race");
                        if (fault == "glob-before") write(globDirectory + "/00-new.conf", "MaxAuthTries 1\n");
                        if (fault == "directory-before") {
                            check(fs::is_empty(globDirectory) && fs::remove(globDirectory), "replace empty original directory");
                            check(fs::create_directory(globDirectory), "create replacement directory");
                        }
                        if (fault == "contract-preflight") ctl({"set-environment", "FIC_OPENSSH_TEST_CHANGE=preflight"});
                    };
                    verified = ssh::detail::activateAdapterForTests(request, seam);
                }
                const auto proof = [](ssh::ProofState p) {
                    switch (p) { case ssh::ProofState::Proven: return "Proven"; case ssh::ProofState::NonCompliant: return "NonCompliant";
                        case ssh::ProofState::Unsupported: return "Unsupported"; default: return "NotProven"; }
                };
                output["adapter_success"] = verified.success(); output["adapter_status"] = int(verified.status);
                output["activation_invoked"] = verified.activationAttempted;
                if (request.mfa) output["adapter_runtime"] = verified.runtimeEvidence;
                output["A"] = proof(verified.inputs); output["C"] = proof(verified.semantics); output["P"] = proof(verified.persistent);
                output["adapter_diagnostic"] = verified.diagnostic;
                result = verified.activation;
            } else result = action == "activate" ? VerifiedConfigServiceActivator::activate(r) : d::activateForTests(r, hooks);
            if(stoppedService>1) {
                // Only fixture-owned process/job, after the product result.
                if(serviceTraced) {
                    check(::ptrace(PTRACE_DETACH,stoppedService,nullptr,reinterpret_cast<void*>(static_cast<intptr_t>(SIGTERM)))==0,"release timed-out fixture barrier");
                    serviceTraced=false;
                }
                if(fault!="pending-ready")ctl({"stop",serviceUnit});
                if(fault=="pending-failed")write(mainPath,originalMain);
            }
            output["status"] = activationStatusName(result.status); output["primaryStatus"] = activationStatusName(result.primaryStatus);
            output["readinessConfirmed"] = result.readinessConfirmed; output["diagnostic"] = result.diagnostic;
            output["cleanupErrors"] = result.cleanupErrors; output["residualPaths"] = result.residualPaths;
            try {
                const auto launchAfter = d::readLaunchContract(r.unit, std::chrono::steady_clock::now() + std::chrono::seconds(10));
                output["launch_contract_stable"] = launchBefore == launchAfter;
            } catch (const d::Failure& e) { output["post_launch_probe_error"] = e.what(); }
            output["launch_contract_sha256"] = fic::core::ContentDigest::sha256Hex(J(launchBefore).dump());
            output["residual_count_before_admin_cleanup"] = leftovers().size();
            if (blocked > 0) { ::kill(blocked, SIGKILL); ::waitpid(blocked, nullptr, 0); }
            if (foreign) { output["foreign_preserved"] = text(mainPath) == text(work + "/mutation.conf"); check(::umount(mainPath.c_str()) == 0, "fixture foreign cleanup"); }
            if (fault == "inode" || fault == "source-inode-before") fs::remove((basePath+"/.fic-native-old"));
            // busy closes after result capture; explicit cleanup is a separate command.
        }
    } catch (const d::Failure& e) { output["status"] = activationStatusName(e.status); output["diagnostic"] = e.what(); }
      catch (const std::exception& e) { output["harness_error"] = e.what(); }
    if (guarded) write(work + "/last-output.json", output.dump()); // Also readable with stdout→journald.
    std::cout << output.dump() << std::endl;
    return output.contains("harness_error") ? 1 : 0;
}
