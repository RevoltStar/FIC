#include "service/ssh/SshVerifiedActivationAdapter.h"
#include "service/ssh/SshVerifiedInputClosure.h"
#include "service/ssh/SshPersistentMetadata.h"
#include "service/ssh/SshServiceAdmission.h"
#include "service/ssh/UbuntuSshSocketFlow.h"
#include "service/ssh/AltSshServiceFlow.h"
#include "service/ssh/SshListenerProof.h"
#include <memory>
#include <thread>
#include <mutex>
#include <algorithm>
#include <set>
#include "service/VerifiedConfigActivationProof.h"
#include "service/VerifiedConfigLaunchContract.h"
#include "modules/net/ssh/SshInputAuthority.h"
#include "modules/net/ssh/SshRuntime.h"
#include "modules/net/ssh/SshManagedBlock.h"
#include "modules/net/ssh/SshConfigSyntax.h"
#include "modules/identity_access/pam/PamMfaTopology.h"
#include "platform/PlatformCompatibility.h"
#include <fic/core/integrity/CommandHashStore.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/process/VerifiedProcessExecutor.h>
#include <nlohmann/json.hpp>
#include <fcntl.h>
#include <unistd.h>
#ifdef FIC_ACTIVATOR_TESTING
#include "service/ssh/SshVerifiedActivationTestAccess.h"
#endif
namespace fic::service::ssh {
namespace {
namespace d = fic::service::detail;
using Json = nlohmann::json;
[[noreturn]] void unsupported(const char* text) { throw d::Failure(ActivationStatus::UnsupportedConfiguration, text); }
struct SemanticFailure : std::runtime_error {
    bool mismatch;
    explicit SemanticFailure(bool known) : std::runtime_error("selected SSH semantics not confirmed"), mismatch(known) {}
};
Json value(const d::LaunchContract& launch, const char* key) {
    return Json::parse(launch.at(std::string("launch.") + key)).at("value");
}
bool ubuntuSocket() {
    const auto id=fic::platform::makeBuildPlatformProfile().id;
    return id=="ubuntu-24.04"||id=="ubuntu-26.04";
}
bool altService() {return fic::platform::makeBuildPlatformProfile().id=="alt-p11";}
d::ActivationProfile activationProfile() {return ubuntuSocket()?d::ActivationProfile::UbuntuSshSocket:altService()?d::ActivationProfile::AltSshSimple:d::ActivationProfile::ActiveNotifyService;}
bool supportedProfile(const std::string& id) {return id=="debian-12"||id=="debian-13"||id=="ubuntu-24.04"||id=="ubuntu-26.04"||id=="alt-p11";}
bool localeName(const std::string& text) {
    if(text.empty()||text.size()>128)return false;
    if(text=="C"||text=="POSIX"||text=="C.UTF-8"||text=="C.utf8")return true;
    const auto letter=[](char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z');};
    const auto digit=[](char c){return c>='0'&&c<='9';};
    std::size_t pos=0;
    const auto component=[&](auto valid,std::size_t minimum,std::size_t maximum) {
        const auto start=pos;
        while(pos<text.size()&&valid(text[pos]))++pos;
        return pos-start>=minimum&&pos-start<=maximum;
    };
    if(!component(letter,2,8))return false;
    if(pos<text.size()&&text[pos]=='_') {
        ++pos;if(!component([&](char c){return letter(c)||digit(c);},2,8))return false;
    }
    const auto token=[&](char c){return letter(c)||digit(c)||c=='_'||c=='-';};
    if(pos<text.size()&&text[pos]=='.') {
        ++pos;if(pos==text.size()||!(letter(text[pos])||digit(text[pos]))||!component(token,1,32))return false;
    }
    if(pos<text.size()&&text[pos]=='@') {
        ++pos;if(pos==text.size()||!(letter(text[pos])||digit(text[pos]))||!component(token,1,32))return false;
    }
    return pos==text.size();
}
void validateManagerEnvironment(const std::string& encoded) {
    const auto fail=[](const std::string& diagnostic) {
        throw d::Failure(ActivationStatus::UnsupportedConfiguration,diagnostic);
    };
    const auto environment=Json::parse(encoded,nullptr,false);
    if(!environment.is_array())fail("SSH invalid manager environment array");
    const std::set<std::string> locales{"LANG","LC_ALL","LC_CTYPE","LC_NUMERIC","LC_TIME","LC_COLLATE",
        "LC_MONETARY","LC_MESSAGES","LC_PAPER","LC_NAME","LC_ADDRESS","LC_TELEPHONE","LC_MEASUREMENT","LC_IDENTIFICATION"};
    const std::set<std::string> paths{"/usr/sbin:/usr/bin:/sbin:/bin",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/snap/bin"};
    // System desktop data exports, not arbitrary XDG_* or code search paths.
    const std::set<std::string> dataDirectories{"/usr/local/share","/usr/share",
        "/var/lib/flatpak/exports/share","/var/lib/snapd/desktop"};
    std::set<std::string> names;
    for(const auto& entry:environment) {
        if(!entry.is_string())fail("SSH invalid manager environment assignment type");
        const auto assignment=entry.get<std::string>();const auto equal=assignment.find('=');
        if(equal==std::string::npos||equal==0||equal>64)fail("SSH invalid manager environment assignment syntax");
        const auto name=assignment.substr(0,equal);const auto text=assignment.substr(equal+1);
        for(std::size_t i=0;i<name.size();++i) {
            const auto c=name[i];
            if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||c=='_'||(i>0&&c>='0'&&c<='9')))
                fail("SSH invalid manager environment variable name");
        }
        if(!names.insert(name).second)fail("SSH duplicate manager environment variable: "+name);
        if(locales.count(name)) {
            if(!localeName(text))fail("SSH invalid locale syntax: "+name);
        } else if(name=="PATH") {
            if(!paths.count(text))fail("SSH unsupported manager PATH value");
        } else if(name=="XDG_DATA_DIRS") {
            if(text.empty()||text.size()>512)fail("SSH invalid XDG_DATA_DIRS length");
            std::set<std::string> directories;std::size_t begin=0;
            while(true) {
                const auto end=text.find(':',begin);auto path=text.substr(begin,end==std::string::npos?end:end-begin);
                if(path.empty()||path.front()!='/'||path.find("//")!=std::string::npos||
                   path.find("/./")!=std::string::npos||path.find("/../")!=std::string::npos||
                   path=="/."||path=="/.."||path.size()>128)
                    fail("SSH invalid XDG_DATA_DIRS component syntax");
                if(path.back()=='/')path.pop_back();
                if(!dataDirectories.count(path))fail("SSH unsupported XDG_DATA_DIRS component");
                if(!directories.insert(path).second)fail("SSH duplicate XDG_DATA_DIRS directory");
                if(end==std::string::npos)break;
                if(directories.size()>=4)fail("SSH XDG_DATA_DIRS component limit exceeded");
                begin=end+1;
            }
        } else fail("SSH unsupported manager environment variable: "+name);
    }
    // Classification only: keep the original bytes/order in the launch contract.
}
void validateLaunch(const d::LaunchContract& launch, const detail::InputProfile& input=detail::inputProfile(), bool socketProfile=ubuntuSocket(),bool stopped=false) {
    if(socketProfile) {
        const auto state=value(launch,"UnitFileState");
        if(state!="enabled"&&state!="disabled"&&state!="indirect") unsupported("Ubuntu SSH service enablement unsupported");
    } else if(stopped) {
        const auto state=value(launch,"UnitFileState");
        if(state!="enabled"&&state!="disabled")unsupported("offline SSH service enablement unsupported");
    } else if(value(launch,"UnitFileState")!="enabled") unsupported("SSH RuntimeNotReady: service must be persistently enabled");
    const Json command = Json::array({Json::array({"/usr/sbin/sshd", Json::array({"/usr/sbin/sshd", "-D", "$"+input.optionVariable}), Json::array()})});
    Json pre = Json::array({Json::array({"/usr/sbin/sshd", Json::array({"/usr/sbin/sshd", "-t"}), Json::array()})});
    if(input.alt) {
        pre.insert(pre.begin(),Json::array({"/usr/bin/ssh-keygen",Json::array({"/usr/bin/ssh-keygen","-A"}),Json::array()}));
        if(value(launch,"Restart")!="always"||value(launch,"KillMode")!="process")unsupported("ALT stock restart/kill profile required");
    }
    if (value(launch, "ExecStartEx") != command || value(launch, "ExecStartPreEx") != pre ||
        !value(launch, "ExecConditionEx").empty() || !value(launch, "ExecStartPostEx").empty() ||
        !value(launch, "ExecStopEx").empty() || !value(launch, "ExecStopPostEx").empty())
        unsupported("SSH v1 requires stock platform ExecStart/Pre and no extra execution hooks");
    if (value(launch, "EnvironmentFiles") != Json::array({Json::array({input.environment, !input.alt})}) ||
        !value(launch, "Environment").empty() || !value(launch, "PassEnvironment").empty() ||
        !value(launch, "UnsetEnvironment").empty())
        unsupported("SSH v1 launch environment/drop-ins unsupported");
    const auto dropins = value(launch,"DropInPaths");
    if(!dropins.is_array() || dropins.size()>64) unsupported("unsupported SSH drop-in list");
    for(const auto& item:dropins) {
        const auto name=item.get<std::string>();
        const auto p=std::filesystem::path(name);
        if(p.parent_path()!=("/etc/systemd/system/"+input.unit+".d") || p.extension()!=".conf" ||
           p.lexically_normal().string()!=name) unsupported("unsupported SSH drop-in path");
        const auto expected=launch.find("launch.file:"+name);
        if(expected==launch.end()) unsupported("SSH drop-in source proof missing");
        auto file=d::openAbsolute(p,O_RDONLY);std::uint64_t budget=65536;
        const auto tree=d::readTree(file.get(),ControlledPathKind::File,budget);
        const auto& bytes=tree.files.at("");
        if(Json::parse(expected->second).at("file").back()!=fic::core::ContentDigest::sha256Hex(bytes))
            throw d::Failure(ActivationStatus::InterferenceDetected,"SSH drop-in source differs");
        detail::validateCompatibleDropIn(bytes);
        auto root=d::openAbsolute("/",O_PATH|O_DIRECTORY);budget=1024*1024;
        if(d::fingerprintUnitSource(root.get(),name,budget)!=expected->second)
            throw d::Failure(ActivationStatus::InterferenceDetected,"SSH drop-in changed during classification");
    }
    if (value(launch, "User") != "" || value(launch, "Group") != "" || !value(launch, "SupplementaryGroups").empty())
        unsupported("SSH v1 requires stock root service credentials");
    const auto fragment = value(launch, "FragmentPath").get<std::string>();
    if (fragment != "/usr/lib/systemd/system/"+input.unit && fragment != "/lib/systemd/system/"+input.unit)
        unsupported("SSH v1 requires canonical vendor service");
    validateManagerEnvironment(launch.at("launch.ManagerEnvironment"));
}
std::map<std::string,std::string> metadataIdentities(const detail::PersistentMetadata& state,
                                                     bool experimentalMixedReceipt = false) {
    std::map<std::string,std::string> result;
    for(const auto& [path,root]:state.roots) {
        // Directory rename changes timestamps, not its identity/authority.
        // Exact manifests still prove the complete file/negative-set membership.
        result[path]=fic::core::ContentDigest::sha256Hex(Json::array({root.mount,root.device,root.inode,root.mode,root.uid,root.gid}).dump());
        for(const auto& [name,st]:state.attributes.at(path)) {
            const auto file=name.empty()?path:(std::filesystem::path(path)/name).string();
            Json facts=Json::array({st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink});
            if (S_ISREG(st.st_mode)) {
                facts.push_back(st.st_size);
                facts.push_back(st.st_mtim.tv_sec);
                facts.push_back(st.st_mtim.tv_nsec);
                // Stock Debian SSSD restarts chown/chmod these inputs even
                // when ownership and mode already match. The mixed receipt
                // still binds their inode, protected metadata and exact bytes.
                const bool sssdInput = path == "/etc/sssd/sssd.conf" || path == "/etc/sssd/conf.d";
                if (!experimentalMixedReceipt || !sssdInput) {
                    facts.push_back(st.st_ctim.tv_sec);
                    facts.push_back(st.st_ctim.tv_nsec);
                }
            }
            // Prefix separates a root descriptor identity from its entry facts.
            result["entry:"+file]=fic::core::ContentDigest::sha256Hex(facts.dump());
        }
    }
    return result;
}
d::ServiceState admit(d::SystemdActivation& service
#ifdef FIC_ACTIVATOR_TESTING
    , const std::function<void()>& waiting = {}
#endif
) {
    while(true) {
        const auto state=service.current();validateLaunch(state.properties);
        const bool inactive=ubuntuSocket()&&state.at("ActiveState")=="inactive"&&state.at("SubState")=="dead"&&state.at("MainPID")=="0"&&state.at("Job").empty();
        const bool ready=inactive||detail::classifyServiceAdmission(state.at("ActiveState"),state.at("SubState"),state.at("Job"))==detail::ServiceAdmission::Ready;
        if(ready&&(!altService()||detail::AltSshServiceFlow::initiallyReady(state))) break;
#ifdef FIC_ACTIVATOR_TESTING
        if(waiting) waiting();
#endif
        std::this_thread::sleep_for(std::min(service.remaining(),std::chrono::milliseconds(50)));
    }
    auto ready=service.preflight();validateLaunch(ready.properties);return ready;
}
detail::RestartBudget restartBudget;
void awaitRestartBudget(d::SystemdActivation& service, const d::ServiceState& expected, bool reserve) {
    auto interval=value(expected.properties,"StartLimitIntervalUSec").get<std::uint64_t>();
    auto burst=value(expected.properties,"StartLimitBurst").get<std::uint64_t>();
    if(ubuntuSocket()) {
        const auto socket=d::readSshSocketContract(std::chrono::steady_clock::now()+service.remaining());
        const auto socketInterval=value(socket,"StartLimitIntervalUSec").get<std::uint64_t>();
        const auto socketBurst=value(socket,"StartLimitBurst").get<std::uint64_t>();
        interval=std::max(interval,socketInterval);burst=std::min(burst,socketBurst);
    }
    if(interval>30000000 || (interval && (!burst||burst>1024)))
        unsupported("SSH restart budget outside bounded supported profile (interval <=30s, burst 1..1024)");
    while(true) {
        const auto now=std::chrono::steady_clock::now();
        const auto next=restartBudget.availableAt(now,std::chrono::microseconds(interval),burst);
        if(next<=now) break;
        const auto remaining=service.remaining();
        std::this_thread::sleep_for(std::min({remaining,std::chrono::milliseconds(50),
            std::chrono::duration_cast<std::chrono::milliseconds>(next-now)+std::chrono::milliseconds(1)}));
    }
    const auto current=admit(service);
    if(current.properties!=expected.properties)
        throw d::Failure(ActivationStatus::InterferenceDetected,"SSH service changed while awaiting restart budget");
    if(reserve) restartBudget.record(std::chrono::steady_clock::now());
}
struct Capture : detail::PersistentMetadata {
    detail::InputBytes bytes;
};
Capture capture(const ActivationRequest& request, bool published = false, bool persistent = false) {
    Capture out; auto budget = request.maxSnapshotBytes; const auto mounts = d::readMountInfo();
    for (const auto& p : request.paths) {
        std::string error;
        if (!persistent && !fic::ssh::trustedSshInput(p.path, p.kind == ControlledPathKind::Directory, false, error)) unsupported("untrusted SSH reference input");
        if (!published) for (const auto& mount : mounts)
            if (mount.target == p.path || (p.kind == ControlledPathKind::Directory && d::below(mount.target, p.path))) unsupported("SSH input has existing/nested mount");
        auto fd = d::openAbsolute(p.path, O_RDONLY);
        if (!persistent) d::verifyTree(fd.get(), p, request.maxSnapshotBytes);
        const auto tree = d::readTree(fd.get(), p.kind, budget,p.debianPamAliases);
        for (const auto& [name, content] : tree.files)
            out.bytes.emplace(p.kind == ControlledPathKind::File ? p.path.string() : (p.path / name).string(), content);
        const auto root = d::identity(fd.get());
        const auto& st = tree.attributes.at("");
        if (root.device != st.st_dev || root.inode != st.st_ino || root.mode != st.st_mode ||
            root.uid != st.st_uid || root.gid != st.st_gid)
            throw d::Failure(ActivationStatus::InterferenceDetected, "SSH source changed during capture");
        auto visible = d::openAbsolute(p.path, O_PATH);
        const auto visibleIdentity = d::identity(visible.get());
        if (visibleIdentity.mount != root.mount || !d::sameObject(visibleIdentity, root))
            throw d::Failure(ActivationStatus::InterferenceDetected, "SSH source replaced during capture");
        out.roots.emplace(p.path.string(), root); out.attributes.emplace(p.path.string(), tree.attributes);
    }
    return out;
}
std::set<std::filesystem::path> pamModuleRoots(const fic::platform::PlatformProfile& platform) {
    std::set<std::filesystem::path> roots;
    if (!platform.ssh.sshMfaRequiredSupported) return roots;
    for (const auto& candidate : platform.pam.moduleDirectories) {
        std::error_code error;
        auto resolved = std::filesystem::canonical(candidate, error);
        if (error == std::errc::no_such_file_or_directory) continue;
        if (error) unsupported("unable to resolve SSH MFA PAM module directory");
        roots.insert(std::move(resolved));
    }
    if (roots.empty()) unsupported("SSH MFA PAM module directory unavailable");
    return roots;
}
void validateCaptured(const SshVerifiedActivationRequest& request, const Capture& observed,
                      const fic::identity::pam::PamSshMfaCandidate* candidate = nullptr) {
    // First-enable and release projections can carry the PAM closure
    // while verifying SSH semantics with MFA inactive.
    const bool hasModuleMappings = std::any_of(request.reference.paths.begin(), request.reference.paths.end(),
        [](const auto& input) { return input.pamModuleMappings; });
    const auto moduleRoots = request.mfa || hasModuleMappings
        ? pamModuleRoots(fic::platform::makeBuildPlatformProfile())
        : std::set<std::filesystem::path>{};
    for (const auto& input : request.reference.paths)
        if (input.pamModuleMappings != (moduleRoots.count(input.path) != 0))
            unsupported("SSH executable mappings are restricted to canonical PAM module directories");
    if(request.allowReleasedPortSet&&(request.intent!=SshActivationIntent::ConfigurationRelease||request.policies.count("ssh_port")))
        unsupported("released Port set is not a selected policy contract");
    const auto closure = detail::validateClosure(request.reference, observed.bytes, request.policies,
                                                  detail::inputProfile(), request.intent, request.mfa.has_value());
    for (const auto& [root, entries] : observed.attributes) {
        for (const auto& [name, st] : entries) {
            if (st.st_uid != 0 || (st.st_mode & 0022)) unsupported("SSH tree requires root-controlled metadata");
            const auto path = name.empty() ? root : (std::filesystem::path(root) / name).string();
            if (closure.hostKeys.count(path)) detail::requireSafePrivateHostKey(st);
            const auto input=detail::inputProfile();
            if((request.policies.count("ssh_port")||request.allowReleasedPortSet)&&S_ISREG(st.st_mode)&&
               (path==input.mainFile||path.rfind(input.fragments+"/",0)==0)&&st.st_nlink!=1)
                unsupported("SSH Port configuration hardlink aliases unsupported");
        }
    }
    const auto input=detail::inputProfile();
    const auto env = observed.bytes.find(input.environment);
    if (env == observed.bytes.end()) unsupported("explicit EnvironmentFile reference required");
    detail::validateEmptyOptions(env->second,input.optionVariable);
    if (request.mfa) {
        const auto coversDirectory = [&](const char* directory) {
            return std::any_of(request.reference.paths.begin(), request.reference.paths.end(),
                [directory](const auto& path) {
                    return path.kind == ControlledPathKind::Directory && path.path == directory;
                });
        };
        if (request.mfa->factor == fic::identity::pam::SshPamFactor::GoogleTotp &&
            !coversDirectory("/etc/security/fic-mfa"))
            unsupported("SSH MFA requires a closed TOTP registration directory");
        if (request.mfa->sssd && !coversDirectory("/etc/sssd/conf.d") &&
            !coversDirectory("/etc/sssd"))
            unsupported("SSH MFA requires a closed SSSD drop-in directory");
        std::string error;
        if (!fic::identity::pam::verifySshMfaInputs(fic::platform::makeBuildPlatformProfile(),
                request.mfa->sssd, request.mfa->faillock, observed.bytes, error, candidate, request.mfa->factor))
            throw d::Failure(ActivationStatus::UnsupportedConfiguration, error);
    }
}
// One bounded process-local receipt; it grants no persistent ownership and is
// discarded on any detected interference/failure. No cache survives daemon restart.
struct RuntimeReceipt {
    std::string reference;
    std::map<std::string,std::string> launch, policies;
};
RuntimeReceipt runtimeReceipt;
std::mutex receiptMutex;
std::string referenceIdentity(const SshVerifiedActivationRequest& request, const Capture& observed) {
    Json paths=Json::array();
    paths.push_back(Json{{"intent",static_cast<int>(request.intent)},{"released_port_set",request.allowReleasedPortSet}});
    if (request.mfa) {
        const auto& mfa = *request.mfa;
        paths.push_back(Json{{"mfa", true}, {"sssd", mfa.sssd},
            {"faillock", mfa.faillock ? static_cast<int>(*mfa.faillock) : -1}});
        if (mfa.factor == fic::identity::pam::SshPamFactor::ExperimentalV2)
            paths.back()["factor"] = "experimental-v2";
    }
    for(const auto& p:request.reference.paths) paths.push_back({p.path.string(),static_cast<int>(p.kind),p.sha256,p.manifest,p.directories,p.debianPamAliases,p.pamModuleMappings});
    auto boot=d::openAbsolute("/proc/sys/kernel/random/boot_id",O_RDONLY);
    // procfs virtual files have zero st_size; bounded descriptor read, no path fallback.
    char bytes[80]; const auto count=::read(boot.get(),bytes,sizeof(bytes));
    if(count<=0||count==static_cast<ssize_t>(sizeof(bytes))) unsupported("boot identity unavailable");
    auto binary=d::openAbsolute("/usr/sbin/sshd",O_RDONLY);
    const auto identity=d::identity(binary.get());std::uint64_t budget=16*1024*1024;
    const auto binaryTree=d::readTree(binary.get(),ControlledPathKind::File,budget);
    const bool experimentalMixed = request.mfa && request.mfa->sssd &&
        request.mfa->factor == fic::identity::pam::SshPamFactor::ExperimentalV2;
    return fic::core::ContentDigest::sha256Hex(Json({paths,metadataIdentities(observed,experimentalMixed),std::string(bytes,count),
        Json::array({identity.mount,identity.inode,identity.device,identity.mode,identity.uid,identity.gid}),
        fic::core::ContentDigest::sha256Hex(binaryTree.files.at(""))}).dump());
}
SshVerifiedActivationResult perform(const SshVerifiedActivationRequest& supplied
#ifdef FIC_ACTIVATOR_TESTING
    , const detail::AdapterTestHooks* tests = nullptr
#endif
) {
    const std::lock_guard<std::mutex> receiptLock(receiptMutex);
    SshVerifiedActivationRequest request=supplied;
    SshVerifiedActivationResult result;
    std::string receiptKey;
    // The stock sshd HUP path may re-exec without changing systemd's
    // InvocationID or MainPID. Re-establish MFA by verified activation.
    bool receiptEligible=!request.mfa&&!request.expectedService.empty()&&!request.observedMetadata.empty();
#ifdef FIC_ACTIVATOR_TESTING
    if(tests) receiptEligible=false;
#endif
    try {
        d::validateRequest(request.reference); detail::validatePolicies(request.policies,request.intent);
        if(request.allowReleasedPortSet&&(request.intent!=SshActivationIntent::ConfigurationRelease||request.policies.count("ssh_port")))
            unsupported("released Port set proof requires Port ownership release without selected Port");
        if(request.intent==SshActivationIntent::ConfigurationRelease&&!request.additionalPolicies.empty())
            unsupported("release requires all remaining selections as mandatory policies");
        for(auto it=request.additionalPolicies.begin();it!=request.additionalPolicies.end();) {
            try { detail::validatePolicies({*it}); ++it; }
            catch(const d::Failure&) { it=request.additionalPolicies.erase(it); }
        }
        for (const auto& p : request.reference.paths)
            if (p.kind != ControlledPathKind::File && p.kind != ControlledPathKind::Directory) unsupported("unsupported SSH reference object kind");
        const auto deadline = std::chrono::steady_clock::now() + request.reference.timeout;
        const auto profile = fic::platform::makeBuildPlatformProfile(); std::string error;
        if (!supportedProfile(profile.id) ||
            !fic::platform::validateHostCompatibility(profile, "/etc/os-release", error)) unsupported("SSH verified activation v1 supports Debian12/13, Ubuntu24/26 or ALT p11 only");
        d::SystemdActivation service(request.reference.unit, deadline, request.reference.paths,activationProfile());
        std::unique_ptr<detail::UbuntuSshSocketFlow> socket;
        if(ubuntuSocket())socket=std::make_unique<detail::UbuntuSshSocketFlow>(deadline,request.allowReleasedPortSet);
        auto launch=admit(service
#ifdef FIC_ACTIVATOR_TESTING
            , tests ? tests->admissionWait : std::function<void()>{}
#endif
        );
        std::unique_ptr<detail::AltSshServiceFlow> alt;
        if(altService())alt=std::make_unique<detail::AltSshServiceFlow>(launch,deadline,request.allowReleasedPortSet);
        const auto combined=[&](const d::ServiceState& state) {return socket?socket->combined(state):alt?detail::AltSshServiceFlow::combined(state,deadline):state.properties;};
        const auto admittedLaunch=combined(launch);
        if(!request.expectedService.empty()&&request.expectedService!=admittedLaunch)
            throw d::Failure(ActivationStatus::InterferenceDetected,"SSH service differs from caller admission proof");
        const auto observed = capture(request.reference); validateCaptured(request, observed);
        if(!request.observedMetadata.empty()&&request.observedMetadata!=metadataIdentities(observed))
            throw d::Failure(ActivationStatus::InterferenceDetected,"SSH input metadata differs from caller reference capture");
        if(receiptEligible) {
            receiptKey=referenceIdentity(request,observed);
            if(runtimeReceipt.reference==receiptKey && runtimeReceipt.launch==admittedLaunch) {
                // Accumulate only policy values already proved on this exact
                // runtime/input identity. New selections still require activation.
                const auto selected=request.policies;
                for(const auto& [id,expected]:runtimeReceipt.policies)
                    request.policies.emplace(id,expected);
                bool covered=true;
                for(const auto& [id,expected]:selected) {
                    const auto found=runtimeReceipt.policies.find(id);
                    if(found==runtimeReceipt.policies.end()||found->second!=expected) covered=false;
                }
                if(covered) {
                    const auto again=admit(service);
                    validateCaptured(request,capture(request.reference));
                    if(combined(again)!=admittedLaunch || referenceIdentity(request,capture(request.reference))!=receiptKey)
                        throw d::Failure(ActivationStatus::InterferenceDetected,"SSH receipt changed during recheck");
                    // Executable trust remains a live condition even for no-op.
                    if(!CommandHashStore::verifyHash("/usr/sbin/sshd",error)) unsupported("SSH executable trust not proven");
                    auto expectedBinary=d::openAbsolute("/usr/sbin/sshd",O_RDONLY);
                    struct stat processBinary{},diskBinary{};
                    if(::stat(("/proc/"+again.at("MainPID")+"/exe").c_str(),&processBinary)||
                       ::fstat(expectedBinary.get(),&diskBinary)||processBinary.st_dev!=diskBinary.st_dev||processBinary.st_ino!=diskBinary.st_ino)
                        throw d::Failure(ActivationStatus::InterferenceDetected,"SSH receipt process executable changed");
                    result.runtimeEvidence={{"unit",request.reference.unit},{"InvocationID",again.at("InvocationID")},{"MainPID",again.at("MainPID")}};
                    result.status=SshActivationStatus::Success;
                    result.inputs=result.semantics=result.persistent=ProofState::Proven;
                    result.activation.status=result.activation.primaryStatus=ActivationStatus::Success;
                    result.activation.readinessConfirmed=true;
                    result.diagnostic="current verified runtime receipt; no restart";
                    return result;
                }
            }
        }
        fic::platform::PlatformExecutableResolver resolver(profile.executables);
        std::filesystem::path binary;
        if (!resolver.resolve(fic::platform::ExecutableId::Sshd, binary, error) || binary != "/usr/sbin/sshd" ||
            !CommandHashStore::verifyHash(binary, error)) unsupported("SSH executable trust not proven");
        auto executable = d::openAbsolute(binary, O_RDONLY); const auto binaryIdentity = d::identity(executable.get());
        auto checkBinary = [&] {
            auto current = d::openAbsolute(binary, O_RDONLY);
            if (!d::sameObject(d::identity(current.get()), binaryIdentity) || !CommandHashStore::verifyHash(binary, error))
                throw d::Failure(ActivationStatus::InterferenceDetected, "SSH executable changed");
        };
        const auto input=detail::inputProfile();
        SshRuntimeOptions options; options.configPath = input.mainFile; options.includeBasePath = input.base;
        options.requireTrustedInputs = true; options.useLaunchArguments = true;
        SshRuntime runtime(options, resolver, [&](const std::string& path, const std::vector<std::string>& args, const ProcessOptions& original) {
            auto bounded = original; bounded.timeout = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            bounded.maxOutputBytes = 1024 * 1024; bounded.clearEnvironment = true;
            bounded.environment = {{"LANG", "C"}, {"LC_ALL", "C"}};
            if (bounded.timeout.count() <= 0) throw d::Failure(ActivationStatus::TimedOut, "SSH proof deadline exceeded");
            return VerifiedProcessExecutor::execute(path, args, bounded);
        });
        const auto semantics = [&] {
            checkBinary();
            if (request.mfa) {
                const auto result = runtime.mfaConfigurationCompliance();
                if (result.compliance != SshCompliance::Compliant)
                    throw d::Failure(result.compliance == SshCompliance::NonCompliant
                        ? ActivationStatus::UnsupportedConfiguration : ActivationStatus::SnapshotFailed,
                        result.error);
            }
            if ((request.policies.count("ssh_port")||request.allowReleasedPortSet)&&!runtime.validateSyntax(error))throw SemanticFailure(false);
            if (!runtime.validateConfiguration(error)) throw SemanticFailure(false);
            for (const auto& [id, expected] : request.policies) {
                auto verified = runtime.policyValueCompliance(sshPolicyDirectiveKeyword(id), expected);
                if (verified.compliance != SshCompliance::Compliant)
                    throw SemanticFailure(verified.compliance == SshCompliance::NonCompliant);
            }
            checkBinary();
        };
        if(socket) {detail::UbuntuSshSocketFlow::prepareRuntimeDirectory();detail::UbuntuSshSocketFlow::effectiveEndpoints(runtime,request.allowReleasedPortSet);}
        if(alt)detail::listener::effectiveEndpoints(runtime,request.allowReleasedPortSet);
        semantics();
        d::ActivationProof proof;
        proof.propagation = d::PublicationPropagationPolicy::AllowKnownShared;
        proof.profile=activationProfile();
        if(alt)proof.altSshReadiness=[&](const auto& state,auto limit) {return alt->readyCandidate(state,limit);};
        if(socket)proof.sshSocketActivation=[&](auto) {socket->activate(runtime,service,launch);};
        proof.expectedConfiguration = launch.properties;
        for (const auto* key : {"ActiveState", "SubState", "MainPID", "InvocationID", "Job", "Result"}) proof.expectedConfiguration.erase(key);
        proof.sourceRoots = observed.roots; proof.sourceAttributes = observed.attributes;
        bool publishedProof = false, runtimeProof = false;
        auto provenPolicies=request.policies;
        std::string promotedInvocation, promotedPid;
        proof.published = [&](auto) {
            const auto protectedInputs=capture(request.reference,true);
            validateCaptured(request, protectedInputs); semantics();
            for(const auto& [id,expected]:request.additionalPolicies) {
                if(request.policies.count(id)) continue;
                try {
                    auto candidate=request;candidate.policies={{id,expected}};
                    validateCaptured(candidate,protectedInputs);
                    if(runtime.policyValueCompliance(sshPolicyDirectiveKeyword(id),expected).compliance==SshCompliance::Compliant)
                        provenPolicies[id]=expected;
                } catch(const d::Failure&) { /* Optional selections cannot fail this policy. */ }
            }
            if(alt)alt->published(runtime);
            checkBinary(); publishedProof = true;
        };
        proof.ready = [&](const d::ServiceState& ready, auto) {
            if (std::chrono::steady_clock::now() >= deadline) throw d::Failure(ActivationStatus::TimedOut, "SSH proof deadline exceeded");
            checkBinary(); struct stat actual{}, expected{};
            if (::stat(("/proc/" + ready.at("MainPID") + "/exe").c_str(), &actual) || ::fstat(executable.get(), &expected) ||
                actual.st_dev != expected.st_dev || actual.st_ino != expected.st_ino)
                throw d::Failure(ActivationStatus::InterferenceDetected, "ready service executable differs from verified SSH binary");
            promotedInvocation=ready.at("InvocationID");promotedPid=ready.at("MainPID");
            result.runtimeEvidence={{"unit",request.reference.unit},{"InvocationID",promotedInvocation},{"MainPID",promotedPid}};
            if(socket)socket->ready(ready);
            if(alt)alt->ready(ready);
            runtimeProof = true;
        };
#ifdef FIC_ACTIVATOR_TESTING
        if (tests && tests->beforeActivation) tests->beforeActivation();
#endif
        // MFA always re-verifies the listener. Its mandatory restarts still
        // share the same service start-limit budget as receipt-eligible calls.
        if (receiptEligible || request.mfa) awaitRestartBudget(service,launch,true);
        auto activationRequest = request.reference;
        activationRequest.timeout = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (activationRequest.timeout.count() <= 0) throw d::Failure(ActivationStatus::TimedOut, "SSH proof deadline exceeded");
        result.activationAttempted = true;
#ifdef FIC_ACTIVATOR_TESTING
        if (tests) result.activation = d::activateWithProofForTests(activationRequest, proof, tests->activation);
        else
#endif
        result.activation = d::activateWithProof(activationRequest, proof);
        result.status = SshActivationStatus::ActivationFailed;
        if (result.activation.primaryStatus == ActivationStatus::Success && publishedProof && runtimeProof) {
            result.inputs = result.semantics = ProofState::Proven;
        }
        result.persistent = detail::persistentProof(observed,
            [&] { return capture(request.reference, false, true); },
            [&](const Capture& current) { validateCaptured(request, current); });
        if (result.activation.success() && result.inputs == ProofState::Proven && result.semantics == ProofState::Proven) {
            const auto finalState=service.current();
            service.confirm(finalState);
            if(finalState.at("InvocationID")!=promotedInvocation || finalState.at("MainPID")!=promotedPid)
                throw d::Failure(ActivationStatus::InterferenceDetected,"SSH runtime identity changed after activation/cleanup");
            result.status = result.persistent == ProofState::Proven ? SshActivationStatus::Success :
                result.persistent == ProofState::NonCompliant ? SshActivationStatus::RuntimeActivatedButPersistentDrift : SshActivationStatus::ActivationFailed;
        }
        result.diagnostic = result.activation.diagnostic;
        if(result.success()) {
#ifdef FIC_ACTIVATOR_TESTING
            if(tests&&tests->beforeFinalConfirmation) tests->beforeFinalConfirmation();
#endif
            const auto receiptState=service.current();
            service.confirm(receiptState);
            if(receiptState.at("InvocationID")!=promotedInvocation||receiptState.at("MainPID")!=promotedPid)
                throw d::Failure(ActivationStatus::InterferenceDetected,"runtime changed before receipt publication");
            if(socket)socket->confirm(receiptState);
            if(alt)alt->confirm(receiptState);
            if(request.mfa) {
                const auto current = capture(request.reference, false, true);
                validateCaptured(request, current);
                detail::requireStableMetadata(observed, current);
                result.runtimeEvidence["mfa_reference"] = referenceIdentity(request, current);
                if (request.mfa->factor == fic::identity::pam::SshPamFactor::ExperimentalV2) {
                    // The receipt hashes the operation as well as the live inputs.
                    // Ordinary policies and Port release use distinct intents.
                    if (request.allowReleasedPortSet) result.runtimeEvidence["mfa_intent"] = "release-port";
                    else if (request.intent == SshActivationIntent::SelectedPolicies)
                        result.runtimeEvidence["mfa_intent"] = "selected";
                    const auto listeners = detail::listener::ownedListeners(
                        static_cast<unsigned>(std::stoul(promotedPid)));
                    if (listeners.empty()) unsupported("experimental SSH MFA listener set is empty");
                    result.runtimeEvidence["mfa_listeners"] =
                        fic::core::ContentDigest::sha256Hex(Json(listeners).dump());
                    if (socket) result.runtimeEvidence["mfa_socket"] = socket->runtimeIdentity(receiptState);
                }
            }
            if(receiptEligible) runtimeReceipt={receiptKey,combined(receiptState),provenPolicies};
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            result.status = SshActivationStatus::ActivationFailed;
            result.persistent = ProofState::NotProven;
            result.diagnostic = "runtime outcome preserved; persistent proof deadline exceeded";
        }
    } catch (const SemanticFailure& e) {
        result.status=result.activationAttempted?SshActivationStatus::ActivationFailed:SshActivationStatus::Refused;
        result.semantics = e.mismatch ? ProofState::NonCompliant : ProofState::NotProven;
        result.diagnostic = e.mismatch ? "NonCompliant: selected SSH effective values differ" :
            "Unknown: selected SSH syntax/semantics proof unavailable";
    } catch (const d::Failure& e) {
        result.status=result.activationAttempted?SshActivationStatus::ActivationFailed:SshActivationStatus::Refused;
        result.diagnostic = std::string(activationStatusName(e.status))+": "+e.what();
        if (e.status == ActivationStatus::UnsupportedConfiguration) result.semantics = ProofState::Unsupported;
    } catch (...) {
        result.status=result.activationAttempted?SshActivationStatus::ActivationFailed:SshActivationStatus::Refused;
        result.diagnostic = "Unknown: SSH proof unavailable";
    }
    if (result.activation.status == ActivationStatus::CleanupFailed) {
        const auto additional = result.diagnostic;
        result.diagnostic = activationDiagnostic(result.activation);
        if (!additional.empty() && additional != result.activation.diagnostic)
            result.diagnostic += "; SSH diagnostic=" + additional;
    }
    if(!result.success()) runtimeReceipt={};
    return result;
}
} // namespace
detail::ServiceAdmission detail::classifyServiceAdmission(const std::string& active,
    const std::string& substate,const std::string& job) {
    if(active=="active"&&substate=="running"&&job.empty())return ServiceAdmission::Ready;
    if(active=="activating"||active=="deactivating"||active=="reloading"||
       (active=="inactive"&&!job.empty()))return ServiceAdmission::Wait;
    throw d::Failure(ActivationStatus::ReadinessUnconfirmed,"SSH RuntimeNotReady: inactive/failed/unsupported runtime; no configuration mutation");
}
void detail::validateLaunchProfile(const std::map<std::string, std::string>& launch,const detail::InputProfile& profile,bool socketProfile) { validateLaunch(launch,profile,socketProfile); }
std::map<std::string,std::string> SshVerifiedActivationAdapter::serviceAdmission() {
    const std::lock_guard<std::mutex> receiptLock(receiptMutex);
    const auto profile=fic::platform::makeBuildPlatformProfile();std::string error;
    if(::geteuid()!=0||!supportedProfile(profile.id)||
       !fic::platform::validateHostCompatibility(profile,"/etc/os-release",error))unsupported("SSH admission supports root on Debian12/13, Ubuntu24/26 or ALT p11 only");
    // The generic environment contract requires a real reference, even for
    // readonly admission. Do not satisfy it with a placeholder digest.
    const auto input=detail::inputProfile();
    if(!fic::ssh::trustedSshInput(input.environment,false,false,error))unsupported("untrusted SSH EnvironmentFile");
    auto env=d::openAbsolute(input.environment,O_RDONLY);std::uint64_t budget=65536;
    const auto tree=d::readTree(env.get(),ControlledPathKind::File,budget);
    const auto& content=tree.files.at("");detail::validateEmptyOptions(content,input.optionVariable);
    std::vector<ControlledPath> targets{{input.environment,ControlledPathKind::File,fic::core::ContentDigest::sha256Hex(content),{}}};
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(60);
    d::SystemdActivation service(input.unit,deadline,targets,activationProfile());
    const auto ready=admit(service);awaitRestartBudget(service,ready,false);
    if(ubuntuSocket())return detail::UbuntuSshSocketFlow(deadline).combined(ready);
    if(altService())return detail::AltSshServiceFlow::combined(ready,deadline);
    return ready.properties;
}
void SshVerifiedActivationAdapter::prepareIncidentRestoreProbe() {
    if (!detail::inputProfile().debian13)
        unsupported("Incident SSH restore probe requires Debian 13");
    detail::UbuntuSshSocketFlow::prepareRuntimeDirectory();
}
void SshVerifiedActivationAdapter::prepareRuntimeProbe(const SshVerifiedActivationRequest& request) {
    if(!ubuntuSocket()&&!altService())return;
    if(request.expectedService!=serviceAdmission())throw d::Failure(ActivationStatus::InterferenceDetected,"SSH launch changed before runtime probe");
    const auto observed=capture(request.reference);validateCaptured(request,observed);
    if(request.observedMetadata!=metadataIdentities(observed))throw d::Failure(ActivationStatus::InterferenceDetected,"SSH inputs changed before runtime probe");
    std::string error;if(!CommandHashStore::verifyHash("/usr/sbin/sshd",error))unsupported("SSH executable trust unproven");
    if(ubuntuSocket())detail::UbuntuSshSocketFlow::prepareRuntimeDirectory();
    const auto profile=fic::platform::makeBuildPlatformProfile();
    fic::platform::PlatformExecutableResolver resolver(profile.executables);
    const auto input=detail::inputProfile();
    SshRuntimeOptions options;options.configPath=input.mainFile;options.includeBasePath=input.base;
    options.requireTrustedInputs=true;options.useLaunchArguments=true;
    SshRuntime runtime(options,resolver);
    detail::listener::effectiveEndpoints(runtime);
}
static SshVerifiedActivationRequest captureSshReference(
    const std::map<std::string,std::string>& policies,const std::string& expectedMainSha,SshActivationIntent intent,
    const SshMfaReference* mfa, bool firstMfaActivation) {
    if(::geteuid()!=0||!fic::core::ContentDigest::isCanonicalSha256Hex(expectedMainSha))
        unsupported("trusted reference requires root and explicit expected main-file identity");
    detail::validatePolicies(policies,intent);
    const auto profile=fic::platform::makeBuildPlatformProfile();std::string error;
    if(!supportedProfile(profile.id)||
       !fic::platform::validateHostCompatibility(profile,"/etc/os-release",error))
        unsupported("trusted SSH reference supports Debian12/13, Ubuntu24/26 or ALT p11 only");
    SshVerifiedActivationRequest out;out.intent=intent;out.policies=policies;out.reference.unit=detail::inputProfile().unit;
    if (mfa && !firstMfaActivation) out.mfa=mfa->requirement;
    out.reference.timeout=std::chrono::seconds(60);
    detail::InputBytes bytes;detail::PersistentMetadata initial;
    std::uint64_t budget=out.reference.maxSnapshotBytes;
    const auto add=[&](const std::filesystem::path& path,ControlledPathKind kind) {
        if(!fic::ssh::trustedSshInput(path,kind==ControlledPathKind::Directory,false,error))
            unsupported("untrusted SSH reference source");
        auto fd=d::openAbsolute(path,O_RDONLY);
        const auto tree=d::readTree(fd.get(),kind,budget);
        initial.roots.emplace(path.string(),d::identity(fd.get()));
        initial.attributes.emplace(path.string(),tree.attributes);
        ControlledPath input;input.path=path;input.kind=kind;
        for(const auto& [relative,content]:tree.files) {
            const auto name=kind==ControlledPathKind::File?path.string():(path/relative).string();
            if(!bytes.emplace(name,content).second)unsupported("duplicate SSH reference input");
            const auto digest=fic::core::ContentDigest::sha256Hex(content);
            if(kind==ControlledPathKind::File)input.sha256=digest;
            else input.manifest.emplace(relative,digest);
        }
        out.reference.paths.push_back(std::move(input));
    };
    const auto input=detail::inputProfile();
    add(input.mainFile,ControlledPathKind::File);
    if(fic::core::ContentDigest::sha256Hex(bytes.at(input.mainFile))!=expectedMainSha)
        throw d::Failure(ActivationStatus::ChecksumMismatch,"main SSH source differs from caller-authorized state");
    struct stat fragments{};
    if(::lstat(input.fragments.c_str(),&fragments)==0) add(input.fragments,ControlledPathKind::Directory);
    else if(errno!=ENOENT||!input.alt) unsupported("SSH fragment directory unavailable");
    add(input.environment,ControlledPathKind::File);
    const auto keys=detail::discoverHostKeys(out.reference,bytes,policies,intent,out.mfa.has_value());
    for(const auto& key:keys) {add(key,ControlledPathKind::File);add(key+".pub",ControlledPathKind::File);}
    if (mfa) {
        auto pam=out.reference;
        pam.paths=mfa->pamInputs;
        d::validateRequest(pam);
        out.reference.paths.insert(out.reference.paths.end(),pam.paths.begin(),pam.paths.end());
        d::validateRequest(out.reference);
        const auto authorized=capture(pam);
        if (firstMfaActivation &&
            (authorized.bytes.count("/etc/pam.d/fic-sshd-mfa") ||
             authorized.bytes.count("/etc/pam.d/fic-mfa-ssh-auth")))
            unsupported("first SSH MFA reference has an existing PAM target");
        initial.roots.insert(authorized.roots.begin(),authorized.roots.end());
        initial.attributes.insert(authorized.attributes.begin(),authorized.attributes.end());
    }
    // Re-read through the actual adapter's metadata/manifest checks. A changed
    // source is refused; discovery is never authority to bless later bytes.
    const auto observed=capture(out.reference);
    detail::requireStableMetadata(initial,observed);validateCaptured(out,observed);
    d::validatePublicationEnvironment(out.reference, nullptr, d::PublicationPropagationPolicy::AllowKnownShared);
    out.observedMetadata=metadataIdentities(observed);
    return out;
}

SshVerifiedActivationRequest SshVerifiedActivationAdapter::captureReference(
    const std::map<std::string, std::string>& policies, const std::string& expectedMainSha,
    SshActivationIntent intent, const SshMfaReference* mfa) {
    return captureSshReference(policies, expectedMainSha, intent, mfa, false);
}

SshVerifiedActivationRequest SshVerifiedActivationAdapter::captureFirstMfaReference(
    const std::map<std::string, std::string>& policies, const std::string& expectedMainSha,
    const SshMfaReference& mfa) {
    if (!detail::inputProfile().sshMfa) unsupported("first SSH MFA activation unavailable on this platform");
    return captureSshReference(policies, expectedMainSha, SshActivationIntent::ConfigurationRelease, &mfa, true);
}

SshMfaReference SshVerifiedActivationAdapter::captureMfaPamSources(
    const SshVerifiedActivationRequest::MfaRequirement& requirement) {
    using Path = std::filesystem::path;
    using Kind = ControlledPathKind;
    const auto platform = fic::platform::makeBuildPlatformProfile();
    if (!platform.ssh.sshMfaRequiredSupported || platform.pam.configDirectories.empty() ||
        (platform.id != "debian-13" && (!platform.pam.experimentalSystemMfaLocal ||
         requirement.factor != fic::identity::pam::SshPamFactor::ExperimentalV2)))
        unsupported("unsupported SSH MFA PAM source capture");
    SshMfaReference result{requirement, {}};
    std::uint64_t budget = ActivationRequest{}.maxSnapshotBytes;
    const auto add = [&](const Path& path, Kind kind, bool pamModuleMappings = false) {
        std::string error;
        if (!fic::ssh::trustedSshInput(path, kind == Kind::Directory, false, error))
            throw d::Failure(ActivationStatus::UnsupportedConfiguration, error);
        auto fd = d::openAbsolute(path, O_RDONLY);
        const auto tree = d::readTree(fd.get(), kind, budget,path=="/etc/pam.d");
        ControlledPath input;
        input.path = path;
        input.kind = kind;
        input.debianPamAliases=path=="/etc/pam.d";
        input.pamModuleMappings = pamModuleMappings;
        for (const auto& [name, content] : tree.files) {
            const auto digest = fic::core::ContentDigest::sha256Hex(content);
            if (kind == Kind::File) input.sha256 = digest;
            else input.manifest.emplace(name, digest);
        }
        if (kind == Kind::Directory)
            for (const auto& [name, metadata] : tree.attributes)
                if (!name.empty() && S_ISDIR(metadata.st_mode)) input.directories.insert(name);
        result.pamInputs.push_back(std::move(input));
    };
    add(platform.pam.configDirectories.front(), Kind::Directory);
    for (const auto& root : pamModuleRoots(platform))
        add(root, Kind::Directory, true);
    if (requirement.factor == fic::identity::pam::SshPamFactor::GoogleTotp)
        add("/etc/security/fic-mfa", Kind::Directory);
    add("/etc/passwd", Kind::File);
    add("/etc/nsswitch.conf", Kind::File);
    if (requirement.faillock) add("/etc/security/faillock.conf", Kind::File);
    if (requirement.sssd) {
        add("/etc/sssd/sssd.conf", Kind::File);
        add("/etc/sssd/conf.d", Kind::Directory);
    }
    return result;
}
SshPortSourceMap SshVerifiedActivationAdapter::capturePortSources(const std::string& mainSha,
    const std::set<std::string>& previouslyOwnedFiles,const SshMfaReference* mfa) {
    SshPortSourceMap out;
    out.reference=captureReference({},mainSha,SshActivationIntent::ConfigurationRelease,mfa);
    const auto observed=capture(out.reference.reference);validateCaptured(out.reference,observed);
    out.graph=detail::validateClosure(out.reference.reference,observed.bytes,{},detail::inputProfile(),
                                      SshActivationIntent::ConfigurationRelease,out.reference.mfa.has_value());
    std::set<std::string> paths(out.graph.order.begin(),out.graph.order.end());
    const auto profile=detail::inputProfile();
    for(const auto& path:previouslyOwnedFiles) {
        const std::filesystem::path file(path),root(profile.fragments);
        const auto relative=file.lexically_relative(root);
        if(path!=file.lexically_normal().string()||relative.empty()||relative.is_absolute()||*relative.begin()==".."||
           path.rfind(profile.fragments+"/",0)!=0||!observed.bytes.count(path))
            unsupported("recorded SSH wrapper file is outside current trusted coverage or absent");
        paths.insert(path);
    }
    std::set<std::pair<dev_t,ino_t>> identities;
    for(const auto& path:paths) {
        AtomicTargetState state;std::string error;auto file=d::openAbsolute(path,O_RDONLY);struct stat info{};
        if(::fstat(file.get(),&info))throw d::Failure(ActivationStatus::InterferenceDetected,"Port source descriptor unavailable");
        if(info.st_nlink!=1)unsupported("SSH Port source has untrusted hardlink aliases");
        if(!AtomicFileWriter::captureTargetState(path,state,&error)||
           info.st_dev!=state.identity.device||info.st_ino!=state.identity.inode||state.content!=observed.bytes.at(path)||
           !identities.emplace(state.identity.device,state.identity.inode).second)
            throw d::Failure(ActivationStatus::InterferenceDetected,"SSH Port physical source identity changed/aliased");
        out.files.emplace(path,std::move(state));
    }
    const auto final=captureReference({},mainSha,SshActivationIntent::ConfigurationRelease,mfa);
    if(!sameInputGeneration(out.reference,final,false))
        throw d::Failure(ActivationStatus::InterferenceDetected,"SSH Port graph changed during source mapping");
    return out;
}
namespace {
void replaceInputDigest(ActivationRequest& request,const std::string& path,const std::string& sha) {
    for(auto& root:request.paths) {
        if(root.kind==ControlledPathKind::File&&root.path==path){root.sha256=sha;return;}
        if(root.kind==ControlledPathKind::Directory) {
            const auto relative=std::filesystem::path(path).lexically_relative(root.path).string();
            auto found=root.manifest.find(relative);if(found!=root.manifest.end()){found->second=sha;return;}
        }
    }
    unsupported("authorized SSH Port mutation outside captured input set");
}
std::vector<std::string> foreignPortProjection(const std::string& bytes,bool main) {
    std::vector<std::string> lines;std::istringstream input(bytes);std::string line;
    while(std::getline(input,line))lines.push_back(line);
    SshManagedModel model;std::string error;
    if(parseSshManagedModel(lines,model,error)!=SshManagedParseStatus::Ok||(!main&&model.blockPresent))unsupported("invalid SSH Port mutation markers");
    if(main)for(const auto& block:model.policies)if(block.name=="ssh_port") {
        const auto parsed=parseSshConfigLine(block.directiveLine);
        if(!parsed.ok||normalizeSshKeyword(parsed.directive.keyword)!="port")unsupported("invalid owned Port assignment");
        bool removed=false;if(!removeSshManagedPolicyBlock(lines,"ssh_port",block.directiveLine,removed,error))unsupported(error.c_str());
    }
    std::vector<std::string> ids;for(const auto& wrapper:model.disabled)if(wrapper.policy=="ssh_port")ids.push_back(wrapper.mutationId);
    bool restored=false;if(!restoreSshDisabledLines(lines,"ssh_port",ids,restored,error))unsupported(error.c_str());
    return lines;
}
}
void SshVerifiedActivationAdapter::validatePortPlan(const SshPortSourceMap& source,
    const std::map<std::string,std::string>& targets,const std::map<std::string,std::string>& policies,SshActivationIntent intent) {
    const auto observed=capture(source.reference.reference);validateCaptured(source.reference,observed);
    if(source.reference.observedMetadata!=metadataIdentities(observed))unsupported("Port plan source metadata changed");
    auto projected=observed;auto request=source.reference;request.policies=policies;request.intent=intent;
    const auto main=detail::inputProfile().mainFile;
    for(const auto& [path,content]:targets) {
        if(!source.files.count(path)||foreignPortProjection(source.files.at(path).content,path==main)!=foreignPortProjection(content,path==main)||
           (!content.empty()&&content.back()=='\n')!=(!source.files.at(path).content.empty()&&source.files.at(path).content.back()=='\n'))
            unsupported("SSH Port plan changes foreign bytes or EOF framing");
        projected.bytes.at(path)=content;replaceInputDigest(request.reference,path,fic::core::ContentDigest::sha256Hex(content));
    }
    // This is bounded structural preflight, not native execution over old Includes.
    validateCaptured(request,projected);
    const auto graph=detail::validateClosure(request.reference,projected.bytes,policies,detail::inputProfile(),
                                             intent,request.mfa.has_value());
    if(intent==SshActivationIntent::SelectedPolicies) {
        std::size_t count=0;for(const auto& path:graph.order)if(auto found=graph.globalPorts.find(path);found!=graph.globalPorts.end())count+=found->second.size();
        if(count!=1||!graph.globalPorts.count(main))unsupported("Port target must have exactly one effective global source");
    }
}
bool SshVerifiedActivationAdapter::sameAuthorizedPortGeneration(const SshVerifiedActivationRequest& before,
    const SshVerifiedActivationRequest& after,const std::map<std::string,AtomicTargetState>& installed) {
    try {
        auto expected=before;auto actual=after;
        // Planning uses release semantics to inspect foreign Ports; final capture
        // re-applies the real selected/release semantics independently.
        expected.policies=actual.policies;expected.intent=actual.intent;expected.allowReleasedPortSet=actual.allowReleasedPortSet;
        for(const auto& [path,state]:installed) {
            if(!AtomicFileWriter::targetStateMatches(path,state))return false;
            replaceInputDigest(expected.reference,path,fic::core::ContentDigest::sha256Hex(state.content));
            expected.observedMetadata.erase(path);actual.observedMetadata.erase(path);
            expected.observedMetadata.erase("entry:"+path);actual.observedMetadata.erase("entry:"+path);
        }
        return sameInputGeneration(expected,actual,false);
    } catch(const std::exception&){return false;}
}
#ifdef FIC_ACTIVATOR_TESTING
namespace { thread_local const detail::AdapterTestHooks* policyTestHooks=nullptr; }
#endif
namespace {
SshReleaseAdmission releaseAdmissionImpl(const SshVerifiedActivationRequest& request) {
    if(request.intent!=SshActivationIntent::ConfigurationRelease||!request.additionalPolicies.empty())
        unsupported("explicit mandatory configuration release required");
    const auto profile=fic::platform::makeBuildPlatformProfile();std::string error;
    if(::geteuid()!=0||!supportedProfile(profile.id)||!fic::platform::validateHostCompatibility(profile,"/etc/os-release",error))
        unsupported("unsupported SSH release caller/platform");
    detail::validatePolicies(request.policies,request.intent);
    const auto observed=capture(request.reference);validateCaptured(request,observed);
    if(request.observedMetadata.empty()||request.observedMetadata!=metadataIdentities(observed))
        throw d::Failure(ActivationStatus::InterferenceDetected,"release input metadata differs from authorized reference");
    const auto deadline=std::chrono::steady_clock::now()+request.reference.timeout;
    const auto references=d::retainSshUnitsForValidation(activationProfile(),deadline);
    d::SystemdActivation service(request.reference.unit,deadline,request.reference.paths,activationProfile());
    auto state=service.preflightSnapshotValidation();
    bool stopped=state.at("ActiveState")=="inactive";
    if(ubuntuSocket()) {
        const auto socket=d::readSshSocketContract(deadline);
        if(value(socket,"ActiveState")!="inactive")stopped=false;
        else if(state.at("ActiveState")!="inactive")
            unsupported("unsupported active service with inactive Ubuntu socket");
    }
    validateLaunch(state.properties,detail::inputProfile(),ubuntuSocket(),stopped);
    SshReleaseAdmission result;result.offline=stopped;result.unitReferences=references;
    if(stopped) {
        if(ubuntuSocket())detail::UbuntuSshSocketFlow::requireOffline(deadline);
        else if(altService())detail::AltSshServiceFlow::requireOffline(deadline);
        result.service=state.properties;
        if(ubuntuSocket())for(const auto& [key,text]:d::readSshSocketContract(deadline))result.service.emplace("socket:"+key,text);
    } else {
        state=admit(service);awaitRestartBudget(service,state,false);
        result.service=ubuntuSocket()?detail::UbuntuSshSocketFlow(deadline).combined(state):
            altService()?detail::AltSshServiceFlow::combined(state,deadline):state.properties;
    }
    return result;
}
}
SshReleaseAdmission SshVerifiedActivationAdapter::releaseAdmission(const SshVerifiedActivationRequest& request) {
    const std::lock_guard<std::mutex> lock(receiptMutex);return releaseAdmissionImpl(request);
}
SshReleaseAdmission SshVerifiedActivationAdapter::admitMfaPlan(SshVerifiedActivationRequest& request, bool preserveSessions) {
    const std::lock_guard<std::mutex> lock(receiptMutex);
    if (!detail::inputProfile().sshMfa || request.intent != SshActivationIntent::ConfigurationRelease)
        unsupported("MFA plan admission requires an explicit supported transition");
    const auto captured = capture(request.reference);
    validateCaptured(request, captured);
    const auto metadata = metadataIdentities(captured);
    if (!request.observedMetadata.empty() && request.observedMetadata != metadata)
        throw d::Failure(ActivationStatus::InterferenceDetected, "MFA plan input metadata changed");
    request.observedMetadata = metadata;
    auto admission = releaseAdmissionImpl(request);
    if (admission.offline) unsupported("MFA plan requires an active SSH service");
    if (preserveSessions && value(admission.service, "KillMode") != "process")
        unsupported("SSH MFA requires KillMode=process");
    return admission;
}
static SshConfigurationValidationResult validateProjectedPlan(
    const SshVerifiedActivationRequest& request,const SshReleaseAdmission& expected,const std::string& plannedMain,
    const std::optional<SshVerifiedActivationRequest::MfaRequirement>* proposed,
    const fic::identity::pam::PamSshMfaCandidate* pamCandidate = nullptr) {
    const std::lock_guard<std::mutex> lock(receiptMutex);
    SshConfigurationValidationResult result;
    try {
        if(plannedMain.size()>request.reference.maxSnapshotBytes||plannedMain.find('\0')!=std::string::npos)
            unsupported("planned main exceeds bounded SSH snapshot grammar");
        const auto deadline=std::chrono::steady_clock::now()+request.reference.timeout;
        if(!expected.unitReferences)unsupported("release unit reference lifetime absent");
        d::verifySshUnitReferences(*expected.unitReferences,deadline);
        const auto admitted=releaseAdmissionImpl(request);
        if(admitted.offline!=expected.offline||admitted.service!=expected.service)
            throw d::Failure(ActivationStatus::InterferenceDetected,"release service changed before planned validation");
        const auto observed=capture(request.reference);validateCaptured(request,observed);
        const auto input=detail::inputProfile();
        auto planned=request;
        if (proposed) {
            if (!input.sshMfa || expected.offline || (!planned.mfa && !*proposed))
                unsupported("MFA transition requires authorized inputs and active SSH runtime");
            planned.mfa = *proposed;
        } else if (planned.mfa && expected.offline) {
            unsupported("required SSH MFA has no verified runtime");
        }
        for(auto& path:planned.reference.paths)if(path.path==input.mainFile)
            path.sha256=fic::core::ContentDigest::sha256Hex(plannedMain);
        if (pamCandidate) {
            if (!planned.mfa || request.mfa)
                unsupported("projected PAM files require a first SSH MFA activation");
            const auto& platform = fic::platform::makeBuildPlatformProfile();
            if (platform.pam.configDirectories.empty()) unsupported("no primary PAM configuration directory");
            const auto root = platform.pam.configDirectories.front();
            auto directory = std::find_if(planned.reference.paths.begin(), planned.reference.paths.end(),
                [&](const auto& path) { return path.path == root && path.kind == ControlledPathKind::Directory; });
            if (directory == planned.reference.paths.end())
                unsupported("first SSH MFA activation requires a closed PAM configuration directory");
            using namespace fic::identity::pam;
            if (!directory->manifest.emplace(mfaSshService,
                    fic::core::ContentDigest::sha256Hex(pamCandidate->service)).second ||
                !directory->manifest.emplace(mfaSshAuthSlot,
                    fic::core::ContentDigest::sha256Hex(pamCandidate->authSlot)).second)
                unsupported("cannot project over an existing SSH MFA PAM file");
        }
        const auto validateCandidate = [&](Capture projected) {
            projected.bytes.at(input.mainFile)=plannedMain;
            if (pamCandidate) {
                using namespace fic::identity::pam;
                const auto platform = fic::platform::makeBuildPlatformProfile();
                PamSshMfaCandidate canonical;
                std::string error;
                if (!buildSshMfaCandidate(platform, planned.mfa->sssd, planned.mfa->faillock,
                                                 canonical, error, planned.mfa->factor))
                    throw d::Failure(ActivationStatus::UnsupportedConfiguration, error);
                if (canonical.service != pamCandidate->service || canonical.authSlot != pamCandidate->authSlot)
                    unsupported("PAM candidate differs from canonical SSH MFA rendering");
                const auto root = platform.pam.configDirectories.front();
                projected.bytes.emplace((root / mfaSshService).string(), pamCandidate->service);
                projected.bytes.emplace((root / mfaSshAuthSlot).string(), pamCandidate->authSlot);
            }
            validateCaptured(planned, projected, pamCandidate);
        };
        validateCandidate(observed);
        const auto profile=fic::platform::makeBuildPlatformProfile();
        fic::platform::PlatformExecutableResolver resolver(profile.executables);std::string error;
        std::filesystem::path binary;
        if(!resolver.resolve(fic::platform::ExecutableId::Sshd,binary,error)||binary!="/usr/sbin/sshd"||!CommandHashStore::verifyHash(binary,error))
            unsupported("planned SSH executable trust unproven");
        auto executable=d::openAbsolute(binary,O_RDONLY);const auto identity=d::identity(executable.get());
        const auto checkBinary=[&] {
            auto current=d::openAbsolute(binary,O_RDONLY);
            if(!d::sameObject(d::identity(current.get()),identity)||!CommandHashStore::verifyHash(binary,error))
                throw d::Failure(ActivationStatus::InterferenceDetected,"planned verifier executable changed");
        };
        // The stock Debian/Ubuntu ExecStartPre requires this ephemeral probe
        // directory even while stopped. This never starts/enables the service.
        if(!altService())detail::UbuntuSshSocketFlow::prepareRuntimeDirectory();
        SshRuntimeOptions options;options.configPath=input.mainFile;options.includeBasePath=input.base;
        options.requireTrustedInputs=true;options.useLaunchArguments=true;options.plannedMain=plannedMain;
        SshRuntime runtime(options,resolver,[&](const auto& path,const auto& args,const ProcessOptions& original) {
            auto bounded=original;bounded.timeout=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now());
            if(bounded.timeout.count()<=0)throw d::Failure(ActivationStatus::TimedOut,"planned SSH verifier deadline exceeded");
            bounded.clearEnvironment=true;bounded.environment={{"LANG","C"},{"LC_ALL","C"}};bounded.maxOutputBytes=1024*1024;
            return VerifiedProcessExecutor::execute(path,args,bounded);
        });
        d::SnapshotValidationProof proof;proof.propagation=d::PublicationPropagationPolicy::AllowKnownShared;proof.profile=activationProfile();
        proof.expectedConfiguration=expected.service;
        for(auto it=proof.expectedConfiguration.begin();it!=proof.expectedConfiguration.end();)
            if(it->first.rfind("socket:",0)==0||it->first=="alt:keygen"||it->first=="alt:listeners")
                it=proof.expectedConfiguration.erase(it);else ++it;
        proof.sourceRoots=observed.roots;proof.sourceAttributes=observed.attributes;
        proof.validate=[&](auto) {
            d::verifySshUnitReferences(*expected.unitReferences,deadline);
            const auto protectedInputs=capture(request.reference,true);validateCaptured(request,protectedInputs);
            validateCandidate(protectedInputs);
            checkBinary();
            if(!runtime.validateSyntax(error)||!runtime.validateConfiguration(error))throw SemanticFailure(false);
            if (planned.mfa) {
                const auto compliance = runtime.mfaConfigurationCompliance();
                if (compliance.compliance != SshCompliance::Compliant)
                    throw d::Failure(ActivationStatus::UnsupportedConfiguration, compliance.error);
            }
            for(const auto& [id,value]:request.policies) {
                const auto compliance=runtime.policyValueCompliance(sshPolicyDirectiveKeyword(id),value);
                if(compliance.compliance!=SshCompliance::Compliant)throw SemanticFailure(compliance.compliance==SshCompliance::NonCompliant);
            }
            checkBinary();
        };
        auto snapshot=request.reference;
        snapshot.timeout=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now());
#ifdef FIC_ACTIVATOR_TESTING
        if(policyTestHooks)result.snapshot=d::validateSnapshotWithProofForTests(snapshot,proof,policyTestHooks->activation).snapshot;
        else
#endif
        result.snapshot=d::validateSnapshotWithProof(snapshot,proof).snapshot;
        if(!result.snapshot.success()){result.diagnostic=activationDiagnostic(result.snapshot);return result;}
        if(detail::persistentProof(observed,[&]{return capture(request.reference,false,true);},
            [&](const Capture& current){validateCaptured(request,current);})!=ProofState::Proven)
            throw d::Failure(ActivationStatus::InterferenceDetected,"baseline persistent inputs changed during planned validation");
        const auto final=releaseAdmissionImpl(request);
        if(final.offline!=expected.offline||final.service!=expected.service)
            throw d::Failure(ActivationStatus::InterferenceDetected,"service changed during planned validation");
        d::verifySshUnitReferences(*expected.unitReferences,deadline);
        checkBinary();result.validated=true;
        result.diagnostic=proposed ? "planned SSH MFA transition validated before CAS" :
            "planned release syntax/effective remaining policies validated before CAS; no activation";
    } catch(const std::exception& error) {result.diagnostic=error.what();}
    return result;
}
SshConfigurationValidationResult SshVerifiedActivationAdapter::validateReleasePlan(
    const SshVerifiedActivationRequest& request, const SshReleaseAdmission& expected, const std::string& plannedMain) {
    return validateProjectedPlan(request, expected, plannedMain, nullptr);
}
SshConfigurationValidationResult SshVerifiedActivationAdapter::validateMfaPlan(
    const SshVerifiedActivationRequest& request, const SshReleaseAdmission& expected, const std::string& plannedMain,
    std::optional<SshVerifiedActivationRequest::MfaRequirement> proposed,
    const fic::identity::pam::PamSshMfaCandidate* candidate) {
    return validateProjectedPlan(request, expected, plannedMain, &proposed, candidate);
}
SshVerifiedActivationResult SshVerifiedActivationAdapter::releaseConfiguration(
    const SshVerifiedActivationRequest& request,const SshReleaseAdmission& admission) {
    SshVerifiedActivationResult refused;
    if(request.intent!=SshActivationIntent::ConfigurationRelease||!admission.unitReferences||admission.service.empty()||request.observedMetadata.empty()) {
        refused.diagnostic="complete closed SSH release admission/reference required";return refused;
    }
    try {d::verifySshUnitReferences(*admission.unitReferences,std::chrono::steady_clock::now()+std::chrono::seconds(5));}
    catch(const std::exception& error){refused.diagnostic=error.what();return refused;}
    if(!admission.offline) {
        auto active=request;active.expectedService=admission.service;
        if(active.intent!=SshActivationIntent::ConfigurationRelease) {
            SshVerifiedActivationResult failed;failed.diagnostic="explicit configuration release required";return failed;
        }
        auto result=activate(active);
        try {
            if(!admission.unitReferences)unsupported("release unit reference lifetime absent");
            d::verifySshUnitReferences(*admission.unitReferences,std::chrono::steady_clock::now()+std::chrono::seconds(5));
        } catch(const std::exception& error) {
            result.status=SshActivationStatus::ActivationFailed;result.diagnostic=error.what();
            if (result.activation.status == ActivationStatus::CleanupFailed)
                result.diagnostic += "; " + activationDiagnostic(result.activation);
        }
        return result;
    }
    SshVerifiedActivationResult result;
    try {
        const auto input=detail::inputProfile();const auto observed=capture(request.reference);
        const auto validation=validateReleasePlan(request,admission,observed.bytes.at(input.mainFile));
        result.activation=validation.snapshot;
        if(!validation.success()){result.diagnostic=validation.diagnostic;return result;}
        result.inputs=result.semantics=result.persistent=ProofState::Proven;
        result.status=SshActivationStatus::ReleasedOffline;
        result.runtimeEvidence={{"unit",request.reference.unit},{"MainPID","0"},{"offline","true"}};
        result.diagnostic="ReleasedOffline: ownership configuration verified; runtime not activated";
    } catch(const std::exception& error){result.diagnostic=error.what();}
    return result;
}
std::map<std::string,std::string> SshVerifiedActivationResult::observedFacts() const {
    const auto name=[](ProofState state){return state==ProofState::Proven?"Proven":state==ProofState::NonCompliant?"NonCompliant":"NotProven";};
    auto facts=runtimeEvidence;
    facts["inputs"]=name(inputs);facts["semantics"]=name(semantics);facts["persistent"]=name(persistent);
    facts["readiness"]=activation.readinessConfirmed?"true":"false";
    facts["status"]=activationStatusName(activation.status);facts["adapter_status"]=std::to_string(static_cast<int>(status));
    facts["offline"]=status==SshActivationStatus::ReleasedOffline?"true":"false";
    facts["activation_attempted"]=activationAttempted?"true":"false";
    return facts;
}
bool SshVerifiedActivationAdapter::sameInputGeneration(const SshVerifiedActivationRequest& before,
    const SshVerifiedActivationRequest& after,bool mainMayDiffer) {
    if(before.mfa!=after.mfa||before.allowReleasedPortSet!=after.allowReleasedPortSet||before.intent!=after.intent||before.policies!=after.policies||before.reference.unit!=after.reference.unit||
       before.reference.paths.empty()||before.observedMetadata.empty()||
       before.reference.paths.size()!=after.reference.paths.size())return false;
    auto expected=before.observedMetadata,actual=after.observedMetadata;const auto main=detail::inputProfile().mainFile;
    if(mainMayDiffer){expected.erase(main);actual.erase(main);expected.erase("entry:"+main);actual.erase("entry:"+main);}
    if(expected!=actual)return false;
    for(std::size_t i=0;i<before.reference.paths.size();++i) {
        const auto& a=before.reference.paths[i];const auto& b=after.reference.paths[i];
        if(a.path!=b.path||a.kind!=b.kind||a.manifest!=b.manifest||a.directories!=b.directories||a.debianPamAliases!=b.debianPamAliases||a.pamModuleMappings!=b.pamModuleMappings||
           (!(mainMayDiffer&&a.path==main)&&a.sha256!=b.sha256))return false;
    }
    return true;
}
std::string SshVerifiedActivationAdapter::recheckExperimentalMfaReceipt(
    const SshVerifiedActivationRequest& request, const std::map<std::string,std::string>& receipt,
    std::string& error) {
    try {
        if (!request.mfa || request.mfa->factor != fic::identity::pam::SshPamFactor::ExperimentalV2 ||
            receipt.at("unit") != request.reference.unit || receipt.at("status") != "Success" ||
            receipt.at("readiness") != "true" || receipt.at("inputs") != "Proven" ||
            receipt.at("semantics") != "Proven" || receipt.at("persistent") != "Proven")
            unsupported("experimental SSH MFA receipt is not a successful activation");
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        d::SystemdActivation service(request.reference.unit,deadline,request.reference.paths,activationProfile());
        const auto first = service.current();
        service.confirm(first);
        validateLaunch(first.properties);
        const auto pid = first.at("MainPID");
        if (pid != receipt.at("MainPID") || first.at("InvocationID") != receipt.at("InvocationID"))
            unsupported("experimental SSH MFA launch changed; verified reapply required");
        std::string detail;
        if (!CommandHashStore::verifyHash("/usr/sbin/sshd",detail))
            unsupported("SSH executable trust not proven");
        struct stat running{}, installed{};
        auto expectedBinary = d::openAbsolute("/usr/sbin/sshd",O_RDONLY);
        if (::stat(("/proc/"+pid+"/exe").c_str(),&running) || ::fstat(expectedBinary.get(),&installed) ||
            running.st_dev != installed.st_dev || running.st_ino != installed.st_ino)
            unsupported("experimental SSH MFA listener executable changed");
        const auto observed = capture(request.reference, false, true);
        validateCaptured(request, observed);
        // Validate the current MFA closure above. Reconstruct only the intent
        // fields of the verified operation for the receipt comparison.
        auto activated = request;
        if (const auto intent = receipt.find("mfa_intent"); intent != receipt.end()) {
            if (intent->second == "selected") activated.intent = SshActivationIntent::SelectedPolicies;
            else if (intent->second == "release-port") activated.allowReleasedPortSet = true;
            else unsupported("unknown SSH MFA activation intent");
        }
        const auto identity = referenceIdentity(activated, observed);
        const auto listeners = detail::listener::ownedListeners(static_cast<unsigned>(std::stoul(pid)));
        if (identity != receipt.at("mfa_reference") || listeners.empty() ||
            fic::core::ContentDigest::sha256Hex(Json(listeners).dump()) != receipt.at("mfa_listeners"))
            unsupported("experimental SSH MFA inputs or listener changed; verified reapply required");
        const auto last = service.current();
        service.confirm(last);
        validateLaunch(last.properties);
        std::string socketIdentity;
        if (ubuntuSocket()) {
            socketIdentity = detail::UbuntuSshSocketFlow(deadline).runtimeIdentity(last);
            if (socketIdentity.empty() || socketIdentity != receipt.at("mfa_socket"))
                unsupported("experimental SSH MFA socket or generator changed; verified reapply required");
        }
        if (first.properties != last.properties || std::chrono::steady_clock::now() >= deadline)
            unsupported("experimental SSH MFA runtime changed during proof");
        error.clear();
        // Combine the exact byte/metadata closure with its activation and
        // live listener identities; a stale PAM handle cannot cross reapply.
        auto evidence = Json::array({identity, pid, last.at("InvocationID"), receipt.at("mfa_listeners")});
        if (ubuntuSocket()) evidence.push_back(socketIdentity);
        return fic::core::ContentDigest::sha256Hex(evidence.dump());
    } catch (const std::exception& failure) {
        error = failure.what();
        return {};
    }
}

SshVerifiedActivationResult SshVerifiedActivationAdapter::activate(const SshVerifiedActivationRequest& r) {
    return perform(r
#ifdef FIC_ACTIVATOR_TESTING
        ,policyTestHooks
#endif
    );
}
#ifdef FIC_ACTIVATOR_TESTING
namespace detail {
void setPolicyAdapterHooksForTests(const AdapterTestHooks* hooks) {policyTestHooks=hooks;}
SshVerifiedActivationResult activateAdapterForTests(const SshVerifiedActivationRequest& r, const AdapterTestHooks& hooks) { return perform(r, &hooks); }
}
#endif
} // namespace fic::service::ssh
