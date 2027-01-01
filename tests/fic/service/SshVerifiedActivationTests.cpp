#include "service/ssh/SshVerifiedActivationAdapter.h"
#include "service/ssh/SshVerifiedInputClosure.h"
#include "modules/net/ssh/SshPolicySemantics.h"
#include "modules/net/ssh/SshManagedBlock.h"
#include "service/ssh/SshPersistentMetadata.h"
#include "service/ssh/SshListenerProof.h"
#include "service/ssh/SshServiceAdmission.h"
#include "service/ssh/UbuntuSshSocketFlow.h"
#include "service/VerifiedConfigMountSupport.h"
#include "service/VerifiedConfigSystemd.h"
#include <fic/core/integrity/ContentDigest.h>
#include <iostream>
#include <nlohmann/json.hpp>
#include <functional>
using namespace fic::service;
namespace s = fic::service::ssh;
namespace d = s::detail;
void require(bool yes, const char* why) { if (!yes) throw std::runtime_error(why); }
const std::string mainFile = "/etc/ssh/sshd_config", dir = "/etc/ssh/sshd_config.d";
const std::string host = "/etc/ssh/key";
std::string sha(const std::string& text) { return fic::core::ContentDigest::sha256Hex(text); }
struct Fixture {
    ActivationRequest reference;
    d::InputBytes bytes;
    Fixture() {
        reference.unit = "ssh.service";
        bytes = {{mainFile, "HostKey " + host + "\nInclude " + dir + "/*.conf\nPermitRootLogin no\n"}, {host,"private fixture"}, {host+".pub","public fixture"}, {"/etc/default/ssh","SSHD_OPTS=\n"}};
        sync();
    }
    void sync() {
        reference.paths.clear(); FileManifest manifest;
        for (const auto& [path, value] : bytes) {
            if (path.rfind(dir+"/", 0) == 0) manifest.emplace(path.substr(dir.size()+1), sha(value));
            else reference.paths.push_back({path, ControlledPathKind::File, sha(value), {}});
        }
        reference.paths.push_back({dir, ControlledPathKind::Directory, "", manifest});
    }
    auto closure(const std::map<std::string,std::string>& policies = {{"ssh_root_login","no"}}) { return d::validateClosure(reference, bytes, policies,{"ssh.service",mainFile,"/etc/ssh",dir,"/etc/default/ssh","SSHD_OPTS",false}); }
};
int main() {
    unsigned checks = 0;
    const auto deny = [&](const std::function<void()>& action) {
        bool refused = false; try { action(); } catch (const fic::service::detail::Failure&) { refused = true; }
        require(refused, "unsupported input accepted"); ++checks;
    };
    {
        ActivationRequest request;request.unit="ssh.service";
        ControlledPath pam; pam.path="/etc/pam.d";pam.kind=ControlledPathKind::Directory;
        pam.debianPamAliases=true;request.paths={pam};
        fic::service::detail::validateRequest(request);++checks;
        request.paths[0].path="/etc/ssh";
        deny([&]{fic::service::detail::validateRequest(request);});
        request.paths[0].path="/etc/pam.d";request.unit="other.service";
        deny([&]{fic::service::detail::validateRequest(request);});
        request.unit="ssh.service";request.paths[0].kind=ControlledPathKind::File;
        deny([&]{fic::service::detail::validateRequest(request);});
    }
    const d::InputProfile debianInput{"ssh.service",mainFile,"/etc/ssh",dir,"/etc/default/ssh","SSHD_OPTS",false};
    deny([&]{d::validatePolicies({});});
    d::validatePolicies({},s::SshActivationIntent::ConfigurationRelease);++checks;
    deny([&]{d::validatePolicies({{"ssh_root_login","yes"}},s::SshActivationIntent::ConfigurationRelease);});
    deny([&]{d::validatePolicies({},static_cast<s::SshActivationIntent>(99));});
    {
        auto mfaInput = debianInput;
        mfaInput.debian13 = true;
        auto ubuntuMfaInput = debianInput;
        ubuntuMfaInput.sshMfa = true;
        Fixture mfa;
        const std::string chains = "password,keyboard-interactive:pam\tpublickey,keyboard-interactive:pam";
        const std::string fields = "UsePAM yes\nPasswordAuthentication yes\nPubkeyAuthentication yes\n"
            "KbdInteractiveAuthentication yes\nPermitEmptyPasswords no\nPAMServiceName fic-sshd-mfa\n";
        const auto check = [&](const d::InputProfile& profile, bool enabled) {
            mfa.sync();
            return d::validateClosure(mfa.reference, mfa.bytes, {{"ssh_root_login", "no"}},
                                    profile, s::SshActivationIntent::SelectedPolicies, enabled);
        };
        const std::string base = mfa.bytes[mainFile];
        mfa.bytes[mainFile] = fields + "AuthenticationMethods " + chains + "\n" + base +
                             "KbdInteractiveAuthentication no\nMatch User guest\nX11Forwarding no\n";
        check(mfaInput, true); ++checks;
        check(ubuntuMfaInput, true); ++checks;
        deny([&]{check(mfaInput, false);});
        deny([&]{check(debianInput, true);});
        {
            const std::string root = "/etc/security/fic-mfa";
            const std::string leaf = "totp-user@realm";
            auto reference = mfa.reference;
            auto bytes = mfa.bytes;
            bytes.emplace(root + "/" + leaf, "fixture");
            reference.paths.push_back({root, ControlledPathKind::Directory, "", {{leaf, sha("fixture")}}});
            d::validateClosure(reference, bytes, {{"ssh_root_login", "no"}}, mfaInput,
                               s::SshActivationIntent::SelectedPolicies, true);
            ++checks;
            deny([&]{d::validateClosure(reference, bytes, {{"ssh_root_login", "no"}}, debianInput,
                                          s::SshActivationIntent::SelectedPolicies, true);});
            deny([&]{d::validateClosure(reference, bytes, {{"ssh_root_login", "no"}}, ubuntuMfaInput,
                                          s::SshActivationIntent::SelectedPolicies, true);});
        }
        for (const auto* wrong : {"any", "password", "publickey", "keyboard-interactive:pam",
                 "keyboard-interactive:pam,password publickey,keyboard-interactive:pam",
                 "password,keyboard-interactive:pam publickey,keyboard-interactive:pam hostbased",
                 "password,keyboard-interactive:pam password,keyboard-interactive:pam"}) {
            mfa.bytes[mainFile] = fields + "AuthenticationMethods " + wrong + "\n" + base;
            deny([&]{check(mfaInput, true);});
        }
        const std::string valid = fields + "AuthenticationMethods " + chains + "\n" + base;
        for (const auto* override : {"Match User other\nAuthenticationMethods any\n",
                 "Match Group other\nKbdInteractiveAuthentication no\n",
                 "Match Address 192.0.2.1\nPermitEmptyPasswords yes\n",
                 "PAMServiceName sshd\n"}) {
            mfa.bytes[mainFile] = valid + override;
            deny([&]{check(mfaInput, true);});
        }
        mfa.bytes[mainFile] = valid;
        mfa.bytes[dir + "/conflict.conf"] = "PasswordAuthentication no\n";
        deny([&]{check(mfaInput, true);});
        mfa.bytes[dir + "/conflict.conf"] = "Include " + dir + "/nested.inc\n";
        mfa.bytes[dir + "/nested.inc"] = "Match User other\nPubkeyAuthentication no\n";
        deny([&]{check(mfaInput, true);});

        const std::vector<std::string> original{"Include sshd_config.d/*.conf", "UsePAM yes"};
        auto planned = original;
        std::string error;
        require(planSshMfaManagedBlock(planned, false, true, error), "MFA managed plan refused");
        const auto installed = planned;
        require(!planSshMfaManagedBlock(planned, false, true, error) && planned == installed,
                "foreign MFA-looking markers were adopted");
        require(planSshMfaManagedBlock(planned, true, true, error) && planned == installed,
                "MFA managed reapply changed canonical bytes");
        require(planSshMfaManagedBlock(planned, true, false, error) && planned == original,
                "MFA release failed to preserve foreign configuration");
        planned = installed;
        const auto key = std::find(planned.begin(), planned.end(), "pubkeyauthentication yes");
        require(key != planned.end(), "managed public key directive missing");
        *key = "pubkeyauthentication no";
        const auto drifted = planned;
        require(!planSshMfaManagedBlock(planned, true, false, error) && planned == drifted,
                "MFA release modified drifted configuration");
        planned = original;
        bool changed = false;
        require(upsertSshManagedPolicyBlock(planned, "ssh_pubkey_auth", "PubkeyAuthentication no", changed, error),
                "conflicting policy fixture failed");
        const auto conflicting = planned;
        require(!planSshMfaManagedBlock(planned, false, true, error) && planned == conflicting,
                "MFA planning changed a conflicting existing policy");
        ++checks;
    }
    {
        Fixture released;released.bytes[mainFile]="HostKey "+host+"\nPermitRootLogin yes\n";released.sync();
        deny([&]{released.closure({});});
        d::validateClosure(released.reference,released.bytes,{},debianInput,s::SshActivationIntent::ConfigurationRelease);++checks;
        s::SshConfigurationValidationResult validation;validation.validated=true;validation.snapshot.status=ActivationStatus::Success;
        require(validation.success(),"clean snapshot validation refused");++checks;
        validation.snapshot.readinessConfirmed=true;
        require(!validation.success(),"configuration validation conflated with runtime readiness");++checks;
    }
    {
        Fixture graph;
        graph.bytes[dir+"/10.conf"]="Port 2222\nInclude "+dir+"/nested.inc\nMatch User root\nPermitRootLogin no\n";
        graph.bytes[dir+"/nested.inc"]="Port 2200\n";
        graph.bytes[mainFile]+="Include "+dir+"/nested.inc\nPort 22\n";graph.sync();
        const auto mapped=graph.closure();
        require(mapped.order.size()==4&&mapped.globalPorts.at(dir+"/nested.inc").size()==1&&
            mapped.globalPorts.at(mainFile).count(4)&&mapped.globalPorts.at(dir+"/10.conf").count(0),
            "Port source map lost repeated visits/positions or leaked child Match context");++checks;
        graph.bytes[mainFile]+="Match User root\nInclude "+dir+"/nested.inc\n";graph.sync();
        deny([&]{graph.closure();});
    }
    {
        fic::platform::PlatformExecutables executables;
        executables.entries={{fic::platform::ExecutableId::Sshd,{std::filesystem::canonical("/usr/bin/true")}}};
        fic::platform::PlatformExecutableResolverOptions trust;trust.enforceTrustedOwnership=false;
        fic::platform::PlatformExecutableResolver resolver(std::move(executables),trust);
        std::string output="port 22\nport 2222\nlistenaddress 127.0.0.1:22\nlistenaddress 127.0.0.1:2222\n";
        SshRuntime runtime({},resolver,[&](const auto&,const auto&,const auto&){ProcessResult result;result.started=true;result.exitCode=0;result.standardOutput=output;return result;});
        deny([&]{d::listener::effectiveEndpoints(runtime);});
        require(d::listener::effectiveEndpoints(runtime,true).size()==2,"release omitted restored listening endpoints");++checks;
        output+="port 22\n";deny([&]{d::listener::effectiveEndpoints(runtime,true);});
        output="port 22\nlistenaddress 127.0.0.1:22\nlistenaddress 127.0.0.1:22\n";deny([&]{d::listener::effectiveEndpoints(runtime,true);});
        output="port 22\nlistenaddress 127.0.0.1:2222\n";deny([&]{d::listener::effectiveEndpoints(runtime,true);});
    }
    {
        fic::platform::PlatformExecutables executables;
        executables.entries = {{fic::platform::ExecutableId::Sshd, {std::filesystem::canonical("/usr/bin/true")}}};
        fic::platform::PlatformExecutableResolverOptions trust;
        trust.enforceTrustedOwnership = false;
        fic::platform::PlatformExecutableResolver resolver(std::move(executables), trust);
        const std::string effective = "usepam yes\npasswordauthentication yes\n"
            "pubkeyauthentication yes\nkbdinteractiveauthentication yes\npermitemptypasswords no\n"
            "pamservicename fic-sshd-mfa\nauthenticationmethods publickey,keyboard-interactive:pam "
            "password,keyboard-interactive:pam\n";
        bool modifiedContext = false;
        bool syntaxFailed = false;
        std::vector<std::vector<std::string>> probes;
        SshRuntime runtime({}, resolver, [&](const auto&, const auto& argv, const auto&) {
            probes.push_back(argv);
            ProcessResult result;
            result.started = true;
            result.exitCode = argv.front() == "-t" && syntaxFailed ? 1 : 0;
            result.standardOutput = effective;
            if (modifiedContext && std::find(argv.begin(), argv.end(), "-C") != argv.end())
                result.standardOutput += "pamservicename sshd\n";
            return result;
        });
        require(runtime.mfaConfigurationCompliance().compliance == SshCompliance::Compliant,
                "exact MFA effective settings rejected");
        require(probes.size() == 4 && probes.at(0).front() == "-t" &&
                probes.at(2).at(1) == "-C" && probes.at(3).at(1) == "-C",
                "MFA runtime proof skipped syntax or context probes");
        modifiedContext = true;
        require(runtime.mfaConfigurationCompliance().compliance == SshCompliance::NonCompliant,
                "unexpected service in context was accepted");
        syntaxFailed = true;
        require(runtime.mfaConfigurationCompliance().compliance == SshCompliance::Unknown,
                "configuration syntax failure was reported as proved semantics");
        ++checks;
    }
    using J = nlohmann::json;
    std::map<std::string,std::string> launch;
    auto put = [&](const char* name, const J& v) { launch[std::string("launch.")+name] = J{{"value",v}}.dump(); };
    for (const auto* name : {"ExecConditionEx","ExecStartPostEx","ExecStopEx","ExecStopPostEx","Environment","PassEnvironment","UnsetEnvironment","DropInPaths","SupplementaryGroups"}) put(name,J::array());
    put("ExecStartEx",J::array({J::array({"/usr/sbin/sshd",J::array({"/usr/sbin/sshd","-D","$SSHD_OPTS"}),J::array()})}));
    put("ExecStartPreEx",J::array({J::array({"/usr/sbin/sshd",J::array({"/usr/sbin/sshd","-t"}),J::array()})}));
    put("EnvironmentFiles",J::array({J::array({"/etc/default/ssh",true})}));
    put("UnitFileState","enabled");
    put("User", ""); put("Group", "");
    put("FragmentPath","/lib/systemd/system/ssh.service"); launch["launch.ManagerEnvironment"] = "[]";
    d::validateLaunchProfile(launch,debianInput,false); ++checks;
    launch["launch.ManagerEnvironment"] = J::array({"LANG=C.UTF-8","PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"}).dump();
    d::validateLaunchProfile(launch,debianInput,false); ++checks;
    const auto goodLaunch = launch;
    for (const auto* name : {"ExecStartEx","ExecStartPreEx","ExecConditionEx","ExecStartPostEx","ExecStopEx","ExecStopPostEx","Environment","PassEnvironment","UnsetEnvironment","DropInPaths"}) {
        launch = goodLaunch; put(name,J::array({"unsupported"})); deny([&] { d::validateLaunchProfile(launch,debianInput,false); });
    }
    launch=goodLaunch; put("EnvironmentFiles",J::array({J::array({"/etc/other.env",true})})); deny([&] { d::validateLaunchProfile(launch,debianInput,false); });
    for (const auto* name : {"User", "Group", "SupplementaryGroups"}) {
        launch=goodLaunch; put(name, name == std::string("SupplementaryGroups") ? J::array({"nobody"}) : J("nobody"));
        deny([&] { d::validateLaunchProfile(launch,debianInput,false); });
    }
    launch=goodLaunch; put("FragmentPath","/etc/systemd/system/ssh.service"); deny([&] { d::validateLaunchProfile(launch,debianInput,false); });
    for (const auto* env : {"SSHD_OPTS=-p2223", "LD_PRELOAD=/bad", "UNKNOWN=yes"}) {
        launch=goodLaunch; launch["launch.ManagerEnvironment"] = J::array({env}).dump(); deny([&] { d::validateLaunchProfile(launch,debianInput,false); });
    }
    const auto managerEnvironment=[&](const J& entries) {
        auto candidate=goodLaunch;candidate["launch.ManagerEnvironment"]=entries.dump();
        const auto original=candidate;
        d::validateLaunchProfile(candidate,debianInput,false);
        require(candidate==original,"environment classification must not normalize the launch contract");++checks;
    };
    for(const auto* key:{"LANG","LC_ALL","LC_CTYPE","LC_NUMERIC","LC_TIME","LC_COLLATE","LC_MONETARY",
                        "LC_MESSAGES","LC_PAPER","LC_NAME","LC_ADDRESS","LC_TELEPHONE","LC_MEASUREMENT","LC_IDENTIFICATION"})
        for(const auto* text:{"C","POSIX","C.UTF-8","C.utf8","ru_RU.UTF-8","en_US.UTF-8","de_DE.UTF-8","fr_FR.UTF-8","ru_RU.utf8","sr_RS.UTF-8@latin"})
            managerEnvironment(J::array({std::string(key)+"="+text}));
    for(const auto* path:{"/usr/sbin:/usr/bin:/sbin:/bin",
                        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
                        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/snap/bin"})
        managerEnvironment(J::array({std::string("PATH=")+path}));
    for(const auto* dirs:{"/usr/local/share/:/usr/share/","/var/lib/flatpak/exports/share:/usr/local/share/:/usr/share/",
                         "/usr/share:/usr/local/share","/usr/share/","/usr/share:/var/lib/snapd/desktop/",
                         "/var/lib/snapd/desktop:/var/lib/flatpak/exports/share:/usr/share:/usr/local/share"})
        managerEnvironment(J::array({std::string("XDG_DATA_DIRS=")+dirs}));
    J ubuntuEnvironment=J::array({"LANG=ru_RU.UTF-8","PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/snap/bin",
        "XDG_DATA_DIRS=/var/lib/flatpak/exports/share:/usr/local/share/:/usr/share/"});
    for(const auto* key:{"LC_ADDRESS","LC_IDENTIFICATION","LC_MEASUREMENT","LC_MONETARY","LC_NAME","LC_NUMERIC","LC_PAPER","LC_TELEPHONE","LC_TIME"})
        ubuntuEnvironment.push_back(std::string(key)+"=ru_RU.UTF-8");
    managerEnvironment(ubuntuEnvironment);managerEnvironment(J::array());
    const auto badEnvironment=[&](const J& entries,const std::string& expected) {
        auto candidate=goodLaunch;candidate["launch.ManagerEnvironment"]=entries.dump();
        bool rejected=false;
        try{d::validateLaunchProfile(candidate,debianInput,false);}catch(const std::exception& e){
            const std::string message=e.what();rejected=message.find(expected)!=std::string::npos;
            require(message.find("PRIVATE_VALUE")==std::string::npos,"environment diagnostics must not disclose values");
        }
        require(rejected,"manager environment rejection diagnostic");++checks;
    };
    for(const auto* key:{"UNKNOWN","LD_PRELOAD","LD_LIBRARY_PATH","LD_AUDIT","LD_DEBUG","LOCPATH","GCONV_PATH",
        "GLIBC_TUNABLES","SSHD_OPTS","OPENSSL_CONF","OPENSSL_CONF_INCLUDE","OPENSSL_MODULES","OPENSSL_ENGINES",
        "LANGUAGE","LC_UNKNOWN","XDG_CONFIG_DIRS","INVOCATION_ID","USER","SYSTEMD_EXEC_PID"})
        badEnvironment(J::array({std::string(key)+"=PRIVATE_VALUE=extra"}),"unsupported manager environment variable: "+std::string(key));
    for(const auto* text:{"","../ru_RU","/tmp/ru_RU","ru_RU.UTF-8;LC_TIME=C","ru_RU=UTF-8","$(PRIVATE_VALUE)",
                        "ru_RU UTF-8","ru_RU\\UTF-8","ru_RU\nPRIVATE_VALUE","ru_RU\tUTF-8","ru_RU..UTF-8","ru_RU.UTF-8@"})
        badEnvironment(J::array({std::string("LC_ALL=")+text}),"invalid locale syntax: LC_ALL");
    badEnvironment(J::array({"LANG="+std::string(129,'a')}),"invalid locale syntax");
    badEnvironment(J::array({std::string("LANG=ru_RU\0PRIVATE_VALUE",24)}),"invalid locale syntax");
    for(const auto* path:{"/tmp/custom-bin:/usr/bin",".:/usr/bin","/home/user/bin:/usr/bin","/usr/bin:","/usr/bin:/usr/sbin"})
        badEnvironment(J::array({std::string("PATH=")+path}),"unsupported manager PATH value");
    for(const auto* dirs:{"/home/user/share:/usr/share","/tmp/share","/usr/share/..","/usr/share/."})
        badEnvironment(J::array({std::string("XDG_DATA_DIRS=")+dirs}),"unsupported XDG_DATA_DIRS component");
    for(const auto* dirs:{"",":/usr/share","/usr/share:","/usr/share::/usr/local/share","usr/share","/usr//share","/usr/share//","/usr/../share"})
        badEnvironment(J::array({std::string("XDG_DATA_DIRS=")+dirs}),"invalid XDG_DATA_DIRS");
    badEnvironment(J::array({"XDG_DATA_DIRS=/usr/share/:/usr/share"}),"duplicate XDG_DATA_DIRS directory");
    badEnvironment(J::array({"XDG_DATA_DIRS=/usr/share:/usr/local/share:/var/lib/flatpak/exports/share:/var/lib/snapd/desktop:/usr/share"}),"component limit");
    badEnvironment(J::array({"XDG_DATA_DIRS="+std::string(513,'a')}),"length");
    badEnvironment(J::array({"LANG=C","LANG=C"}),"duplicate manager environment variable: LANG");
    badEnvironment(J::array({"LANG=C","LANG=ru_RU.UTF-8"}),"duplicate manager environment variable: LANG");
    for(const auto* entry:{"LANG","=PRIVATE_VALUE","1BAD=PRIVATE_VALUE","BAD KEY=PRIVATE_VALUE"})
        badEnvironment(J::array({entry}),"invalid manager environment");
    badEnvironment(J::array({42}),"assignment type");badEnvironment(J::object(),"environment array");
    launch=goodLaunch;launch["launch.ManagerEnvironment"]="[broken PRIVATE_VALUE";
    deny([&]{d::validateLaunchProfile(launch,debianInput,false);});
    for(const auto& bytes:{"[Unit]\nDescription=Local SSH description\n", "[Service]\nCPUWeight=100\n"}) {
        d::validateCompatibleDropIn(bytes);++checks;
    }
    for(const auto& bytes:{"[Service]\nExecStart=/bad\n","[Unit]\nDescription=bad\\\nExecStart=/bad\n", "[Service]\nCPUWeight=0\n", "[Service]\nEnvironment=SSHD_OPTS=-f/bad\n"})
        deny([&]{d::validateCompatibleDropIn(bytes);});
    for(const auto* state:{"disabled","masked","static","enabled-runtime","indirect",""}) {
        launch=goodLaunch;put("UnitFileState",state);deny([&]{d::validateLaunchProfile(launch,debianInput,false);});
    }
    require(d::classifyServiceAdmission("active","running","")==d::ServiceAdmission::Ready,"ready service refused");++checks;
    for(const auto* state:{"activating","deactivating","reloading"}) {
        require(d::classifyServiceAdmission(state,"auto-restart","")==d::ServiceAdmission::Wait,"pending lifecycle refused");++checks;
    }
    require(d::classifyServiceAdmission("inactive","dead","123")==d::ServiceAdmission::Wait,"pending startup job refused");++checks;
    for(const auto* state:{"inactive","failed","unknown"})deny([&]{d::classifyServiceAdmission(state,"dead","");});
    // Cross enablement/runtime matrix and transitions exercise the actual
    // production admission loop, with a virtual deadline instead of sleeps.
    for(const std::string enabled:{"enabled","disabled"}) {
        for(const std::string initial:{"active","inactive","activating","failed","auto-restart"}) {
            for(const std::string finish:{"active","failed","timeout","disabled-final"}) {
                unsigned reads=0,waits=0;bool passed=false;
                const auto state=[&](const std::string& phase) {
                    fic::service::detail::ServiceState out;
                    out.properties=goodLaunch;
                    out.properties["launch.UnitFileState"]=nlohmann::json({{"type","s"},{"value",enabled}}).dump();
                    out.properties["ActiveState"]=phase=="auto-restart"?"activating":phase;
                    out.properties["SubState"]=phase=="active"?"running":phase=="auto-restart"?"auto-restart":"dead";
                    out.properties["Job"]="";return out;
                };
                try {
                    d::awaitServiceAdmission([&] {
                        ++reads;return state(reads==1||finish=="timeout"?initial:finish=="active"||finish=="disabled-final"?"active":"failed");
                    },[&] {
                        auto out=state("active");
                        if(finish=="disabled-final") out.properties["launch.UnitFileState"]=nlohmann::json({{"type","s"},{"value","disabled"}}).dump();
                        return out;
                    },[&](const auto& out){d::validateLaunchProfile(out.properties,debianInput,false);},[&] {
                        if(++waits>=3)throw fic::service::detail::Failure(ActivationStatus::TimedOut,"virtual admission deadline");
                    });passed=true;
                } catch(const fic::service::detail::Failure&) {}
                const bool expected=enabled=="enabled"&&finish!="disabled-final"&&
                    (initial=="active"||((initial=="activating"||initial=="auto-restart")&&finish=="active"));
                require(passed==expected,"admission transition matrix mismatch");
                require(enabled!="disabled"||waits==0,"disabled runtime entered wait loop");++checks;
            }
        }
    }
    {
        d::RestartBudget budget;using Clock=std::chrono::steady_clock;
        const auto initial=Clock::time_point{};
        const auto window=std::chrono::seconds(10);
        require(budget.availableAt(initial,window,2)==initial+window,"unknown previous starts were not aged out");
        require(budget.availableAt(initial+window,window,2)==initial+window,"budget never became available");
        budget.record(initial+window);budget.record(initial+window+std::chrono::seconds(1));
        require(budget.availableAt(initial+window+std::chrono::seconds(2),window,2)==initial+window*2,"rolling budget exceeded burst");
        require(budget.availableAt(initial+window*2,window,2)==initial+window*2,"expired attempts never released capacity");
        require(budget.availableAt(initial+window*2,window,1)==initial+window*3,"limit change reused stale allowance");
        require(budget.availableAt(initial+window*2,std::chrono::microseconds(0),1)==initial+window*2,"disabled rate limit waited");
        checks+=6;
    }
    for(const auto& row:std::vector<std::tuple<std::string,std::string,std::string,bool>>{
        {"MaxAuthTries","2","3",true},{"MaxAuthTries","3","3",true},{"MaxAuthTries","4","3",false},
        {"MaxAuthTries","0","3",false},{"MaxAuthTries","2 junk","3",false},
        {"PermitRootLogin","no","prohibit-password",true},{"PermitRootLogin","forced-commands-only","prohibit-password",true},
        {"PermitRootLogin","without-password","prohibit-password",true},{"PermitRootLogin","yes","no",false},
        {"PermitRootLogin","prohibit-password","forced-commands-only",false},
        {"PubkeyAuthentication","yes","yes",true},{"PubkeyAuthentication","no","yes",false},
        {"UsePAM","yes","yes",false},{"Port","2222","2222",false}}) {
        const auto& [key,actual,expected,safe]=row;
        require(sshConditionalValueIsSafe(key,actual,expected)==safe,"shared Match order changed");++checks;
    }
    for(const auto& text:{"Match User root exec /bad\n", "Match all User root\n", "Match User\n"}) {
        Fixture bad;bad.bytes[mainFile]+=text;bad.sync();deny([&]{bad.closure();});
    }
    Fixture conditionalStricter;
    conditionalStricter.bytes[mainFile]+="MaxAuthTries 3\nMatch User root\nMaxAuthTries 2\nPermitRootLogin no\n";
    conditionalStricter.sync();conditionalStricter.closure({{"ssh_max_auth_tries","3"},{"ssh_root_login","prohibit-password"}});++checks;
    conditionalStricter.bytes[mainFile]+="MaxAuthTries 4\n";conditionalStricter.sync();deny([&]{conditionalStricter.closure({{"ssh_max_auth_tries","3"}});});
    // Child Match must not leak back into its caller or the next glob member.
    Fixture scoped;scoped.bytes[dir+"/10.conf"]="Include "+dir+"/nested.inc\nMaxAuthTries 4\n";
    scoped.bytes[dir+"/nested.inc"]="Match User root\nMaxAuthTries 2\n";
    scoped.sync();scoped.closure({{"ssh_max_auth_tries","3"}});++checks;
    scoped.bytes[mainFile]+="Match User root\nInclude "+dir+"/10.conf\n";scoped.sync();
    deny([&]{scoped.closure({{"ssh_max_auth_tries","3"}});});
    Fixture f;
    require(f.closure().negativeSetDirectories.count(dir), "empty glob negative set not protected"); ++checks;
    f.bytes[dir+"/10.conf"] = "Port 2222\nInclude " + dir + "/nested.inc\n";
    f.bytes[dir+"/nested.inc"] = "MaxAuthTries 3\n"; f.sync();
    require(f.closure().order.size() == 3, "nested literal/glob order wrong"); ++checks;
    f.bytes[mainFile] += "Include " + dir + "/nested.inc " + dir + "/absent.conf\n"; f.sync();
    require(f.closure().order.size() == 4, "multiple/repeated literal Include rejected"); ++checks;
    require(f.closure().order == f.closure().order, "stable repeated reference diverged"); ++checks;
    for (const auto& text : {"Match all\nPermitRootLogin yes\n", "Match exec /bad\n", "UnknownFicDirective yes\n", "Include relative.conf\n", "Include /uncovered/*.conf\n", "Include /outside/missing.conf\n", "Include /etc/ssh/../escape\n", "Include /etc/ssh/?/*.conf\n", "Include \"/etc/a\"\n", "Port=22\n", "Include /etc/a\\\n"}) {
        Fixture bad; bad.bytes[mainFile] += text; bad.sync(); deny([&] { bad.closure(); });
    }
    Fixture relative; relative.bytes[mainFile] += "Include sshd_config.d/inside.inc\n";
    relative.bytes[dir+"/inside.inc"]="X11Forwarding no\n";relative.sync();
    require(relative.closure().order.size()==2,"in-bound relative Include rejected"); ++checks;
    Fixture match;match.bytes[mainFile]+="Match User backup\nX11Forwarding no\n";match.sync();
    match.closure(); ++checks;
    Fixture conditional;conditional.bytes[mainFile]+="Match User root\nInclude sshd_config.d/conditional.inc\n";
    conditional.bytes[dir+"/conditional.inc"]="PermitRootLogin yes\n";conditional.sync();
    deny([&]{conditional.closure();});
    conditional.closure({{"ssh_pubkey_auth","yes"}}); ++checks;
    for(const auto& text:{"Include /opt/evil/*.conf\n","Match User backup\nInclude /opt/evil/*.conf\n"}) {
        Fixture outside;outside.bytes[dir+"/outside.conf"]=text;outside.sync();deny([&]{outside.closure();});
    }
    // Even a caller-protected outside directory cannot expand Debian authority.
    Fixture external;external.bytes[mainFile]+="Include /opt/evil/*.conf\n";external.sync();
    external.reference.paths.push_back({"/opt/evil",ControlledPathKind::Directory,"",{}});
    deny([&]{external.closure();});
    Fixture defaults;defaults.bytes[mainFile]="Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n";
    for (const auto* key:{"/etc/ssh/ssh_host_rsa_key","/etc/ssh/ssh_host_ecdsa_key","/etc/ssh/ssh_host_ed25519_key"}) {
        defaults.bytes[key]="private fixture";defaults.bytes[std::string(key)+".pub"]="public fixture";
    }
    defaults.sync();require(defaults.closure().hostKeys.size()==3,"implicit Debian HostKey coverage rejected");++checks;
    defaults.bytes.erase("/etc/ssh/ssh_host_rsa_key.pub");defaults.sync();deny([&]{defaults.closure();});
    Fixture cycle; cycle.bytes[dir+"/cycle.conf"] = "Include " + mainFile + "\n"; cycle.sync(); deny([&] { cycle.closure(); });
    Fixture deep;
    deep.bytes[mainFile] += "Include " + dir + "/1.inc\n";
    for (unsigned i=1; i<19; ++i) deep.bytes[dir+"/"+std::to_string(i)+".inc"] = "Include " + dir + "/" + std::to_string(i+1) + ".inc\n";
    deep.sync(); deny([&] { deep.closure(); });
    Fixture visits; visits.bytes[mainFile] += std::string();
    for (unsigned i=0; i<257; ++i) visits.bytes[mainFile] += "Include " + dir + "/one.inc\n";
    visits.bytes[dir+"/one.inc"] = "# repeated\n"; visits.sync(); deny([&] { visits.closure(); });
    Fixture mismatch; mismatch.bytes[mainFile] += "Port 1234\n"; deny([&] { mismatch.closure(); });
    Fixture lost; lost.bytes.erase(host); deny([&] { lost.closure(); });
    Fixture overlap; overlap.reference.paths.push_back({"/etc/ssh",ControlledPathKind::Directory,"",{}}); deny([&] { overlap.closure(); });
    Fixture duplicate; duplicate.reference.paths.push_back(duplicate.reference.paths[0]); deny([&] { duplicate.closure(); });
    Fixture badSha; badSha.reference.paths[0].sha256=std::string(64,'F'); deny([&] { badSha.closure(); });
    Fixture noDir; noDir.reference.paths.pop_back(); deny([&] { noDir.closure(); });
    Fixture doubleSlash;
    doubleSlash.bytes[mainFile] = "HostKey " + host + "\nInclude /etc/ssh//sshd_config.d/*.conf\n";
    doubleSlash.sync(); doubleSlash.reference.paths.back().path = "/etc/ssh//sshd_config.d";
    deny([&] { doubleSlash.closure(); });
    for (const auto& env : {"SSHD_OPTS=-f /other\n", "SSHD_OPTS=-oUsePAM=no\n", "SSHD_OPTS=-p2223\n", "SSHD_OPTS=\nSSHD_OPTS=\n", "OTHER=\n", "# no assignment\n", "SSHD_OPTS=\r\n"}) deny([&] { d::validateEmptyOptions(env); });
    for (const auto& env : {"SSHD_OPTS=\"\"\n", "SSHD_OPTS=''\n", "SSHD_OPTS=\n", " # comment\n\tSSHD_OPTS=  \n\n"}) { d::validateEmptyOptions(env); ++checks; }
    d::validatePolicies({{"ssh_root_login","no"},{"ssh_pubkey_auth","yes"},{"ssh_use_pam","yes"},{"ssh_max_auth_tries","3"},{"ssh_port","2222"}}); ++checks;
    for (const auto& policies : {std::map<std::string,std::string>{}, {{"unknown","yes"}}, {{"ssh_port","65536"}}, {{"ssh_use_pam","ENABLE"}}, {{"ssh_use_pam","no"}}, {{"ssh_pubkey_auth","no"}}, {{"ssh_root_login","yes"}}, {{"ssh_max_auth_tries","6"}}, {{"ssh_port","22 23"}}}) deny([&] { d::validatePolicies(policies); });
    // Exact operation baseline: both map keys and metadata matter; atime does not.
    d::PersistentMetadata baseline;
    struct stat st{}; st.st_mode = S_IFREG | 0600; st.st_ino = 12; st.st_dev = 3;
    st.st_nlink = 1; st.st_size = 42; st.st_mtim = {10, 20}; st.st_ctim = {30, 40};
    baseline.roots[host] = {7, 12, 3, st.st_mode, 0, 0};
    baseline.attributes[host][""] = st;
    d::requireStableMetadata(baseline, baseline); ++checks;
    auto accessed = baseline; accessed.attributes[host][""].st_atim = {99, 12};
    d::requireStableMetadata(baseline, accessed); ++checks;
    const std::vector<std::function<void(struct stat&)>> changes = {
        [](auto& v){++v.st_dev;}, [](auto& v){++v.st_ino;}, [](auto& v){v.st_mode = S_IFDIR|0600;},
        [](auto& v){v.st_mode = S_IFREG|0644;}, [](auto& v){v.st_mode |= S_ISUID;},
        [](auto& v){++v.st_uid;}, [](auto& v){++v.st_gid;}, [](auto& v){++v.st_nlink;},
        [](auto& v){++v.st_size;}, [](auto& v){++v.st_mtim.tv_sec;}, [](auto& v){++v.st_mtim.tv_nsec;},
        [](auto& v){++v.st_ctim.tv_sec;}, [](auto& v){++v.st_ctim.tv_nsec;}
    };
    for (const auto& change : changes) {
        auto other = baseline; change(other.attributes[host][""]);
        deny([&]{d::requireStableMetadata(baseline, other);});
    }
    for (unsigned i=0; i<7; ++i) {
        auto other = baseline;
        if (i==0) ++other.roots[host].mount;
        if (i==1) ++other.roots[host].inode;
        if (i==2) other.attributes[host]["added"] = st;
        if (i==3) other.attributes[host].clear();
        if (i==4) {other.attributes[host].clear(); other.attributes[host]["renamed"] = st;}
        if (i==5) {other.roots.clear(); other.roots[host+".new"] = baseline.roots.at(host);}
        if (i==6) {other.attributes.clear(); other.attributes[host+".new"][""] = st;}
        deny([&]{d::requireStableMetadata(baseline, other);});
    }
    const auto proof = [&](const d::PersistentMetadata& current) {
        return d::persistentProof(baseline, [&]{return current;}, [](const auto&){});
    };
    require(proof(baseline)==s::ProofState::Proven && proof(accessed)==s::ProofState::Proven, "stable/atime P failed"); ++checks;
    for (const auto& change : changes) {
        auto other=baseline; change(other.attributes[host][""]);
        require(proof(other)==s::ProofState::NonCompliant, "metadata drift P not NonCompliant"); ++checks;
    }
    auto stricter=baseline; stricter.attributes[host][""].st_mode=S_IFREG|0400;
    require(proof(stricter)==s::ProofState::NonCompliant, "stricter mode accepted"); ++checks;
    auto publicBaseline=baseline; publicBaseline.attributes[host][""].st_mode=S_IFREG|0644;
    auto privateCurrent=publicBaseline; privateCurrent.attributes[host][""].st_mode=S_IFREG|0600;
    require(d::persistentProof(publicBaseline, [&]{return privateCurrent;}, [](const auto&){})==s::ProofState::NonCompliant, "0644 to 0600 accepted"); ++checks;
    for (auto status : {ActivationStatus::SnapshotFailed, ActivationStatus::ChecksumMismatch, ActivationStatus::UnsupportedConfiguration, ActivationStatus::TimedOut}) {
        require(d::persistentProof(baseline, [&]() -> d::PersistentMetadata {throw fic::service::detail::Failure(status,"read failure");}, [](const auto&){})==s::ProofState::NotProven, "failed metadata acquisition proven"); ++checks;
    }
    for (bool manifest : {false,true}) {
        Fixture changed;
        if (manifest) changed.bytes[dir+"/new.conf"]="Port 22\n";
        else changed.bytes[mainFile]+="Port 22\n";
        auto current=baseline;
        if (manifest) current.attributes[host]["new.conf"]=st;
        require(d::persistentProof(baseline, [&]{return current;}, [&](const auto&){changed.closure();})==s::ProofState::NonCompliant, "SHA/manifest drift not rejected"); ++checks;
    }
    for (auto mode : {0600,0400}) {st.st_mode=S_IFREG|mode; d::requireSafePrivateHostKey(st); ++checks;}
    for (auto mode : {0644,0640,0660,0700,04600,02600,01600}) {
        st.st_mode=S_IFREG|mode; deny([&]{d::requireSafePrivateHostKey(st);});
    }
    st.st_mode=S_IFLNK|0600; deny([&]{d::requireSafePrivateHostKey(st);});
    st.st_mode=S_IFREG|0600; st.st_uid=123; deny([&]{d::requireSafePrivateHostKey(st);});
    require(f.closure().hostKeys.count(host) && !f.closure().hostKeys.count(host+".pub"), "public companion treated as private key"); ++checks;
    for (const auto* root : {"no","prohibit-password","forced-commands-only"}) {d::validatePolicies({{"ssh_root_login",root}}); ++checks;}
    for (const auto* id : {"ssh_port","ssh_max_auth_tries"}) {
        for (const auto* v : {"1", id==std::string("ssh_port") ? "65535" : "5"}) {d::validatePolicies({{id,v}}); ++checks;}
        for (const auto* v : {"0","-1","+1","01","1x", id==std::string("ssh_port") ? "65536" : "6"}) deny([&]{d::validatePolicies({{id,v}});});
    }
    for(const auto* bytes:{"EXTRAOPTIONS=\n","EXTRAOPTIONS=''\n","EXTRAOPTIONS=\"\"\n","# stock ALT environment\nEXTRAOPTIONS=\n"}) {
        d::validateEmptyOptions(bytes,"EXTRAOPTIONS");++checks;
    }
    for(const auto* bytes:{"SSHD_OPTS=\n","EXTRAOPTIONS=-p2222\n","EXTRAOPTIONS=-f/other\n","EXTRAOPTIONS=-oUsePAM=no\n","EXTRAOPTIONS=\nEXTRAOPTIONS=\n","EXTRAOPTIONS=\nUNKNOWN=\n"})
        deny([&]{d::validateEmptyOptions(bytes,"EXTRAOPTIONS");});
    const auto profile=d::inputProfile();
    if(profile.alt) {
        require(profile.unit=="sshd.service" && profile.mainFile=="/etc/openssh/sshd_config" &&
                profile.fragments=="/etc/openssh/sshd_config.local.d" && profile.environment=="/etc/sysconfig/sshd" && profile.optionVariable=="EXTRAOPTIONS",
                "ALT input profile differs from native contract");++checks;
        ActivationRequest alt;alt.unit=profile.unit;d::InputBytes bytes{{profile.mainFile,"Subsystem sftp /usr/lib/openssh/sftp-server\nAcceptEnv LANG LC_ALL\n"},{profile.environment,"EXTRAOPTIONS=\n"}};
        for(const auto* key:{"rsa","ecdsa","ed25519"}) {
            const auto path=profile.base+"/ssh_host_"+key+"_key";bytes[path]="private fixture";bytes[path+".pub"]="public fixture";
        }
        for(const auto& [path,value]:bytes)alt.paths.push_back({path,ControlledPathKind::File,sha(value),{}});
        require(d::validateClosure(alt,bytes,{{"ssh_use_pam","yes"}},profile).hostKeys.size()==3,"ALT defaults/all keygen keys coverage lost");++checks;
        auto missing=bytes;missing.erase(profile.base+"/ssh_host_rsa_key");deny([&]{d::validateClosure(alt,missing,{{"ssh_use_pam","yes"}},profile);});
    } else require(profile.unit=="ssh.service" && profile.mainFile==mainFile && profile.fragments==dir &&
            profile.environment=="/etc/default/ssh" && profile.optionVariable=="SSHD_OPTS" && !profile.alt,
            "Debian/Ubuntu supported input profile changed");++checks;
    // Public adapter malformed references fail before any runtime activation.
    for (auto request : {s::SshVerifiedActivationRequest{}, s::SshVerifiedActivationRequest{f.reference,{{"unknown","yes"}}}}) {
        const auto result = s::SshVerifiedActivationAdapter::activate(request);
        require(!result.success() && !result.activationAttempted && !result.activation.readinessConfirmed, "malformed reference invoked runtime"); ++checks;
    }
    s::SshVerifiedActivationRequest oversized{f.reference, {{"ssh_port","2222"}}};
    oversized.reference.timeout = std::chrono::milliseconds::max();
    require(!s::SshVerifiedActivationAdapter::activate(oversized).activationAttempted, "oversized deadline escaped validation"); ++checks;
    oversized.reference.timeout = std::chrono::seconds(10);
    oversized.reference.paths[0].kind = static_cast<ControlledPathKind>(99);
    require(!s::SshVerifiedActivationAdapter::activate(oversized).activationAttempted, "unknown object kind escaped validation"); ++checks;
    for(const auto* endpoint:{"127.0.0.1:2222","0.0.0.0:22","[::1]:2222","[::]:22"}) {
        require(d::UbuntuSshSocketFlow::parseEndpoint(endpoint)==endpoint,"literal socket endpoint changed");++checks;
    }
    require(d::UbuntuSshSocketFlow::parseEndpoint("[0:0:0:0:0:0:0:1]:2222")=="[::1]:2222","IPv6 canonicalization failed");++checks;
    for(const auto* endpoint:{"localhost:22","[fe80::1%lo]:22","127.0.0.1:0","127.0.0.1:65536","127.0.0.1:22 rdomain 1","::1:22","[::1]22","127.0.0.1:-1"})
        deny([&]{d::UbuntuSshSocketFlow::parseEndpoint(endpoint);});
    std::cout << "SSH verified adapter " << checks << " contract checks PASS\n";
}
