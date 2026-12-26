#include "modules/net/ssh/Ssh.h"
#include "modules/net/ssh/SshMfaPolicy.h"
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include <fic/core/config/ModuleConfigFileHandler.h>
#include <grp.h>
#include <sys/stat.h>
#include "modules/net/ssh/policies/NET_ssh_port.h"
#include "modules/net/ssh/policies/NET_ssh_max_auth_tries.h"
#include "modules/net/ssh/policies/NET_ssh_root_login.h"
#include "modules/net/ssh/policies/NET_ssh_pubkey_auth.h"
#include "modules/net/ssh/policies/NET_ssh_use_pam.h"
#include "policy/registry/PolicyRegistryInitialization.h"
#include "../../../platform/SddmTestProfiles.h"

#include <fic/core/runtime/FicRuntimePaths.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TempTree {
public:
    TempTree(const std::string& pattern) {
        char* created = ::mkdtemp(const_cast<char*>(pattern.data()));
        if (created == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        root = created;
    }

    ~TempTree() {
        std::error_code ignored;
        std::filesystem::permissions(root,
            std::filesystem::perms::owner_all, ignored);
        std::filesystem::remove_all(root, ignored);
    }

    std::filesystem::path root;
};

void writeFile(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream.is_open()) {
        throw std::runtime_error("could not create " + path.string());
    }
    stream << content;
}

const char* kSshPolicyNames[] = {
    "ssh_port", "ssh_max_auth_tries", "ssh_root_login",
    "ssh_pubkey_auth", "ssh_use_pam"};

std::unique_ptr<Ssh> makeSshPolicy(
    const std::string& policyName,
    const fic::platform::SshPlatformConfig& config,
    const fic::platform::PlatformExecutableResolver& executables) {
    if (policyName == "ssh_port")
        return std::make_unique<NET_ssh_port>(config, executables);
    if (policyName == "ssh_max_auth_tries")
        return std::make_unique<NET_ssh_max_auth_tries>(config, executables);
    if (policyName == "ssh_root_login")
        return std::make_unique<NET_ssh_root_login>(config, executables);
    if (policyName == "ssh_pubkey_auth")
        return std::make_unique<NET_ssh_pubkey_auth>(config, executables);
    if (policyName == "ssh_use_pam")
        return std::make_unique<NET_ssh_use_pam>(config, executables);
    throw std::runtime_error("unknown SSH policy: " + policyName);
}

// Fixture: temp sshd_config plus a resolver that is never invoked (no real
// apply runs) and NET.conf written per scenario into the test config dir.
struct SshFixture {
    TempTree tree;
    std::unique_ptr<fic::platform::PlatformExecutableResolver> executables;

    SshFixture() : tree("/tmp/fic-ssh-mfa-dep-XXXXXX") {
        fic::platform::PlatformExecutables empty;
        fic::platform::PlatformExecutableResolverOptions options;
        options.enforceTrustedOwnership = false;
        executables =
            std::make_unique<fic::platform::PlatformExecutableResolver>(
                std::move(empty), options);
        writeFile(tree.root / "sshd_config", "Port 22\n");
    }

    fic::platform::SshPlatformConfig sshConfigFromProfile(
        const fic::platform::PlatformProfile& profile) const {
        // Contract fields (applyContract, sshMfaRequiredSupported, units)
        // come from the real profile; filesystem paths are redirected to the
        // hermetic fixture tree.
        fic::platform::SshPlatformConfig config = profile.ssh;
        config.configPath = tree.root / "sshd_config";
        config.includeBasePath = tree.root;
        return config;
    }

    void writeNetConfig() const {
        const std::filesystem::path configDir =
            fic::core::FicRuntimePaths::get().configDir;
        std::filesystem::create_directories(configDir);
        std::ofstream out(configDir / "NET.conf", std::ios::trunc);
        out << "_schema_version=1\n";
        for (const char* name : kSshPolicyNames) {
            out << name << ".status=ENABLE\n" << name << ".value=1\n";
        }
    }
};

// Neither public MFA policy is registered yet. Real ordinary SSH policy
// constructors must not introduce dangling references on either Debian profile.
void testNoPublicMfaDependency() {
    for (const auto& profile : {fic::platform::makeDebian12SddmTestProfile(),
                                fic::platform::makeDebian13SddmTestProfile()}) {
        SshFixture fixture;
        fixture.writeNetConfig();
        PolicyList policies;
        const auto config = fixture.sshConfigFromProfile(profile);
        for (const auto* name : kSshPolicyNames) {
            auto policy = makeSshPolicy(name, config, *fixture.executables);
            require(policy->dependencies().empty(), "ordinary SSH has a dependency on an unavailable MFA policy");
            policies.push_back(std::move(policy));
        }
        PolicyRegistry registry; std::string error;
        require(buildPolicyRegistry(std::move(policies), registry, error), error);
        require(!registry.findPolicy({"NET","SshEdit","ssh_mfa_required"}) &&
                !registry.findPolicy({"IDENTITY_ACCESS","PAM","mfa_required"}) &&
                !registry.findPolicy({"IDENTITY_ACCESS","PAM","mfa_unlock_grace_period"}),
                "MFA unexpectedly exposed as a user policy");
    }
}
void testInternalGraceConfiguration() {
    // The production authority is root:fic 02750/0640. No host configuration or
    // account is changed; a missing authority skips only this root fixture.
    const auto* group = ::getgrnam("fic");
    if (::geteuid() != 0 || !group) {
        std::cout << "SKIP: trusted configuration capture requires root and existing fic group\n";
        return;
    }
    const auto gid = group->gr_gid;
    const auto directory = fic::core::FicRuntimePaths::get().configDir;
    for (const auto& path : {directory.parent_path(), directory}) {
        require(::chown(path.c_str(), 0, gid) == 0 && ::chmod(path.c_str(), 02750) == 0,
                "fixture authority directory");
    }
    const auto put = [&](const char* name, const std::string& body) {
        const auto path = directory/name;
        writeFile(path, body);
        require(::chown(path.c_str(),0,gid)==0 && ::chmod(path.c_str(),0640)==0,
                "fixture authority file");
    };
    put("NET.conf", "_schema_version=1\n");
    const auto desired = [&](const std::string& body, bool enabled) {
        put("IDENTITY_ACCESS.conf", std::string("mfa_required.status=") +
            (enabled ? "ENABLE\n" : "DISABLE\n") + body);
        return fic::ssh::captureMfaConfiguration();
    };
    require(desired("",false).unlockGraceMinutes==0,"missing internal value default is not zero");
    for (const auto& token : {"-1","0","1","5","60"}) {
        for (bool enabled : {false,true}) {
            desired("",enabled);
            ModuleConfigFileHandler handler("IDENTITY_ACCESS");
            require(handler.loadConfig() && handler.setPolicyValue("mfa_unlock_grace_period",token) &&
                    handler.saveConfig(),"existing handler cannot save internal value");
            const auto captured=fic::ssh::captureMfaConfiguration();
            require(captured.enabled==enabled && captured.unlockGraceMinutes==std::stoll(token),
                    "internal companion changed enable gate or was not captured");
            std::string error;
            require(fic::ssh::mfaConfigurationMatches(captured,error),error);
            put("IDENTITY_ACCESS.conf",captured.identity.content+"# concurrent edit\n");
            require(!fic::ssh::mfaConfigurationMatches(captured,error),"desired generation drift admitted");
        }
    }
    for (const auto& token : {"","-2","61","01","-01","+1","1.0","foo","-0","1 2"}) {
        require(!desired(std::string("mfa_unlock_grace_period.value=")+token+"\n",false).unlockGraceMinutes,
                std::string("invalid internal value defaulted or accepted: ")+token);
    }
    // Call the new production coordinator path, not only its parser/store.
    // An unloaded journal deliberately cannot authorize any backend effects.
    const auto journalPath=directory.parent_path()/"unused-grace-journal.json";
    fic::rollback::MutationJournal journal(journalPath);
    fic::platform::PlatformProfile profile;profile.id="debian-13";
    const auto stateFile=fic::core::FicRuntimePaths::get().dataDir/"mfa-activation.state";
    require(!std::filesystem::exists(stateFile),"unexpected fixture activation");
    for (const auto& token : {"-1","0","60"}) {
        desired(std::string("mfa_unlock_grace_period.value=")+token+"\n",false);
        const auto result=fic::identity::pam::applyMfaUnlockGracePeriod(profile,journal);
        require(result.ok && !result.applied,"disabled companion apply refused/requested effects: "+result.detail);
    }
    put("IDENTITY_ACCESS.conf","mfa_required.status=DISABLE\nmfa_unlock_grace_period.value=61\n");
    require(!fic::identity::pam::applyMfaUnlockGracePeriod(profile,journal).ok,
            "coordinator accepted invalid desired value");
    desired("mfa_unlock_grace_period.value=5\n",true);
    require(!fic::identity::pam::applyMfaUnlockGracePeriod(profile,journal).ok,
            "companion apply enabled MFA without existing owners");
    require(!std::filesystem::exists(journalPath) && !std::filesystem::exists(stateFile),
            "companion validation/off/no-owner path created journal or applied state");
    // Full ENABLE must reject before even trying SSH/PAM with an unusable
    // journal and no executables. It must not publish the captured invalid value.
    desired("mfa_unlock_grace_period.value=61\n",true);
    fic::platform::PlatformExecutableResolverOptions resolverOptions;
    resolverOptions.enforceTrustedOwnership=false;
    fic::platform::PlatformExecutableResolver resolver(fic::platform::PlatformExecutables{},resolverOptions);
    const auto invalid=fic::identity::pam::applyMfa(profile,resolver,journal);
    require(!invalid.ok && !invalid.applied && invalid.detail.find("invalid internal mfa_unlock_grace_period")!=std::string::npos,
            "full ENABLE did not reject invalid Grace before backend work: "+invalid.detail);
    const auto captured=fic::ssh::captureMfaConfiguration();
    require(!std::filesystem::exists(journalPath) && !std::filesystem::exists(stateFile),
            "invalid full ENABLE created journal/applied state");
    // Existing independent guards still fail; invalid Grace must not mask them.
    const auto disable=fic::identity::pam::disableMfa(profile,resolver,journal);
    require(!disable.ok && disable.detail.find("invalid internal mfa_unlock_grace_period")==std::string::npos,
            "DISABLE bypassed journal guard or still validated Grace");
    require(::chmod(captured.identityPath.c_str(),0666)==0,"untrusted fixture mode");
    bool authorityRefused=false;
    try {(void)fic::ssh::captureMfaConfiguration();} catch(const std::exception&) {authorityRefused=true;}
    require(authorityRefused,"invalid Grace bypassed configuration authority");
    require(::chmod(captured.identityPath.c_str(),0640)==0,"restore authority mode");
    put("IDENTITY_ACCESS.conf","mfa_required.status=BAD\nmfa_unlock_grace_period.value=61\n");
    bool statusRefused=false;
    try {(void)fic::ssh::captureMfaConfiguration();} catch(const std::exception&) {statusRefused=true;}
    require(statusRefused,"invalid Grace bypassed MFA status validation");
    put("NET.conf","ssh_use_pam.status=ENABLE\nssh_use_pam.value=no\n");
    put("IDENTITY_ACCESS.conf","mfa_required.status=ENABLE\nmfa_unlock_grace_period.value=61\n");
    bool sshConflictRefused=false;
    try {(void)fic::ssh::captureMfaConfiguration();} catch(const std::exception&) {sshConflictRefused=true;}
    require(sshConflictRefused,"invalid Grace bypassed conflicting SSH policy validation");
    put("NET.conf","_schema_version=1\n");
    std::string error;
    require(journal.initializeOrLoad(error),error);
    auto off=desired("mfa_unlock_grace_period.value=61\n",false);
    require(!fic::ssh::requiredMfaForOperation(journal,off.netPath,off.net),
            "ordinary SSH operation acquired MFA dependency from invalid Grace");
    std::optional<AtomicTargetState> releaseGeneration;
    fic::ssh::proveSshMfaUninstallReleased(journal,releaseGeneration);
    require(releaseGeneration.has_value(),"uninstall release proof did not pin NET authority");
    auto activeDesired=desired("mfa_unlock_grace_period.value=61\n",true);
    bool ownerRefused=false;
    try {(void)fic::ssh::requiredMfaForOperation(journal,activeDesired.netPath,activeDesired.net);}
    catch(const std::exception& e) {ownerRefused=std::string(e.what()).find("MFA ENABLE requested but no MFA ownership recorded")!=std::string::npos;}
    if(fic::platform::makeBuildPlatformProfile().id=="debian-13")
        require(ownerRefused,"ordinary SSH must block pending ENABLE without reporting journal corruption");
    // Configuration CAS covers invalid desired bytes just as valid bytes.
    put("IDENTITY_ACCESS.conf",activeDesired.identity.content+"# concurrent edit\n");
    require(!fic::ssh::mfaConfigurationMatches(activeDesired,error),"invalid Grace bypassed configuration CAS");

    // Match existing configuration-reader semantics, not an alternate parser:
    // whole lines containing # are ignored, first duplicate is authoritative.
    require(desired("mfa_unlock_grace_period.value=-1 # ignored\n",true).unlockGraceMinutes==0,
            "configuration comment semantics diverged");
    require(desired("mfa_unlock_grace_period.value=5\nmfa_unlock_grace_period.value=-1\n",true)
            .unlockGraceMinutes==5,"configuration duplicate semantics diverged");
}
} // namespace

int main() {
    // Policy::log() and ModuleConfigFileHandler require initialized FIC
    // runtime paths (logger output, module config directory).
    TempTree runtimeTree("/tmp/fic-ssh-mfa-runtime-XXXXXX");
    {
        auto paths = fic::core::FicProductPaths::production();
        paths.privateBinDir = runtimeTree.root / "bin";
        paths.configDir = runtimeTree.root / "config";
        paths.languageDir = runtimeTree.root / "lang";
        paths.logDir = runtimeTree.root / "log";
        paths.notifyDir = runtimeTree.root / "notify";
        paths.dataDir = runtimeTree.root / "data";
        paths.shareDir = runtimeTree.root / "share";
        paths.imageDir = runtimeTree.root / "image";
        paths.runtimeDir = runtimeTree.root / "run";
        paths.lockStatusFile = runtimeTree.root / "lockstatus";
        paths.commandHashFile = runtimeTree.root / "data/commandhash.txt";
        paths.deviceDatabaseFile = runtimeTree.root / "data/devices.db";
        paths.deviceDatabaseLockFile = runtimeTree.root / "log/devices.lock";
        paths.lockDebugLogFile = runtimeTree.root / "log/db-lock.log";
        std::filesystem::create_directories(paths.configDir);
        std::filesystem::create_directories(paths.logDir);
        std::filesystem::create_directories(paths.dataDir);
        std::filesystem::create_directories(paths.runtimeDir);
        writeFile(paths.configDir / "AUDIT.conf",
                  "_schema_version=1\n"
                  "log_level.status=ENABLE\n"
                  "log_level.value=ERROR\n");
        std::string error;
        if (!fic::core::FicRuntimePaths::initialize(paths, error)) {
            std::cerr << "FAIL: runtime paths initialization: " << error
                      << '\n';
            return 1;
        }
    }

    const struct { const char* name; void (*test)(); } tests[] = {
        {"No dependency on absent public MFA on Debian 12/13", testNoPublicMfaDependency},
        {"Internal Grace capture through trusted existing configuration",testInternalGraceConfiguration},
    };
    std::size_t failures = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "PASS: " << name << '\n';
        } catch (const std::exception& exception) {
            ++failures;
            std::cerr << "FAIL: " << name << ": " << exception.what() << '\n';
        }
    }
    return failures == 0 ? 0 : 1;
}
