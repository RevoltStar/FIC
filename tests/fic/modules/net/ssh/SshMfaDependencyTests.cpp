#include "modules/net/ssh/Ssh.h"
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
                !registry.findPolicy({"IDENTITY_ACCESS","PAM","mfa_required"}),
                "MFA unexpectedly exposed as a user policy");
    }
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
