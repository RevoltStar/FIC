#ifndef SSHRUNTIME_H
#define SSHRUNTIME_H

#include "platform/PlatformExecutableResolver.h"

#include <fic/core/process/ProcessExecutor.h>

#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

struct SshRuntimeOptions {
    std::filesystem::path configPath;
    std::filesystem::path includeBasePath;
    std::vector<std::string> serviceUnits;
    // Exact configuration-affecting arguments from a proven sshd launch.
    // When set, test mode follows that launch instead of inventing -f.
    bool useLaunchArguments = false;
    std::vector<std::string> launchArguments{};
    bool requireTrustedInputs = false;
    std::optional<std::string> plannedMain{};
};

struct SshActivationResult {
    bool ok = false;
    bool serviceActive = false;
    bool reloaded = false;
    std::string message;
};

// Effective SSH policy compliance. NonCompliant covers both a differing
// effective value and a conditional (Match) override weakening the policy;
// Unknown means the effective state could not be determined at all
// (sshd unavailable, sshd -T failed) and callers must fail closed.
enum class SshCompliance {
    Compliant,
    NonCompliant,
    Unknown
};

struct SshComplianceResult {
    SshCompliance compliance = SshCompliance::Unknown;
    std::string error;
};

using SshCommandRunner = std::function<ProcessResult(
    const std::string&,
    const std::vector<std::string>&,
    const ProcessOptions&
)>;

class SshRuntime {
public:
    explicit SshRuntime(SshRuntimeOptions options,
                        const fic::platform::PlatformExecutableResolver& executables,
                        SshCommandRunner runner = {});

    bool effectiveValues(const std::string& parameter,
                         std::vector<std::string>& values,
                         std::string& error) const;
    bool verifyPolicyValue(const std::string& parameter,
                           const std::string& expectedValue,
                           std::string& error) const;
    // Tri-state effective compliance check used before any system mutation:
    // a configuration that is already compliant must not be mutated or owned.
    SshComplianceResult policyValueCompliance(
        const std::string& parameter,
        const std::string& expectedValue) const;
    // sshd -T acceptance check: the configuration is syntactically valid and
    // semantically accepted by sshd.
    bool validateConfiguration(std::string& error) const;
    bool validateSyntax(std::string& error) const;
    // Requires a separately trusted configuration closure which excludes
    // conditional overrides of the protected authentication directives.
    SshComplianceResult mfaConfigurationCompliance() const;
    SshActivationResult activateIfRunning() const;

private:
    using EffectiveConfiguration = std::map<std::string, std::vector<std::string>>;

    SshRuntimeOptions options_;
    const fic::platform::PlatformExecutableResolver& executables_;
    SshCommandRunner runner_;
    bool configurationProbe(const std::string& mode,ProcessResult&,std::string&,
                            const std::string& context = {}) const;

    bool loadEffectiveConfiguration(EffectiveConfiguration& configuration,
                                    std::string& error, const std::string& context = {}) const;
    SshComplianceResult verifyLoadedConfiguration(
        const EffectiveConfiguration& configuration,
        const std::string& parameter, const std::string& expectedValue) const;
    SshComplianceResult auditConditionalOverrides(
        const std::string& parameter, const std::string& expectedValue) const;
};

#endif // SSHRUNTIME_H
