#include "modules/dac/sudo/SudoProviderCapabilities.h"

#include <fic/core/process/ProcessExecutor.h>

#include <csignal>
#include <iostream>
#include <stdexcept>

using namespace fic::sudoers;
int main() {
    try {
        SudoProviderCapabilities capabilities;
        std::string error;
        const auto require = [](bool condition) {
            if (!condition) throw std::runtime_error("provider capability admission regression");
        };
        for (const std::string version : {"1.9.13p3", "1.9.16p2", "1.9.15p5", "1.9.17p2"}) {
            require(classifySudoProviderVersion("Sudo version " + version + "\n", capabilities, error));
            require(capabilities.provider == SudoProvider::Classic);
            require(capabilities.envReset == SudoCapabilityGuarantee::Configurable);
            require(capabilities.exemptGroupDisabled == SudoCapabilityGuarantee::Configurable);
        }
        require(classifySudoProviderVersion("sudo-rs 0.2.13-0ubuntu1.2\n", capabilities, error));
        require(capabilities.provider == SudoProvider::Rust);
        require(capabilities.envReset == SudoCapabilityGuarantee::VerifiedByConstruction);
        require(capabilities.exemptGroupDisabled == SudoCapabilityGuarantee::VerifiedByConstruction);
        require(!capabilities.continuationArgumentsProven);
        for (const std::string unknown : {"", "sudo-rs 0.2.12", "sudo-rs 0.3.0", "Sudo version 99.0", "sudo unknown"}) {
            require(!classifySudoProviderVersion(unknown, capabilities, error));
            require(capabilities.provider == SudoProvider::Unknown);
            require(capabilities.envReset == SudoCapabilityGuarantee::Unknown);
            require(!error.empty());
        }
        const auto options = detail::sudoVersionOptions();
        require(options.clearEnvironment);
        const auto env = ProcessExecutor::execute("/usr/bin/env", {}, options);
        require(env.success() && env.standardOutput == "PATH=/usr/bin\n");

        ProcessResult failure;
        failure.error = "permission denied";
        failure.standardError = "permission denied\n";
        failure.standardOutput = " \t\n";
        const std::string prefix = "Cannot inspect active sudo version: ";
        require(detail::sudoVersionFailure(failure) == prefix + "started=false, error=permission denied");

        failure = {};
        failure.started = true;
        failure.exitCode = 128 + SIGSEGV;
        require(detail::sudoVersionFailure(failure) == prefix + "started=true, exitCode=139");
        failure.exitCode = 2;
        failure.standardError = "bad option\n";
        failure.standardOutput = "usage\nexample";
        require(detail::sudoVersionFailure(failure) ==
                prefix + "started=true, exitCode=2, stderr=bad option, stdout=usage example");

        failure = {};
        failure.started = true;
        failure.exitCode = 137;
        failure.timedOut = true;
        require(detail::sudoVersionFailure(failure) == prefix + "started=true, exitCode=137, timedOut=true");
        failure.timedOut = false;
        failure.outputLimitExceeded = true;
        failure.exitCode = 0;
        failure.standardOutput = std::string(511, 'x') + "яя";
        failure.standardError = std::string(4096, 'z');
        require(detail::sudoVersionFailure(failure) ==
                prefix + "started=true, exitCode=0, outputLimitExceeded=true, stderr=" +
                std::string(512, 'z') + "..., stdout=" + std::string(511, 'x') + "...");

        std::cout << "provider version admission and construction capabilities PASS\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
