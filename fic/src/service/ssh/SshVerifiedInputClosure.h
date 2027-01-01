#pragma once
#include "service/VerifiedConfigServiceActivator.h"
#include <set>
namespace fic::service::ssh {
enum class SshActivationIntent { SelectedPolicies, ConfigurationRelease };
}
namespace fic::service::ssh::detail {
// Bytes already checked against caller references. No filesystem enumeration,
// ownership enrollment or inferred reference digests in this classifier.
struct InputProfile {
    std::string unit, mainFile, base, fragments, environment, optionVariable;
    bool alt=false;
    bool debian13=false;
    bool sshMfa=false;
};
InputProfile inputProfile();
using InputBytes = std::map<std::string, std::string>;
struct Closure {
    std::vector<std::string> order;
    std::set<std::string> negativeSetDirectories;
    std::set<std::string> hostKeys;
    // Zero-based physical source positions; repeated logical visits retained
    // in order, while each physical Port is planned once by the caller.
    std::map<std::string,std::set<std::size_t>> globalPorts;
};
Closure validateClosure(const ActivationRequest&, const InputBytes&, const std::map<std::string, std::string>& policies, const InputProfile& profile=inputProfile(), SshActivationIntent intent=SshActivationIntent::SelectedPolicies, bool requireMfa=false);
void validateCompatibleDropIn(const std::string& bytes);
void validateEmptyOptions(const std::string& bytes, const std::string& variable="SSHD_OPTS");
void validateLaunchProfile(const std::map<std::string, std::string>& launch, const InputProfile&, bool socketProfile);
std::set<std::string> discoverHostKeys(const ActivationRequest&, const InputBytes&,
    const std::map<std::string,std::string>& policies,SshActivationIntent intent=SshActivationIntent::SelectedPolicies,bool requireMfa=false);
void validatePolicies(const std::map<std::string, std::string>& policies,SshActivationIntent intent=SshActivationIntent::SelectedPolicies);
} // namespace fic::service::ssh::detail
