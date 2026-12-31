#pragma once

#include "platform/PlatformProfile.h"
#include <optional>

namespace fic::identity::pam::mfa_v2 {

struct SystemLoginTopology {
    std::string digest;
    bool loginOnly = false;
    std::optional<fic::platform::PamFaillockStrategy> faillock;
};

// Proves an already-published System login stack for a qualified platform.
// Files and module directories must be supplied by the trusted platform
// composition. Success is evidence about the graph, not activation ownership.
std::optional<SystemLoginTopology> verifySystemLoginTopology(
    const fic::platform::PlatformProfile&, const std::filesystem::path& nsswitch,
    std::string& error, const std::string* projectedLogin = nullptr,
    const std::string* earlierFaillockConfig = nullptr);

// Fixture profile retained for graph fixtures. System publication uses the
// login-only projection to keep common-auth and all other services intact.
const char* loginFactorRules();
std::optional<std::string> projectSystemLoginAuth(const fic::platform::PlatformProfile&,
                                                bool combinedInput = false);
struct LockerPrimaryRules {
    std::string local;
    std::optional<std::string> domain;
};
std::optional<LockerPrimaryRules> projectLockerPrimary(const fic::platform::PlatformProfile&);
std::string proveSystemPrivilegeAuth(const fic::platform::PlatformProfile&,
                                     const std::string& service, const std::string& candidate, std::string& error);

} // namespace fic::identity::pam::mfa_v2
