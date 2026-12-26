#pragma once

#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

namespace fic::identity::pam::mfa_v2 {

struct ManagedVncConfiguration {
    std::string display, owner, allowed, digest;
    std::vector<std::string> users;
};

std::optional<ManagedVncConfiguration> readManagedVncConfiguration();
bool verifyManagedVncServer(const ManagedVncConfiguration& configuration);
std::optional<std::string> proveManagedVncPeer(pid_t peer, uid_t serverUid,const std::string& user);

} // namespace fic::identity::pam::mfa_v2
