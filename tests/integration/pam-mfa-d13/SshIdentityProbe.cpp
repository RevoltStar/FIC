// Native fixture probe; only observes identity policy, never authenticates.
#include "SshIdentityScope.h"
#include <fic/core/runtime/FicRuntimePaths.h>

#include <charconv>
#include <iostream>
#include <string_view>
#include <unistd.h>

int main(int argc, char** argv) {
    using namespace fic::identity::pam::mfa_v2;
    if (geteuid() != 0) return 2;
    std::string detail;
    if (!fic::core::FicRuntimePaths::initializeProduction(detail)) return 2;
    if (argc == 2 && std::string_view(argv[1]) == "configuration") {
        std::cout << (proveSshMixedIdentityConfiguration().empty() ? "Unproven" : "Proven") << '\n';
        return 0;
    }
    if (argc != 4 || std::string_view(argv[1]) != "lookup") return 2;
    const std::string_view raw(argv[3]);
    std::uint32_t uid{};
    const auto parsed = std::from_chars(raw.data(),raw.data()+raw.size(),uid);
    if (parsed.ec != std::errc{} || parsed.ptr != raw.data()+raw.size() || uid == UINT32_MAX) return 2;
    const MfaSubjectStore store(StorePaths{},MfaProfile{});
    const auto scope = classifySshIdentity({uid,argv[2]},store).scope;
    switch (scope) {
    case SshIdentityScope::Unproven: std::cout << "Unproven\n"; break;
    case SshIdentityScope::Local: std::cout << "Local\n"; break;
    case SshIdentityScope::Domain: std::cout << "Domain\n"; break;
    }
    return 0;
}
