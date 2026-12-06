#pragma once
#include <string>
#include <vector>
namespace fic::identity::pam {
inline constexpr char rootDmModule[] = "pam_fic_mfa_session.so";
struct RootDmRoute {
    const char *service;
    const char *worker;
};
inline const std::vector<RootDmRoute> &rootDmRoutes() {
    static const std::vector<RootDmRoute> routes{
        {"sddm", "/usr/lib/x86_64-linux-gnu/sddm/sddm-helper"},
        {"lightdm", "/usr/sbin/lightdm"},
        {"gdm-password", "/usr/libexec/gdm-session-worker"}};
    return routes;
}
inline const RootDmRoute *rootDmRoute(const std::string &service) {
    for (const auto &route : rootDmRoutes())
        if (service == route.service)
            return &route;
    return nullptr;
}
} // namespace fic::identity::pam
