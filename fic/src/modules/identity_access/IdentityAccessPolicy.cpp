#include "modules/identity_access/IdentityAccessPolicy.h"

namespace {

std::mutex identityConfigurationMutex;

} // namespace

IdentityAccessPolicy::IdentityAccessPolicy(const char* submodule)
    : Policy() {
    initializeModuleConfiguration("IDENTITY_ACCESS");
    this->submoduleName = submodule;
}

std::mutex& IdentityAccessPolicy::configurationMutex() {
    return identityConfigurationMutex;
}
