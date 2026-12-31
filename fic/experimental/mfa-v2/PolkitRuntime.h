#pragma once

#include <memory>
#include <string>
#include <security/pam_appl.h>

namespace fic::identity::pam::mfa_v2::admin {
class Authority;

class PolkitRuntime {
public:
    explicit PolkitRuntime(Authority&, std::string& error);
    ~PolkitRuntime();
    bool poll(std::string& error);

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

bool polkitStockDeployment();
bool polkitRuntimeReady();
bool polkitAdmission();
int authenticatePolkit(pam_handle_t*, const std::string& user);
}
