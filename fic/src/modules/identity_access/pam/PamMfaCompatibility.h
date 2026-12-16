#pragma once
#include "platform/PlatformProfile.h"
#include <functional>
#include "rollback/MutationJournal.h"
namespace fic::identity::pam {
// Caller retains identity -> SSH -> PAM domain through the guarded mutation.
// Private MFA owners, including partial ownership, pin their faillock contract.
using SystemMfaFaillockProof = std::function<bool(const fic::rollback::MutationRecord&,
    std::optional<fic::platform::PamFaillockStrategy>, std::string&)>;
bool checkMfaFaillockCompatibility(const fic::rollback::MutationJournal&,
    std::optional<fic::platform::PamFaillockStrategy>, std::string&,
    const SystemMfaFaillockProof& = {}, const PolicyRef* systemPolicy = nullptr);
}
