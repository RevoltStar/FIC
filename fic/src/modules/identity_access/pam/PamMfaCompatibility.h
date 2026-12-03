#pragma once
#include "platform/PlatformProfile.h"
#include "rollback/MutationJournal.h"
namespace fic::identity::pam {
// Caller retains identity -> SSH -> PAM domain through the guarded mutation.
// A private SSH owner, including partial ownership, pins its faillock contract.
bool checkMfaFaillockCompatibility(const fic::rollback::MutationJournal&,
    std::optional<fic::platform::PamFaillockStrategy>, std::string&);
}
