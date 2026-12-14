#pragma once

#include "MfaEnrollmentFlow.h"

namespace fic::identity::pam::mfa_v2::enrollment {
bool generate(std::string& token, std::uint64_t& id);
std::string verifier(const Subject&, Grant, std::string_view token);
EnrollmentResult charge(Grant&, std::uint64_t now);
} // namespace fic::identity::pam::mfa_v2::enrollment
