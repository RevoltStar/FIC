#pragma once
#include <filesystem>
#include <nlohmann/json.hpp>
#include <sys/types.h>

namespace fic::identity::pam {
bool verifyEnrollmentCode(const unsigned char*, std::uint64_t, const std::string&);
struct MfaEnrollment {
    std::filesystem::path store="/etc/security/fic-mfa";
    std::filesystem::path receipts="/etc/security/fic-mfa-confirmed";
    std::filesystem::path passwd="/etc/passwd";
    bool ready(std::string&) const;
    nlohmann::json request(const nlohmann::json&, uid_t, bool active,
                           std::string* verifiedTarget = nullptr) const;
};
}
