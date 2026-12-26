#pragma once
#include "Provisioning.h"

#include <nlohmann/json.hpp>

namespace fic::mfa {
using Json = nlohmann::json;
struct Error {
    std::string code;
    std::string uid{};
    std::string cause{};
    std::uint64_t retired = 0;
};
Json translations(bool russian);
bool confirmedActivation(const Json& status);
void validateProfile(const Json&);
Json parse(const std::string& operation, const Json& fields, Json reply);
Json call(const std::string& operation, Json fields = Json::object());
Json target(const std::string& operation, const Json& row, std::string key = {});
bool allowed(const std::string& operation, const Json& status, const Json& row);

Provisioning provisioningFromBegin(const Json&);
} // namespace fic::mfa
