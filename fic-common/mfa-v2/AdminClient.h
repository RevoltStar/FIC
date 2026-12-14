#pragma once
#include <nlohmann/json.hpp>

namespace fic::mfa {
using Json = nlohmann::json;
struct Error {
    std::string code;
    std::string uid{};
};
Json translations(bool russian);
void validateProfile(const Json&);
Json parse(const std::string& operation, const Json& fields, Json reply);
Json call(const std::string& operation, Json fields = Json::object());
Json target(const std::string& operation, const Json& row, std::string key = {});
bool allowed(const std::string& operation, const Json& status, const Json& row);

struct Provisioning {
    std::string key, uri;
    explicit Provisioning(const Json& begin);
};
struct Matrix {
    int width;
    std::vector<unsigned char> modules;
    explicit Matrix(const std::string& uri);
    bool dark(int x, int y) const { return modules[y * width + x]; }
};
} // namespace fic::mfa
