#pragma once
#include <string>
#include <unordered_map>

namespace fic::prelogin {
class PreLoginTexts {
public:
    using Dictionary = std::unordered_map<std::string, std::string>;
    explicit PreLoginTexts(const Dictionary& dictionary = {});
    const std::string& get(const std::string& key) const;
    const std::string& state(const std::string& token) const;
    std::string format(const std::string& key, const std::string& argument) const;

    static constexpr auto environmentName = "FIC_PRELOGIN_TEXTS";
    std::string frontendEnvironment() const;
    static PreLoginTexts fromEnvironment(const char* value);
private:
    Dictionary texts_;
};
}
