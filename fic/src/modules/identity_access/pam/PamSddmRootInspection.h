#pragma once

#include "platform/PlatformProfile.h"

#include <algorithm>
#include <sstream>
#include <vector>

namespace fic::identity::pam::sddm {
using ExclusionRule = fic::platform::PamTrustedAuthenticationExclusionRule;

enum class RuleState {
    Compliant,
    Upgradeable,
    Missing,
    Conflict
};

struct Inspection {
    RuleState state = RuleState::Conflict;
    std::size_t includeIndex = 0;
    std::size_t ruleIndex = 0;
};

inline std::vector<std::string> tokens(const std::string& line) {
    std::string code = line;
    const std::size_t comment = code.find('#');
    if (comment != std::string::npos) {
        code.erase(comment);
    }
    std::istringstream input(code);
    std::vector<std::string> result;
    std::string token;
    while (input >> token) {
        result.push_back(token);
    }
    return result;
}

inline std::vector<std::string> splitLines(const std::string& content) {
    std::vector<std::string> lines;
    std::istringstream input(content);
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(line);
    }
    return lines;
}

inline bool exactRule(const std::vector<std::string>& fields,
               const ExclusionRule& rule,
               const std::string& control) {
    if (fields.size() != 3 + rule.arguments.size() ||
        fields[0] != "auth" || fields[1] != control ||
        fields[2] != rule.module) {
        return false;
    }
    return std::equal(rule.arguments.begin(), rule.arguments.end(),
                      fields.begin() + 3);
}

inline const std::string& enforcedControl(const ExclusionRule& rule) {
    return rule.enforcedControl.empty() ? rule.control : rule.enforcedControl;
}

inline bool rootSucceedIfRule(const std::vector<std::string>& fields) {
    if (fields.size() < 6 || fields[0] != "auth" ||
        std::filesystem::path(fields[2]).filename() != "pam_succeed_if.so") {
        return false;
    }
    for (std::size_t i = 3; i + 2 < fields.size(); ++i) {
        if (fields[i] == "user" && fields[i + 1] == "!=" &&
            fields[i + 2] == "root") {
            return true;
        }
    }
    return false;
}

inline bool commonAuthInclude(const std::vector<std::string>& fields,
                       const ExclusionRule& rule) {
    return fields.size() == 2 && fields[0] == "@include" &&
        fields[1] == rule.insertBeforeIncludeTarget;
}

inline Inspection inspectContent(const std::string& content,
                          const ExclusionRule& rule,
                          std::string& error) {
    const auto lines = splitLines(content);
    std::size_t knownCount = 0;
    std::size_t knownIndex = 0;
    bool knownIsEnforced = false;
    std::size_t includeCount = 0;
    std::size_t includeIndex = 0;
    bool conflictingRootRule = false;

    for (std::size_t i = 0; i < lines.size(); ++i) {
        const auto fields = tokens(lines[i]);
        if (fields.empty()) {
            continue;
        }
        const bool isEnforced =
            exactRule(fields, rule, enforcedControl(rule));
        const bool isNative =
            !isEnforced && exactRule(fields, rule, rule.control);
        if (isEnforced || isNative) {
            ++knownCount;
            knownIndex = i;
            knownIsEnforced = isEnforced;
            continue;
        }
        if (rootSucceedIfRule(fields)) {
            conflictingRootRule = true;
        }
        if (commonAuthInclude(fields, rule)) {
            ++includeCount;
            includeIndex = i;
        }
    }

    if (includeCount != 1) {
        error = "SDDM PAM topology must contain exactly one @include " +
            rule.insertBeforeIncludeTarget;
        return {RuleState::Conflict, 0, 0};
    }
    if (knownCount > 1) {
        error = "SDDM PAM topology contains duplicate root exclusion rules";
        return {RuleState::Conflict, includeIndex, knownIndex};
    }
    if (conflictingRootRule) {
        error = "SDDM PAM topology contains an unmanaged root exclusion rule";
        return {RuleState::Conflict, includeIndex, knownIndex};
    }
    if (knownCount == 1) {
        if (knownIndex >= includeIndex) {
            error = "SDDM root exclusion rule is not placed before common-auth";
            return {RuleState::Conflict, includeIndex, knownIndex};
        }
        error.clear();
        return {knownIsEnforced ? RuleState::Compliant : RuleState::Upgradeable,
                includeIndex, knownIndex};
    }
    error.clear();
    return {RuleState::Missing, includeIndex, 0};
}

inline const ExclusionRule* rootSddmContract(
    const fic::platform::PamPlatformConfig& platform,
    std::string& error) {
    const ExclusionRule* selected = nullptr;
    for (const auto& rule : platform.trustedAuthenticationExclusions) {
        if (rule.service != "sddm" || rule.excludedUser != "root" ||
            rule.reason != fic::platform::
                PamTrustedAuthenticationExclusionReason::
                    ExplicitSubjectExclusion) {
            continue;
        }
        if (selected != nullptr) {
            error = "platform declares multiple SDDM root exclusion contracts";
            return nullptr;
        }
        selected = &rule;
    }
    if (selected == nullptr || !selected->source.has_value() ||
        selected->control.empty() || selected->module.empty() ||
        selected->arguments.empty() ||
        selected->insertBeforeIncludeTarget.empty() ||
        selected->enforcedControl.empty()) {
        error = "platform does not declare a complete SDDM root exclusion contract";
        return nullptr;
    }
    error.clear();
    return selected;
}

} // namespace fic::identity::pam::sddm
