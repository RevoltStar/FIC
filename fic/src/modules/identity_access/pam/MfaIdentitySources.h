#pragma once

#include <optional>
#include <sstream>
#include <string>

namespace fic::identity::pam {

// Parse only the databases used by the Debian MFA proofs. Callers must
// independently prove file provenance and bind the original bytes.
struct MfaIdentitySources {
    bool mixed = false;
    bool systemdPasswd = false;
    bool systemdShadow = false;
    bool sssShadow = false;
};

inline std::optional<MfaIdentitySources> mfaIdentitySources(
    const std::string& bytes, std::string& error, bool systemOnly = false) {
    MfaIdentitySources result;
    bool passwd = false, shadow = false;
    error = "ambiguous NSS configuration for MFA";
    if (bytes.find('\0') != bytes.npos) return {};
    std::istringstream lines(bytes);
    for (std::string line; std::getline(lines, line);) {
        const auto comment = line.find('#');
        if (comment != line.npos) line.erase(comment);
        const auto colon = line.find(':');
        std::istringstream left(line.substr(0, colon));
        std::string db, extra;
        if (!(left >> db) || (db != "passwd" && db != "shadow")) continue;
        bool& seen = db == "passwd" ? passwd : shadow;
        if (seen || colon == line.npos || (left >> extra)) return {};
        seen = true;
        std::istringstream sources(line.substr(colon + 1));
        std::string first, second;
        if (!(sources >> first) || first != "files" ||
            ((sources >> second) && ((second != "systemd" && second != "sss") || (sources >> extra)))) {
            error = "unsupported NSS " + db + " route for MFA";
            if (db == "passwd" && ((second == "systemd" && extra == "sss") ||
                                   (second == "sss" && extra == "systemd")))
                error += ": systemd can overlap the SSSD namespace";
            return {};
        }
        if (db == "passwd") {
            result.mixed = second == "sss";
            result.systemdPasswd = second == "systemd";
        } else {
            result.sssShadow = second == "sss";
            result.systemdShadow = second == "systemd";
        }
    }
    if (!passwd || !shadow) return {};
    // UserDB may overlap a qualified SSSD name even after a miss from sss.
    // Only the pre-existing System-only mixed proof permits shadow: files sss.
    if ((result.mixed && result.systemdShadow) ||
        (result.sssShadow && (!result.mixed || !systemOnly))) {
        error = "unsupported NSS shadow route for MFA";
        return {};
    }
    error.clear();
    return result;
}
}
