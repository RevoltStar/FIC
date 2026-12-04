#pragma once
#include <algorithm>
#include <string_view>

namespace fic::identity::pam {
// The existing enrollment contract is deliberately TOTP-only: exactly one
// 160-bit BASE32 seed and its TOTP marker; no HOTP, scratch codes or grace.
inline bool validGoogleTotpCredential(std::string_view value) {
    constexpr std::string_view marker = "\n\" TOTP_AUTH\n";
    return value.size() == 32 + marker.size() && value.substr(32) == marker &&
        std::all_of(value.begin(), value.begin() + 32, [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7');
        });
}
}
