#include "pam-modules/UnlockBridgeProtocol.h"

namespace fic::identity::pam::unlock {
namespace {

struct Entry {
    BridgeControl control;
    const char* text;
};

constexpr Entry entries[] = {
    {BridgeControl::ModeQuery, "v2 mode"},
    {BridgeControl::ModePassword, "v2 mode password"},
    {BridgeControl::ModeFull, "v2 mode full"},
    {BridgeControl::ModeDevice, "v2 mode device"},
    {BridgeControl::StyleSingle, "v2 style single"},
    {BridgeControl::StyleInteractive, "v2 style interactive"},
    {BridgeControl::PromptPassword, "v2 prompt password"},
    {BridgeControl::PromptCombined, "v2 prompt combined"},
    {BridgeControl::PromptCombined7, "v2 prompt combined 7"},
    {BridgeControl::PromptCombined8, "v2 prompt combined 8"},
    {BridgeControl::PromptOtp, "v2 prompt otp"},
    {BridgeControl::ResultOk, "v2 result ok"},
    {BridgeControl::ResultDomain, "v2 result domain"},
    {BridgeControl::ResultFail, "v2 result fail"},
};

} // namespace

std::string formatBridgeControl(BridgeControl control) {
    for (const auto& entry : entries)
        if (entry.control == control) return entry.text;
    return {};
}

bool parseBridgeControl(std::string_view frame, BridgeControl& control) {
    for (const auto& entry : entries) {
        if (frame == entry.text) {
            control = entry.control;
            return true;
        }
    }
    return false;
}

bool validBridgeAnswer(std::string_view answer) {
    if (answer.empty() || answer.size() > maxAnswerBytes) return false;
    for (const char character : answer) {
        if (character == '\0' || character == '\n' || character == '\r') return false;
    }
    return true;
}

std::size_t combinedDigits(BridgeControl control) {
    switch (control) {
    case BridgeControl::PromptCombined: return 6;
    case BridgeControl::PromptCombined7: return 7;
    case BridgeControl::PromptCombined8: return 8;
    default: return 0;
    }
}

} // namespace fic::identity::pam::unlock
