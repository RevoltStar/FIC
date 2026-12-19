#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace fic::identity::pam::unlock {

// Wire contract of the privileged unlock transaction.
//
// ONE helper process performs ONE attempt: it decides the mode before any
// credential is requested, runs the fixed private envelope (Primary + mandatory
// OTP through the live common-auth) and returns the aggregate result. The
// unprivileged adapter only carries the conversation, so every frame below is
// either a control token chosen by the trusted side or an answer typed by the
// user; the adapter never reports a mode or a result.
//
// Lines are LF terminated, bounded and free of NUL/CR:
//
//   adapter -> helper   "v2 mode"
//   helper -> adapter   "v2 mode password" | "v2 mode full"
//   adapter -> helper   "v2 style single" | "v2 style interactive"
//   helper -> adapter   "v2 prompt password" | "v2 prompt otp" | "v2 prompt combined"
//   adapter -> helper   <answer>                    (user input, 1..512 bytes)
//   helper -> adapter   "v2 result ok" | "v2 result domain" | "v2 result fail"
//
// Any other frame, an oversized frame, an embedded NUL/CR or a missing
// terminator fails closed. The established OTP-only request (a single frame of
// six digits, silent, exit status) is unchanged and is not part of this
// transaction.
inline constexpr std::size_t maxControlFrameBytes = 48;
inline constexpr std::size_t maxAnswerBytes = 512;

enum class BridgeControl {
    ModeQuery,
    ModePassword,
    ModeFull,
    ModeDevice,
    StyleSingle,
    StyleInteractive,
    PromptPassword,
    PromptCombined,
    PromptCombined7,
    PromptCombined8,
    PromptOtp,
    ResultOk,
    ResultDomain,
    ResultFail
};

// Canonical text of a control frame (without the terminator); empty for an
// unknown value.
std::string formatBridgeControl(BridgeControl control);

// Parses one control frame (without the terminator). Unknown text fails.
bool parseBridgeControl(std::string_view frame, BridgeControl& control);

// A user answer: non-empty, bounded, no NUL/CR/LF.
bool validBridgeAnswer(std::string_view answer);
std::size_t combinedDigits(BridgeControl control);

} // namespace fic::identity::pam::unlock
