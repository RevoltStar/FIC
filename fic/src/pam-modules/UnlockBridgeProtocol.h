#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace fic::identity::pam::unlock {

// Strict, bounded framing of the privileged unlock bridge.
//
// Legacy (v1) request: exactly one line with six digits, i.e. the OTP only. The
// helper answers with silence and the process exit status; that contract is
// unchanged so an older adapter keeps working.
//
// v2 request: a duplex conversation on stdin/stdout, one frame per line, at
// most `maxFrameBytes` bytes including the single '\n' terminator:
//
//   adapter -> helper   "v2 mode"
//   helper -> adapter   "v2 mode password" | "v2 mode full" | "v2 mode deny"
//   adapter -> helper   "v2 otp <6 digits>"        (only after "full")
//   helper -> adapter   "v2 otp ok" | "v2 otp fail"
//
// Any other frame, an oversized frame, an embedded NUL/CR, trailing bytes, a
// missing terminator, a repeated frame or an unexpected reply is a protocol
// error: the attempt fails closed. The adapter never interprets a frame it did
// not ask for, and never guesses a mode from the credentials it already holds.
inline constexpr std::size_t maxFrameBytes = 32;
// A complete request body is at most two frames: the mode query and, once the
// adapter has the OTP of this attempt, that OTP.
inline constexpr std::size_t maxRequestBodyBytes = 2 * maxFrameBytes;

enum class BridgeRequestKind {
    // v1: the frame is the OTP itself.
    OtpOnly,
    // v2: ask for the authentication mode before any prompt.
    Mode,
    // v2: submit the OTP for this attempt.
    Otp
};

struct BridgeRequest {
    BridgeRequestKind kind = BridgeRequestKind::OtpOnly;
    std::string otp;
};

enum class BridgeReply {
    Password,
    FullMfa,
    Deny,
    Verified,
    Failed
};

bool validOtpFrame(std::string_view value);

bool parseBridgeRequest(std::string_view frame, BridgeRequest& request,
                        std::string& error);

// Parses the whole request body the adapter wrote before the helper started.
// Accepted shapes: one OTP-only frame (v1) or "mode" followed by "otp" (v2).
// An OTP frame without a preceding mode frame, a repeated frame, more than two
// frames or a trailing partial frame is a protocol error.
bool parseBridgeRequestBody(std::string_view body, std::vector<BridgeRequest>& requests,
                            std::string& error);

std::string formatModeRequest();
std::string formatModeReply(BridgeReply reply);
std::string formatOtpRequest(std::string_view otp);
std::string formatOtpReply(bool verified);

// Replies are accepted only for the matching status class: a mode reply may not
// carry an OTP result and vice versa.
bool parseModeReply(std::string_view frame, BridgeReply& reply, std::string& error);
bool parseOtpReply(std::string_view frame, bool& verified, std::string& error);

} // namespace fic::identity::pam::unlock
