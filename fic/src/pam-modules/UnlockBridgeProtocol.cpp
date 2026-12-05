#include "pam-modules/UnlockBridgeProtocol.h"

#include <algorithm>

namespace fic::identity::pam::unlock {
namespace {

bool boundedFrame(std::string_view frame, std::string& error) {
    if (frame.empty()) {
        error = "bridge frame is empty";
        return false;
    }
    if (frame.size() > maxFrameBytes) {
        error = "bridge frame is oversized";
        return false;
    }
    if (frame.back() != '\n') {
        error = "bridge frame is not line terminated";
        return false;
    }
    const std::string_view body = frame.substr(0, frame.size() - 1);
    if (body.empty() || body.find('\n') != std::string_view::npos) {
        error = "bridge frame carries more than one line";
        return false;
    }
    if (body.find('\0') != std::string_view::npos ||
        body.find('\r') != std::string_view::npos) {
        error = "bridge frame carries a forbidden control byte";
        return false;
    }
    return true;
}

} // namespace

bool validOtpFrame(std::string_view value) {
    return value.size() == 6 &&
           std::all_of(value.begin(), value.end(),
                       [](char character) { return character >= '0' && character <= '9'; });
}

bool parseBridgeRequest(std::string_view frame, BridgeRequest& request,
                        std::string& error) {
    request = BridgeRequest{};
    if (!boundedFrame(frame, error)) return false;
    const std::string_view body = frame.substr(0, frame.size() - 1);
    if (validOtpFrame(body)) {
        request.kind = BridgeRequestKind::OtpOnly;
        request.otp = std::string(body);
        return true;
    }
    if (body == "v2 mode") {
        request.kind = BridgeRequestKind::Mode;
        return true;
    }
    if (body.rfind("v2 otp ", 0) == 0) {
        const std::string_view otp = body.substr(7);
        if (!validOtpFrame(otp)) {
            error = "bridge OTP frame is malformed";
            return false;
        }
        request.kind = BridgeRequestKind::Otp;
        request.otp = std::string(otp);
        return true;
    }
    error = "bridge frame is not a known request";
    return false;
}

bool parseBridgeRequestBody(std::string_view body, std::vector<BridgeRequest>& requests,
                            std::string& error) {
    requests.clear();
    if (body.empty()) {
        error = "bridge request body is empty";
        return false;
    }
    if (body.size() > maxRequestBodyBytes) {
        error = "bridge request body is oversized";
        return false;
    }
    std::size_t offset = 0;
    while (offset < body.size()) {
        const auto newline = body.find('\n', offset);
        if (newline == std::string_view::npos) {
            error = "bridge request body ends in a partial frame";
            return false;
        }
        BridgeRequest request;
        if (!parseBridgeRequest(body.substr(offset, newline - offset + 1), request,
                                error))
            return false;
        requests.push_back(std::move(request));
        offset = newline + 1;
        if (requests.size() > 2) {
            error = "bridge request body carries too many frames";
            return false;
        }
    }
    const bool otpOnly = requests.size() == 1 &&
                         requests.front().kind == BridgeRequestKind::OtpOnly;
    const bool full = requests.size() == 2 &&
                      requests.front().kind == BridgeRequestKind::Mode &&
                      requests.back().kind == BridgeRequestKind::Otp;
    const bool modeOnly = requests.size() == 1 &&
                          requests.front().kind == BridgeRequestKind::Mode;
    if (!otpOnly && !full && !modeOnly) {
        error = "bridge request body is not a supported request sequence";
        return false;
    }
    return true;
}

std::string formatModeRequest() { return "v2 mode\n"; }

std::string formatModeReply(BridgeReply reply) {
    switch (reply) {
    case BridgeReply::Password:
        return "v2 mode password\n";
    case BridgeReply::FullMfa:
        return "v2 mode full\n";
    case BridgeReply::Deny:
        return "v2 mode deny\n";
    default:
        break;
    }
    return {};
}

std::string formatOtpRequest(std::string_view otp) {
    if (!validOtpFrame(otp)) return {};
    return "v2 otp " + std::string(otp) + "\n";
}

std::string formatOtpReply(bool verified) {
    return verified ? "v2 otp ok\n" : "v2 otp fail\n";
}

bool parseModeReply(std::string_view frame, BridgeReply& reply, std::string& error) {
    reply = BridgeReply::Deny;
    if (!boundedFrame(frame, error)) return false;
    const std::string_view body = frame.substr(0, frame.size() - 1);
    if (body == "v2 mode password") {
        reply = BridgeReply::Password;
        return true;
    }
    if (body == "v2 mode full") {
        reply = BridgeReply::FullMfa;
        return true;
    }
    if (body == "v2 mode deny") {
        reply = BridgeReply::Deny;
        return true;
    }
    error = "bridge mode reply is not a known reply";
    return false;
}

bool parseOtpReply(std::string_view frame, bool& verified, std::string& error) {
    verified = false;
    if (!boundedFrame(frame, error)) return false;
    const std::string_view body = frame.substr(0, frame.size() - 1);
    if (body == "v2 otp ok") {
        verified = true;
        return true;
    }
    if (body == "v2 otp fail") {
        verified = false;
        return true;
    }
    error = "bridge OTP reply is not a known reply";
    return false;
}

} // namespace fic::identity::pam::unlock
