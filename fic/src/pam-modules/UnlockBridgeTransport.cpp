#include "pam-modules/UnlockBridgeTransport.h"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fic::identity::pam::unlock {
UnlockBridgeChannel::UnlockBridgeChannel(int input, int output, std::chrono::milliseconds timeout)
    : input_(input), output_(output), deadline_(std::chrono::steady_clock::now() + timeout) {}

bool UnlockBridgeChannel::ready(int fd, short events) {
    for (;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   deadline_ - std::chrono::steady_clock::now())
                                   .count();
        if (remaining <= 0)
            return false;
        pollfd p{fd, events, 0};
        const int n = ::poll(&p, 1, static_cast<int>(remaining));
        if (n < 0 && errno == EINTR)
            continue;
        return n > 0 && (p.revents & (events | POLLHUP)) && !(p.revents & (POLLERR | POLLNVAL));
    }
}
bool UnlockBridgeChannel::read(std::string &value, std::size_t limit) {
    value.clear();
    for (;;) {
        if (!ready(input_, POLLIN))
            return false;
        char ch;
        const auto n = ::recv(input_, &ch, 1, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n != 1)
            return false;
        if (ch == '\n')
            return !value.empty();
        if (ch == '\0' || ch == '\r' || value.size() == limit)
            return false;
        value.push_back(ch);
    }
}
bool UnlockBridgeChannel::write(std::string_view value) {
    if (!validBridgeAnswer(value))
        return false;
    std::string frame(value);
    frame += '\n';
    std::size_t offset = 0;
    while (offset < frame.size()) {
        if (!ready(output_, POLLOUT)) {
            ::explicit_bzero(frame.data(), frame.size());
            return false;
        }
        const auto n = ::send(output_, frame.data() + offset, frame.size() - offset,
                              MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n <= 0) {
            ::explicit_bzero(frame.data(), frame.size());
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    ::explicit_bzero(frame.data(), frame.size());
    return true;
}
bool UnlockBridgeChannel::control(BridgeControl value) { return write(formatBridgeControl(value)); }
bool UnlockBridgeChannel::readControl(BridgeControl &value) {
    std::string line;
    return read(line, maxControlFrameBytes) && parseBridgeControl(line, value);
}
bool UnlockBridgeChannel::expect(BridgeControl value) {
    BridgeControl actual;
    return readControl(actual) && actual == value;
}
bool UnlockBridgeChannel::eof() {
    if (!ready(input_, POLLIN))
        return false;
    char ch;
    ssize_t n;
    do {
        n = ::recv(input_, &ch, 1, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    return n == 0;
}
bool runUnlockBridgeClient(UnlockBridgeChannel &channel, bool single,
                           const UnlockBridgePrompt &prompt, bool experimental) {
    if (!channel.control(BridgeControl::ModeQuery))
        return false;
    BridgeControl mode;
    if (!channel.readControl(mode) ||
        (mode != BridgeControl::ModeFull && mode != BridgeControl::ModePassword &&
         !(experimental && mode == BridgeControl::ModeDevice)))
        return false;
    const bool only = mode == BridgeControl::ModePassword;
    const bool device = mode == BridgeControl::ModeDevice;
    if (!channel.control(single ? BridgeControl::StyleSingle : BridgeControl::StyleInteractive))
        return false;
    bool password = false, otp = false;
    for (;;) {
        BridgeControl control;
        if (!channel.readControl(control))
            return false;
        if (control == BridgeControl::ResultFail)
            return false;
        if (control == BridgeControl::ResultDomain)
            return password && !otp && channel.eof();
        if (control == BridgeControl::ResultOk)
            return password && (only || device || otp) && channel.eof();
        if (const auto digits = combinedDigits(control)) {
            if (!single || only || device || password || otp || (!experimental && digits != 6))
                return false;
            password = otp = true;
        } else if (control == BridgeControl::PromptPassword) {
            if (password || otp)
                return false;
            password = true;
        } else if (control == BridgeControl::PromptOtp) {
            if (single || only || device || !password || otp)
                return false;
            otp = true;
        } else
            return false;
        std::string answer;
        const bool ok =
            prompt(control, answer) && validBridgeAnswer(answer) && channel.write(answer);
        ::explicit_bzero(answer.data(), answer.size());
        if (!ok)
            return false;
    }
}
bool runUnlockBridgeServer(UnlockBridgeChannel &channel, bool passwordOnly,
                           const std::function<BridgeControl(bool)> &operation) {
    return runUnlockBridgeServer(channel,
        passwordOnly ? BridgeControl::ModePassword : BridgeControl::ModeFull, operation);
}
bool runUnlockBridgeServer(UnlockBridgeChannel &channel, BridgeControl mode,
                           const std::function<BridgeControl(bool single)> &operation) {
    // ModeQuery has already been consumed by the fixed helper request dispatcher.
    if (!channel.control(mode))
        return false;
    BridgeControl style;
    if (!channel.readControl(style) ||
        (style != BridgeControl::StyleSingle && style != BridgeControl::StyleInteractive))
        return false;
    const auto result = operation(style == BridgeControl::StyleSingle);
    if (result != BridgeControl::ResultOk && result != BridgeControl::ResultDomain &&
        result != BridgeControl::ResultFail)
        return false;
    return channel.control(result);
}
bool finishUnlockBridgeChild(pid_t child, bool protocolSuccess, std::chrono::milliseconds timeout) {
    if (!protocolSuccess)
        ::kill(child, SIGKILL);
    const auto end = std::chrono::steady_clock::now() + timeout;
    int status = 0;
    for (;;) {
        const auto n = ::waitpid(child, &status, WNOHANG);
        if (n == child)
            return protocolSuccess && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (n < 0 && errno != EINTR)
            return false;
        if (std::chrono::steady_clock::now() >= end)
            break;
        ::poll(nullptr, 0, 5);
    }
    ::kill(child, SIGKILL);
    while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }
    return false;
}
} // namespace fic::identity::pam::unlock
