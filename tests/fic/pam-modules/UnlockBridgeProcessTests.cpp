#include "pam-modules/UnlockBridgeTransport.h"

#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

// Syscall fault injection, not a second protocol implementation: both real
// production endpoints still use the real socketpair; send completes one byte
// at a time and intermittent EINTR exercises their actual partial-write loops.
extern "C" ssize_t __real_send(int,const void*,size_t,int);
extern "C" ssize_t __wrap_send(int fd,const void* data,size_t size,int flags) {
    static unsigned calls=0;
    if(++calls%7==0) { errno=EINTR;return -1; }
    return __real_send(fd,data,size>1?1:size,flags);
}

using namespace fic::identity::pam::unlock;
using namespace std::chrono_literals;
namespace {
void require(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}
enum class Outcome {
    Success,
    DomainSuccess,
    MissingOtp,
    AuthFailure,
    CompletionFailure,
    Cancel,
    AbnormalExit,
    ExtraResult,
    Timeout,
    Eof
};

void exchange(bool single, bool only, Outcome outcome) {
    const bool noOtp = only || outcome == Outcome::DomainSuccess || outcome == Outcome::MissingOtp;
    int pair[2];
    require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "socketpair");
    const pid_t child = fork();
    require(child >= 0, "fork");
    if (child == 0) {
        close(pair[0]);
        UnlockBridgeChannel channel(pair[1], pair[1], 300ms);
        if (!channel.expect(BridgeControl::ModeQuery))
            _exit(20);
        if (outcome == Outcome::Eof)
            _exit(0);
        if (outcome == Outcome::Timeout) {
            poll(nullptr, 0, 500);
            _exit(0);
        }
        bool stages = false;
        const bool sent = runUnlockBridgeServer(channel, only, [&](bool selectedSingle) {
            if (selectedSingle != single)
                return BridgeControl::ResultFail;
            std::string answer;
            if (!channel.control(single && !noOtp ? BridgeControl::PromptCombined
                                                 : BridgeControl::PromptPassword) ||
                !channel.read(answer, maxAnswerBytes))
                return BridgeControl::ResultFail;
            if (answer != (single && !noOtp ? "password123456654321" : "password123456"))
                return BridgeControl::ResultFail;
            if (!single && !noOtp) {
                if (!channel.control(BridgeControl::PromptOtp) ||
                    !channel.read(answer, maxAnswerBytes) || answer != "654321")
                    return BridgeControl::ResultFail;
            }
            stages = true;
            // Same production server completion boundary: a rejected completion
            // must never publish an earlier successful authentication result.
            if (outcome == Outcome::DomainSuccess)
                return BridgeControl::ResultDomain;
            return outcome != Outcome::AuthFailure && outcome != Outcome::CompletionFailure
                ? BridgeControl::ResultOk : BridgeControl::ResultFail;
        });
        if (outcome == Outcome::ExtraResult)
            channel.control(BridgeControl::ResultFail);
        if (outcome == Outcome::AbnormalExit) {
            close(pair[1]);
            raise(SIGTERM);
        }
        close(pair[1]);
        _exit(sent && (stages || outcome == Outcome::Cancel) ? 0 : 21);
    }
    close(pair[1]);
    UnlockBridgeChannel channel(pair[0], pair[0], 300ms);
    std::vector<BridgeControl> prompts;
    bool protocol =
        runUnlockBridgeClient(channel, single, [&](BridgeControl control, std::string &answer) {
            prompts.push_back(control);
            if (outcome == Outcome::Cancel)
                return false;
            answer = control == BridgeControl::PromptCombined ? "password123456654321"
                     : control == BridgeControl::PromptOtp    ? "654321"
                                                              : "password123456";
            return true;
        });
    close(pair[0]);
    const bool success = finishUnlockBridgeChild(child, protocol, 100ms);
    if (success != (outcome == Outcome::Success || outcome == Outcome::DomainSuccess ||
                    (only && outcome == Outcome::MissingOtp)))
        throw std::runtime_error("wrong final process result: single=" + std::to_string(single) +
                                 " only=" + std::to_string(only) +
                                 " outcome=" + std::to_string(static_cast<int>(outcome)) +
                                 " protocol=" + std::to_string(protocol) +
                                 " prompts=" + std::to_string(prompts.size()));
    if (success)
        require(prompts.size() == (single || noOtp ? 1U : 2U), "extra/missing prompts");
}
void framing() {
    for (const auto &frame :
         std::vector<std::string>{"v2 result ok", std::string(49, 'x') + "\n",
                                  std::string("v2\0mode\n", 8), "v2 mode\r\n"}) {
        int f[2];
        require(socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0, "frame pair");
        std::size_t offset=0;
        while(offset<frame.size()) {
            const auto sent=::send(f[0],frame.data()+offset,frame.size()-offset,MSG_NOSIGNAL);
            if(sent<0 && errno==EINTR) continue;
            require(sent>0,"fault injected frame write");offset+=static_cast<std::size_t>(sent);
        }
        shutdown(f[0], SHUT_WR);
        UnlockBridgeChannel channel(f[1], f[1], 100ms);
        BridgeControl parsed;
        require(!channel.readControl(parsed), "malformed/unterminated control accepted");
        close(f[0]);
        close(f[1]);
    }
    int f[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0, "partial pair");
    const pid_t child = fork();
    require(child >= 0, "partial fork");
    if (child == 0) {
        close(f[1]);
        for (char ch : std::string("v2 mode full\n")) {
            ssize_t sent;
            do { sent=send(f[0],&ch,1,MSG_NOSIGNAL); } while(sent<0 && errno==EINTR);
            if(sent!=1) _exit(1);
        }
        close(f[0]);
        _exit(0);
    }
    close(f[0]);
    UnlockBridgeChannel channel(f[1], f[1], 300ms);
    require(channel.expect(BridgeControl::ModeFull), "partial reads failed");
    close(f[1]);
    require(finishUnlockBridgeChild(child, true), "partial child failed");
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0, "broken pair");
    close(f[0]);
    UnlockBridgeChannel broken(f[1], f[1], 100ms);
    require(!broken.control(BridgeControl::ResultOk), "broken transport succeeded");
    close(f[1]);
}

void experimentalExchange(BridgeControl mode, BridgeControl requestedPrompt, bool experimental) {
    int pair[2];
    require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "experimental socketpair");
    const pid_t child = fork();
    require(child >= 0, "experimental fork");
    if (child == 0) {
        close(pair[0]);
        UnlockBridgeChannel channel(pair[1], pair[1], 300ms);
        if (!channel.expect(BridgeControl::ModeQuery))
            _exit(20);
        const bool sent = runUnlockBridgeServer(channel, mode, [&](bool single) {
            std::string answer;
            if (!single || !channel.control(requestedPrompt) || !channel.read(answer, maxAnswerBytes) ||
                answer != "test-answer")
                return BridgeControl::ResultFail;
            return BridgeControl::ResultOk;
        });
        close(pair[1]);
        _exit(sent ? 0 : 21);
    }
    close(pair[1]);
    UnlockBridgeChannel channel(pair[0], pair[0], 300ms);
    std::vector<BridgeControl> prompts;
    const bool protocol = runUnlockBridgeClient(channel, true,
        [&](BridgeControl prompt, std::string& answer) {
            prompts.push_back(prompt);
            answer = "test-answer";
            return true;
        }, experimental);
    close(pair[0]);
    require(finishUnlockBridgeChild(child, protocol, 100ms) == experimental,
            "experimental transport extension crossed its build boundary");
    require(experimental ? prompts == std::vector{requestedPrompt} : prompts.empty(),
            "experimental prompt reached the wrong conversation");
}
} // namespace
int main() {
    try {
        unsigned count = 0;
        for (bool single : {false, true})
            for (bool only : {false, true})
                for (auto outcome :
                     {Outcome::Success, Outcome::DomainSuccess, Outcome::MissingOtp,
                      Outcome::AuthFailure, Outcome::CompletionFailure,
                      Outcome::Cancel, Outcome::AbnormalExit, Outcome::ExtraResult,
                      Outcome::Timeout, Outcome::Eof}) {
                    exchange(single, only, outcome);
                    ++count;
                }
        framing();
        for (bool experimental : {false, true}) {
            experimentalExchange(BridgeControl::ModeDevice, BridgeControl::PromptPassword, experimental);
            experimentalExchange(BridgeControl::ModeFull, BridgeControl::PromptCombined7, experimental);
            experimentalExchange(BridgeControl::ModeFull, BridgeControl::PromptCombined8, experimental);
        }
        std::cout << count << " production exchanges + framing and opt-in extensions PASS\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
