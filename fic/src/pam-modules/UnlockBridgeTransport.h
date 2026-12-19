#pragma once

#include "pam-modules/UnlockBridgeProtocol.h"
#include <chrono>
#include <functional>
#include <string>
#include <sys/types.h>

namespace fic::identity::pam::unlock {

// One bounded attempt over the helper's socketpair, not a general RPC layer.
class UnlockBridgeChannel {
  public:
    explicit UnlockBridgeChannel(int input, int output,
                                 std::chrono::milliseconds timeout = std::chrono::seconds(180));
    bool read(std::string &value, std::size_t limit);
    bool write(std::string_view value);
    bool control(BridgeControl value);
    bool readControl(BridgeControl &value);
    bool expect(BridgeControl value);
    bool eof();

  private:
    bool ready(int fd, short events);
    int input_, output_;
    std::chrono::steady_clock::time_point deadline_;
};

using UnlockBridgePrompt = std::function<bool(BridgeControl, std::string &)>;
// Actual adapter exchange. Child exit is a separate mandatory acceptance gate.
bool runUnlockBridgeClient(UnlockBridgeChannel &, bool single, const UnlockBridgePrompt &,
                           bool experimental = false);
// Actual helper exchange: authenticateAndComplete returns only after mandatory
// completion. Optional cache write failure is handled inside that operation.
bool runUnlockBridgeServer(UnlockBridgeChannel &, bool passwordOnly,
                           const std::function<BridgeControl(bool single)> &authenticateAndComplete);
// Bounded wait; cancellation/transport failure cannot leave a PAM child behind.
bool runUnlockBridgeServer(UnlockBridgeChannel &, BridgeControl mode,
                           const std::function<BridgeControl(bool single)> &authenticateAndComplete);
bool finishUnlockBridgeChild(pid_t child, bool protocolSuccess,
                             std::chrono::milliseconds timeout = std::chrono::seconds(2));
} // namespace fic::identity::pam::unlock
