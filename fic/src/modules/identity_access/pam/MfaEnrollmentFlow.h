#pragma once

#include "MfaFido.h"
#include "MfaOtp.h"

#include <memory>
#include <shared_mutex>

namespace fic::identity::pam::mfa_v2 {

// Internal evidence only. No constructor from IPC/PAM request data. The
// source must serialize changes with publication and never prompt or call IPC.
struct Administrator { bool authorized{}; };
enum class Route { Unsupported, LoginPassword, SshPassword, SshPublicKey, LightDmPassword, GdmPassword };
struct Primary {
    Route route{};
    bool authenticated{}, eligible{}, enrollmentAllowed{};
};
struct EnrollmentAuthority {
    Subject subject;
    MfaProfile profile;
    Lifecycle lifecycle{};
    std::uint64_t activation{};
    std::variant<Administrator, Primary> evidence;
};

enum class EnrollmentResult {
    Ok, Started, Verified, Unauthorized, Invalid, Existing, Missing, Registered,
    Stale, Expired, Exhausted, Limited, WrongToken, Busy, Clock, Timeout,
    Random, Storage, Otp, Fido, Cancelled, Closed
};

struct GrantInfo {
    std::uint64_t id{}, issued{}, expires{};
    unsigned remaining{};
    bool current{};
};

class EnrollmentToken {
public:
    EnrollmentToken() = default;
    EnrollmentToken(const EnrollmentToken&) = delete;
    EnrollmentToken& operator=(const EnrollmentToken&) = delete;
    ~EnrollmentToken();
    std::string_view value() const { return value_; }

private:
    friend class MfaEnrollmentFlow;
    void clear();
    std::string value_;
};

// Single worker, single live attempt. Destroy/cancel at caller timeout.
// Authority is pinned at construction, including the primary route.
class MfaEnrollmentFlow {
public:
    struct Source {
        std::shared_mutex& barrier;
        std::function<EnrollmentAuthority()> read;
        // Nonblocking cross-process lease, retained through directory sync.
        std::function<std::shared_ptr<void>()> lease{};
        // Optional administrative precondition checked inside StoreLock.
        std::function<bool(const Snapshot*)> expected{};
    };
    using Duration = std::chrono::milliseconds;
    MfaEnrollmentFlow(MfaSubjectStore, Source, std::string rp = {},
                      MfaOtp::Clock = MfaOtp::systemSeconds);
    ~MfaEnrollmentFlow();
    MfaEnrollmentFlow(const MfaEnrollmentFlow&) = delete;
    MfaEnrollmentFlow& operator=(const MfaEnrollmentFlow&) = delete;

    [[nodiscard]] EnrollmentResult issue(EnrollmentToken&, unsigned ttl = 3600, unsigned uses = 3,
                                          GrantInfo* issued = nullptr);
    [[nodiscard]] EnrollmentResult status(GrantInfo&);
    [[nodiscard]] EnrollmentResult revoke(std::uint64_t expectedId);
    [[nodiscard]] EnrollmentResult begin(std::string_view token, Duration limit = Duration(300000),
                                         std::size_t device = 0);
    [[nodiscard]] EnrollmentResult administrative(Duration limit = Duration(300000),
                                                  std::size_t device = 0, std::string replaceId = {});
    std::string_view secret();
    [[nodiscard]] EnrollmentResult confirm(std::string_view answer = {});
    EnrollmentResult cancel();
    StoreStatus storage() const { return storage_; }
    OtpReason otpReason() const { return otpReason_; }
    FidoReason fidoReason() const { return fidoReason_; }

private:
    struct Attempt;
    bool authorized(bool admin) const;
    bool pin();
    bool admit();
    EnrollmentResult manage(GrantInfo*, EnrollmentToken*, unsigned, unsigned, std::uint64_t);
    EnrollmentResult start(bool, std::string_view, Duration, std::size_t, std::string);
    EnrollmentResult finish(EnrollmentResult);
    EnrollmentResult failure(StoreStatus);
    MfaSubjectStore store_;
    Source source_;
    std::shared_lock<std::shared_mutex> publication_;
    std::shared_ptr<void> lease_;
    EnrollmentAuthority initial_;
    std::string rp_;
    MfaOtp::Clock clock_;
    std::unique_ptr<Attempt> active_;
    EnrollmentResult refusal_{};
    StoreStatus storage_{};
    OtpReason otpReason_{};
    FidoReason fidoReason_{};
};

} // namespace fic::identity::pam::mfa_v2
