#pragma once
#include "Authority.h"
#include "daemon/AdminAudit.h"
#include <future>
#include <map>

namespace fic::identity::pam::mfa_v2::admin {
class Administration {
public:
    using Peer = core::security_audit::PeerCredentials;
    using Clock = std::chrono::steady_clock;
    using Duration = MfaEnrollmentFlow::Duration;
    explicit Administration(Authority& authority, Duration ttl = Duration(60000)) : auth(authority), budget(ttl) {}
    std::string dispatch(int client, const std::string& packet);
    void reap();
    void invalidate();
    bool idle() const { return tickets.empty(); }
private:
    struct Ticket {
        Peer actor;
        Json audit;
        Clock::time_point deadline;
        std::atomic_bool live{true};
        bool confirming{}, fido{};
        std::unique_ptr<MfaEnrollmentFlow> flow;
        std::future<EnrollmentResult> job;
        std::optional<EnrollmentResult> result;
    };
    Authority& auth;
    Duration budget;
    std::map<std::string,std::unique_ptr<Ticket>> tickets;
    Json execute(const Peer&, const Json&, Json& fields);
    Json resume(const Peer&, const Json&, Json& fields);
    void audit(const Peer&, const Json&, Json& response);
};
}
