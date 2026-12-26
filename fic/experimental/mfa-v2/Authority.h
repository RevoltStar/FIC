#pragma once

#include "modules/identity_access/pam/MfaEnrollmentFlow.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "rollback/MutationJournal.h"
#ifdef FIC_MFA_V2_SYSTEM
#include "platform/PlatformProfile.h"
#endif
#include <nlohmann/json.hpp>

namespace fic::identity::pam::mfa_v2::admin {
using Json = nlohmann::json;
using Path = std::filesystem::path;
using Id = std::uint64_t;
struct Failure {
    const char* reason;
    std::optional<std::uint32_t> uid{};
    std::size_t retired = 0;
};
inline void require(bool ok, const char* reason = "InvalidRequest") {
    if (!ok) throw Failure{reason};
}
Id number(const Json&, const char*, Id maximum = UINT64_MAX);
MfaProfile parseProfile(const Json&);
Json encode(const MfaProfile&);
std::string randomId();
std::string digest(const std::string&);

struct State {
    ProfileChangeFacts facts;
    std::optional<Desired> configuredDesired;
    MfaProfile profile;
    std::string rp, fingerprint, appliedGraph, appliedSshGraph;
    Id generation{};
#ifdef FIC_MFA_V2_UNLOCK
    std::optional<MfaActivationState> appliedUnlock;
#endif
    bool available() const;
    Json describe() const;
    bool confirmed(const InventoryEntry&) const;
};

// Isolated route adapter. No production authorization can be inferred from it.
struct Routes {
    virtual ~Routes() = default;
    virtual bool applied(rollback::MutationJournal&, const std::string&) = 0;
    virtual bool activate(rollback::MutationJournal&, const std::string&) = 0;
    virtual bool release(rollback::MutationJournal&) = 0;
    virtual bool acknowledge(rollback::MutationJournal&) = 0;
};

#ifdef FIC_MFA_V2_SYSTEM
enum class SystemPamPolicyChange { Lockout, Password, Deny, FailInterval, UnlockTime };
#endif

class Authority {
public:
    Authority(Path, Routes&);
#ifdef FIC_MFA_V2_SYSTEM
    Authority();
    bool applyPamPolicyChange(SystemPamPolicyChange,
        std::optional<fic::platform::PamFaillockStrategy>, const std::function<bool()>& writer,
        rollback::MutationJournal* journalWriter = nullptr);
#endif
    const Path root;
    const StorePaths paths;
    std::shared_mutex barrier;
    void provision();
#ifdef FIC_MFA_V2_BACKEND
    enum class RelatedPolicy { Ssh, DisplayManager, PasswordOption };
    bool applyRelatedPolicy(RelatedPolicy, rollback::MutationJournal&, const std::function<bool()>&);
    void provisionBackend();
#endif
    State read() const;
    Json change(const MfaProfile&, bool preview = false,
                const std::string& confirmation = {});
    void transition(bool enable, rollback::MutationJournal* writer = nullptr,
                    const std::function<bool()>& saveDisable = {});
#ifdef FIC_MFA_V2_UNLOCK
    void setUnlockGrace(std::int64_t minutes);
#endif
    std::shared_ptr<void> lease(bool exclusive) const;
    MfaEnrollmentFlow::Source source(const State&, Subject, std::function<bool()> live);
private:
    Routes* routes;
#ifdef FIC_MFA_V2_SYSTEM
    void transitionSystem(bool, rollback::MutationJournal&, const std::function<bool()>& saveDisable);
#endif
    MfaActivationPaths activation;
    Path journalPath() const;
    Path packagePath() const;
    void load(rollback::MutationJournal&) const;
    State inspect(rollback::MutationJournal&) const;
};
}
