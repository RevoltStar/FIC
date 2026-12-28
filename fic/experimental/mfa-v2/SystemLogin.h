#pragma once

#include "SystemLoginTopology.h"
#include "rollback/MutationJournal.h"
#include "modules/identity_access/pam/PamMfaActivationState.h"

namespace fic::identity::pam::mfa_v2::admin {

// Linked into the experimental daemon/worker only.
class SystemLogin {
public:
    static const PolicyRef policy;
    static constexpr const char* stateDirectory = experimentalSystemMfaStateDirectory;

    static bool preflight(const char*& reason);
    static bool enabled(const std::filesystem::path& root, std::uint64_t id);
    static std::string graph(const std::filesystem::path& root, std::uint64_t id,
                             const std::string* earlierFaillockConfig = nullptr);
    static std::optional<SystemLoginTopology> currentLogin();
    static bool activate(const std::filesystem::path& root, std::uint64_t id);
    static bool deactivate(const std::filesystem::path& root, std::uint64_t id);
    static bool covers(const std::filesystem::path& root, std::uint64_t id, const std::string& service);
    static bool restrictsKdeFingerprint(const std::filesystem::path& root, std::uint64_t id);
    static bool owns(const rollback::MutationRecord&);
#ifdef FIC_MFA_V2_UNLOCK
    static std::optional<std::string> unlockEnvelope(
        const std::filesystem::path& root, std::uint64_t id, const std::string& service, bool domain);
#endif
};

} // namespace fic::identity::pam::mfa_v2::admin
