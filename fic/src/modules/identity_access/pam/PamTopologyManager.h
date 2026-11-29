#ifndef FIC_IDENTITY_ACCESS_PAM_TOPOLOGY_MANAGER_H
#define FIC_IDENTITY_ACCESS_PAM_TOPOLOGY_MANAGER_H

#include "platform/PlatformProfile.h"

#include <cstdint>
#include <optional>
#include <string>

namespace fic::identity::pam {

enum class PamTopologyState {
    Disabled,
    Enabled,
    Broken,
    Unavailable
};

struct PamTopologyStatus {
    PamTopologyState state = PamTopologyState::Unavailable;
    bool manageable = false;
    // Active pam_faillock integration strategy. Set when the inspected
    // capability is AuthenticationLockout and the topology is enabled;
    // nullopt means the topology is not strategy-aware or not enabled.
    std::optional<fic::platform::PamFaillockStrategy> activeStrategy;
    std::string detail;
    // Physical ownership witness carried by the managed artifact itself.
    // Empty for legacy/foreign topologies.  A journal Prepared record alone
    // never populates this field and therefore never proves ownership.
    std::optional<std::uint64_t> ownershipMutationId{};
};

class PamTopologyManager {
public:
    virtual ~PamTopologyManager() = default;

    virtual bool inspect(PamTopologyStatus& status,
                         std::string& error) = 0;
    // Release must prove physical ownership, not the effectiveness of the
    // policy being removed. Default preserves existing backend semantics.
    // ALT overrides retain strict target/storage/lock checks; disable repeats
    // its physical proof under the mutation lock before any write.
    virtual bool inspectForRelease(PamTopologyStatus& status, std::string& error) {
        return inspect(status, error);
    }
    virtual bool canEnable(std::string& error) const = 0;
    virtual bool enable(std::string& error) = 0;
    virtual bool disable(std::string& error) = 0;

    // Confirm that the native persistent state used for the latest proof is
    // durable before closing a Prepared journal record. ALT managers use
    // AtomicFileWriter; pam-auth-update must prove its external writes.
    virtual bool confirmDurable(std::string& error) const {
        error = "PAM topology manager has no durability proof";
        return false;
    }

    // True only when the manager's physical ownership grammar embeds the
    // journal mutation id. Policy code must not require bindJournalMutationId()
    // from legacy/profile-selection managers or test doubles that do not own
    // such an artifact.
    virtual bool journalBindsPhysicalOwnership() const { return false; }

    // Binds the durable journal identity to a physical FIC-owned artifact.
    // The default implementation rejects the operation; only managers whose
    // on-disk grammar carries a mutation id override it.
    virtual bool bindJournalMutationId(
        std::uint64_t mutationId, std::string& error);

    // Strategy-aware faillock activation. Base implementations reject the
    // operation: only faillock topology managers with declared strategies
    // override them. A strategy transition must be atomic: inspect the
    // current topology, snapshot it, build the candidate, apply, re-read,
    // verify the postcondition, and only then commit; on failure restore
    // the snapshot instead of leaving a mixed topology.
    virtual bool canEnableStrategy(
        fic::platform::PamFaillockStrategy strategy,
        std::string& error) const;
    virtual bool enableStrategy(
        fic::platform::PamFaillockStrategy strategy,
        std::string& error);
};

} // namespace fic::identity::pam

#endif // FIC_IDENTITY_ACCESS_PAM_TOPOLOGY_MANAGER_H
