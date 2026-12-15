#pragma once

#include "MfaFactorContract.h"
#include "MfaSubjectStore.h"

#include <atomic>
#include <chrono>

namespace fic::identity::pam::mfa_v2 {

enum class FidoReason {
    None, NoDevice, Unsupported, PinOrUv, Refused, MissingPresence, Timeout, Cancelled,
    Disconnected, Transport, Protocol, Signature, WrongRp, UnknownKey, Conflict, Storage,
    Incompatible, InvalidKey, Random
};

struct FidoResult {
    Completion completion;
    FidoReason reason;
    StoreStatus storage;
};

// A single operation, including both enrollment steps. Only cancel may run
// concurrently. The trusted caller keeps the activation epoch alive and
// increments it on profile changes (including a change back to FIDO).
class MfaFido {
public:
    using Clock = std::chrono::steady_clock;
    MfaFido(MfaSubjectStore, Subject, std::string rp, const std::atomic_uint64_t& epoch,
            std::chrono::milliseconds budget = std::chrono::seconds(30));

    static constexpr std::size_t onlyDevice = static_cast<std::size_t>(-1);
    // Add to an empty slot or replace the indicated existing id. Select
    // the device by index in the local manifest, never by arbitrary path.
    [[nodiscard]] Begin::Result begin(std::size_t device = 0, std::string replaceId = {});
    [[nodiscard]] FidoResult confirm();
    // A signature alone never grants factor completion.
    [[nodiscard]] Verify::Result verifyCandidate(const FidoRegistration&);
    [[nodiscard]] FidoResult verify();
    [[nodiscard]] FidoResult verify(const PinVerification&);
    [[nodiscard]] Cancel::Result cancel();
    FidoReason reason() const { return reason_; }

    // Removing the last key requires the store's normal survivor proof.
    [[nodiscard]] StoreStatus remove(const Snapshot&, const std::string& id,
                                     const Subject* survivor = nullptr);

private:
    friend class MfaEnrollmentFlow;
    FidoReason preflight(std::size_t device) const;
    const Snapshot* bound_ = nullptr;
    enum class Phase { Active, Cancelled, Finished };
    FidoReason check() const;
    FidoReason load();
    Confirm::Result confirmCandidate();
    FidoReason prove(const std::vector<Credential>&);
    FidoResult verify(const PinVerification*);
    FidoResult finish(FidoReason, const SubjectData*, const PinVerification* = nullptr);
    MfaSubjectStore store_;
    Subject subject_;
    std::string rp_;
    const std::atomic_uint64_t& epoch_;
    std::uint64_t initial_;
    Clock::time_point deadline_;
    std::atomic<Phase> phase_{Phase::Active};
    FidoReason reason_{};
    StoreStatus status_{};
    std::optional<Snapshot> snapshot_;
    FidoRegistration registration_;
    std::uint64_t generation_{};
    std::optional<Credential> pending_;
};

} // namespace fic::identity::pam::mfa_v2
