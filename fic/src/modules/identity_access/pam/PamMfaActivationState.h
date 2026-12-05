#ifndef FIC_PAM_MFA_ACTIVATION_STATE_H
#define FIC_PAM_MFA_ACTIVATION_STATE_H

#include <fic/core/fs/SecureStateFile.h>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace fic::identity::pam {

// Authoritative APPLIED system-MFA state, as published by the existing System
// MFA transaction after it proved the PAM publication.
//
// WHAT THIS IS: a durable, root-private record of
//   * whether system MFA is currently applied (proven by the existing
//     verifier, not by a desired configuration flag),
//   * the activation generation (a DISABLE -> ENABLE cycle starts a new one),
//   * the configuration revision (changes when the applied grace period value
//     changes; it is NOT a new MFA activation),
//   * the applied grace period value in minutes (-1..60),
//   * the approved auth-graph digest the transaction verified.
//
// WHAT THIS IS NOT: an authentication ticket, a proof of any user's MFA, or an
// authority for "MFA is enabled" (that remains the published PAM state plus the
// journal). A missing/corrupt record means "no grace", never "MFA is off".
//
// Body (exact, LF terminated, bounded):
//   schema=1
//   applied=0|1
//   generation=<decimal>
//   revision=<decimal>
//   grace=<-1..60>
//   graph=<64 lowercase hex>        (required when applied=1)
inline constexpr std::uint32_t mfaActivationStateSchemaVersion = 1;
inline constexpr std::uintmax_t mfaActivationStateMaxBytes = 512;

struct MfaActivationState {
    bool applied = false;
    std::uint64_t generation = 0;
    std::uint64_t revision = 0;
    // Applied value of IDENTITY_ACCESS/PAM/mfa_unlock_grace_period.
    std::int64_t graceMinutes = 0;
    // Digest of the verified auth resources (empty when not applied).
    std::string graphDigest;
};

std::string serializeMfaActivationState(const MfaActivationState& state);
bool parseMfaActivationState(std::string_view content, MfaActivationState& state,
                             std::string& error);

// Digest over exactly the bytes the transaction verified: the three profile
// bodies, the SSSD derivative flag and the publication profile names. The
// helper compares it against the resources it would execute.
std::string mfaAuthGraphDigest(const std::string& profilePayload,
                               bool sssdDerivative,
                               const std::string& profileNames);

enum class MfaActivationReadStatus {
    Valid,
    Missing,
    Corrupt,
    Unreadable
};

struct MfaActivationReadResult {
    MfaActivationReadStatus status = MfaActivationReadStatus::Unreadable;
    std::string detail;
    std::optional<MfaActivationState> state;
};

struct MfaActivationPaths {
    std::filesystem::path file;
    fic::core::SecureStateFileExpectation expectation;
    bool enforceRootControlledPath = true;
    static MfaActivationPaths production();
};

// Writers: only the single daemon instance (its exclusive instance lock
// serializes them). Reads are lock-free and use the same secure-read proof
// chain as the Grace store. Publication is an atomic replace guarded by a CAS
// on the previously observed target state.
class MfaActivationStore {
public:
    explicit MfaActivationStore(MfaActivationPaths paths);

    MfaActivationReadResult read() const;

    // Publishes "applied" after a verified PAM publication.
    //   * an idempotent reapply KEEPS the generation (must not destroy trust);
    //   * a transition from a non-applied state (or from no state) starts a
    //     NEW generation, so a previous generation's trust cannot return.
    bool publishApplied(const std::string& graphDigest,
                        std::int64_t graceMinutes, std::string& error);

    // Records a changed applied grace value: bumps the configuration revision
    // only, never the activation generation and never a trust timestamp.
    // Requires an applied state. `changed` reports whether anything was
    // written.
    bool noteGracePeriod(std::int64_t graceMinutes, bool& changed,
                         std::string& error);

    // Applies a release: applied=0, graph cleared, generation and revision are
    // preserved (a later re-enable starts a new generation).
    bool publishReleased(std::string& error);

private:
    struct Raw {
        MfaActivationReadStatus status = MfaActivationReadStatus::Unreadable;
        std::optional<MfaActivationState> state;
        std::optional<::AtomicTargetState> snapshot;
        std::string detail;
    };
    Raw readRaw() const;

    bool write(const MfaActivationState& next,
               const std::optional<::AtomicTargetState>& expected,
               std::string& error) const;

    MfaActivationPaths paths_;
};

} // namespace fic::identity::pam

#endif // FIC_PAM_MFA_ACTIVATION_STATE_H
