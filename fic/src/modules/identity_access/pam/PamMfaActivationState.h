#ifndef FIC_PAM_MFA_ACTIVATION_STATE_H
#define FIC_PAM_MFA_ACTIVATION_STATE_H

#include <fic/core/fs/SecureStateFile.h>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace fic::identity::pam {

// Authoritative APPLIED system-MFA state, published by the existing System MFA
// transaction after it proved the PAM publication.
//
// WHAT THIS IS: a durable, root-private record of
//   * the activation identity (the System MFA transaction identity: the journal
//     mutation that owns the published topology),
//   * whether MFA is currently applied (proven by the existing verifier, never
//     by a desired configuration flag),
//   * the activation generation (new on a NEW activation, stable across an
//     idempotent reapply),
//   * the configuration revision (changes when the applied grace period value
//     changes; it is NOT a new activation),
//   * the applied grace period value in minutes (-1..60),
//   * the fingerprint of the verified auth resources.
//
// WHAT THIS IS NOT: an authentication ticket, a proof of any user's MFA, or the
// authority for "MFA is enabled" (that remains the published PAM state plus the
// journal). A missing/corrupt record means "no grace", never "MFA is off".
//
// Body (exact, LF terminated, bounded):
//   schema=1
//   activation=<decimal System MFA transaction identity>
//   applied=0|1
//   generation=<decimal>
//   revision=<decimal>
//   grace=<-1..60>
//   graph=<64 lowercase hex>        (required when applied=1)
inline constexpr std::uint32_t mfaActivationStateSchemaVersion = 1;
inline constexpr std::uintmax_t mfaActivationStateMaxBytes = 512;

struct MfaActivationState {
    // Identity of the System MFA transaction that owns this activation. A
    // different identity means a NEW activation even if the previous record
    // still says `applied` (e.g. the release state was never published) or the
    // record was lost.
    std::uint64_t activationIdentity = 0;
    bool applied = false;
    std::uint64_t generation = 0;
    std::uint64_t revision = 0;
    // Applied value of IDENTITY_ACCESS/PAM/mfa_unlock_grace_period.
    std::int64_t graceMinutes = 0;
    // Fingerprint of the verified auth resources (empty when not applied).
    std::string graphDigest;
};

std::string serializeMfaActivationState(const MfaActivationState& state);
bool parseMfaActivationState(std::string_view content, MfaActivationState& state,
                             std::string& error);

enum class MfaActivationReadStatus { Valid, Missing, Corrupt, Unreadable };

struct MfaActivationReadResult {
    MfaActivationReadStatus status = MfaActivationReadStatus::Unreadable;
    std::string detail;
    std::optional<MfaActivationState> state;
};

// How a publication ended. Only Published and InstalledNotDurable leave a
// record that represents the requested intent; only Published is durable.
enum class MfaActivationWriteOutcome {
    Published,
    // rename(2) happened, the parent directory fsync did not: visible now, may
    // be lost on a crash (then no grace is granted).
    InstalledNotDurable,
    // The atomic precondition failed (concurrent or unexpected target):
    // nothing was replaced.
    RefusedConflict,
    // Failed before publication: nothing was replaced.
    NotInstalled
};

struct MfaActivationPublishResult {
    MfaActivationWriteOutcome outcome = MfaActivationWriteOutcome::NotInstalled;
    // True when the stored record now represents the requested intent.
    bool authoritative = false;
    std::string detail;
};

struct MfaActivationPaths {
    std::filesystem::path file;
    fic::core::SecureStateFileExpectation expectation;
    bool enforceRootControlledPath = true;
    static MfaActivationPaths production();
};

inline constexpr char experimentalSystemMfaStateDirectory[] = "/var/lib/fic-mfa-v2-system";

// Short context lease: final trust writers hold SHARED while rechecking applied
// context and writing G1 state; authoritative publishers hold EXCLUSIVE. Never
// held while waiting for credentials. Acquisition is nonblocking/fail-closed.
class MfaActivationContextLease {
public:
    MfaActivationContextLease(const MfaActivationPaths&, bool exclusive, std::string& error);
    ~MfaActivationContextLease();
    MfaActivationContextLease(const MfaActivationContextLease&) = delete;
    MfaActivationContextLease& operator=(const MfaActivationContextLease&) = delete;
    bool held() const { return descriptor_ >= 0; }
private:
    int descriptor_ = -1;
};

// Writers: only the single daemon instance (its exclusive instance lock
// serializes them). Reads are lock-free and use the same secure-read proof
// chain as the Grace store. Publication is an atomic replace; the first
// creation is exclusive.
//
// Generation/revision contract:
//   idempotent reapply (same identity)   generation/revision unchanged
//   applied grace value changed          generation unchanged, revision + 1
//   approved graph fingerprint changed   generation/revision unchanged (the
//                                        digest itself detects the change)
//   new activation (different identity   generation strictly greater than any
//   or an unprovable/missing record)     generation reachable in this boot,
//                                        revision + 1 when grace changed
class MfaActivationStore {
public:
    explicit MfaActivationStore(MfaActivationPaths paths);

    MfaActivationReadResult read() const;

    // Publishes "applied" for the given System MFA transaction identity.
    // `graceMinutes` is the value to apply; std::nullopt keeps the currently
    // applied value (or 0 for a fresh activation), so a plain reapply never
    // resets an already published setting.
    MfaActivationPublishResult publishApplied(
        std::uint64_t activationIdentity, const std::string& graphDigest,
        std::optional<std::int64_t> graceMinutes);

    // Records a changed applied grace value under the SAME activation.
    MfaActivationPublishResult noteGracePeriod(std::int64_t graceMinutes);

    // Applies a release: applied=0, graph cleared; generation, revision, grace
    // and the last activation identity are preserved, so a later enable is
    // provably a new activation with a greater generation.
    MfaActivationPublishResult publishReleased(std::uint64_t activationIdentity);

private:
    struct Raw {
        MfaActivationReadStatus status = MfaActivationReadStatus::Unreadable;
        std::optional<MfaActivationState> state;
        std::optional<::AtomicTargetState> snapshot;
        std::string detail;
    };
    Raw readRaw() const;

    MfaActivationPublishResult write(const MfaActivationState& next,
                                     const Raw& current);

    MfaActivationPaths paths_;
};

} // namespace fic::identity::pam

#endif // FIC_PAM_MFA_ACTIVATION_STATE_H
