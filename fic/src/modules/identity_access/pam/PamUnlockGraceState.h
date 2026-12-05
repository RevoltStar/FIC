#ifndef FIC_PAM_UNLOCK_GRACE_STATE_H
#define FIC_PAM_UNLOCK_GRACE_STATE_H

#include "modules/identity_access/pam/PamUnlockSessionBinding.h"

#include <fic/core/fs/SecureStateFile.h>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace fic::identity::pam {

// Runtime trust state of ONE (user, session, boot) tuple.
//
// WHAT THIS IS: a bounded, strictly parsed record of "this exact session
// completed a full MFA at this CLOCK_BOOTTIME instant under this MFA
// activation generation".
//
// WHAT THIS IS NOT: proof of MFA. A well-formed record only says that some
// trusted writer stored a timestamp. The trusted caller (the privileged unlock
// helper / the root display manager route) must prove the graph, the real OTP
// receipt and the aggregate authentication success BEFORE it may write a
// record, and it must re-prove the session binding before it may read one.
// The store never authenticates anything.
//
// On-disk body (exact, LF terminated, one key per line, no duplicates, no
// unknown keys, bounded length):
//
//   schema=1
//   boot=<kernel boot id, 8-4-4-4-12 hex>
//   uid=<decimal, non-root>
//   sid=<logind session id>
//   incarnation=<decimal microseconds>
//   generation=<decimal MFA activation generation>
//   full=<decimal CLOCK_BOOTTIME nanoseconds of the last full MFA>
inline constexpr std::uint32_t unlockGraceStateSchemaVersion = 1;
// The whole body must stay far below one page: a larger object is never trust.
inline constexpr std::uintmax_t unlockGraceStateMaxBytes = 512;

struct UnlockGraceRecord {
    UnlockSessionIdentity session;
    std::uint64_t activationGeneration = 0;
    // Never wall clock: CLOCK_BOOTTIME nanoseconds. Zero is not a timestamp.
    std::uint64_t lastFullMfaNanoseconds = 0;
};

// Exact serialization/parse of the body above. parse() also rejects a record
// that cannot represent trust (see validUnlockGraceRecord).
std::string serializeUnlockGraceRecord(const UnlockGraceRecord& record);
bool parseUnlockGraceRecord(std::string_view content, UnlockGraceRecord& record,
                            std::string& error);
bool validUnlockGraceRecord(const UnlockGraceRecord& record,
                            std::string& error);

enum class UnlockGraceReadStatus {
    // Proven object, exact body, this session and this activation generation.
    Valid,
    // No object at the path, or no store directory at all: nothing was ever
    // recorded for this identity on this boot.
    Absent,
    // The object exists but its bytes/metadata are not a trustworthy record:
    // malformed body, unsupported schema, invalid field, oversized or
    // untrusted metadata. NEVER grants grace.
    Corrupt,
    // A well-formed record for another boot/user/session/incarnation or for
    // another MFA activation generation. NEVER grants grace.
    Mismatch,
    // Trust could not be established at all (I/O error, unsafe path, refused
    // metadata proof). NEVER grants grace, and it is NOT an authentication
    // result: the caller must not turn it into "wrong password" or "wrong OTP".
    Unreadable
};

struct UnlockGraceReadResult {
    UnlockGraceReadStatus status = UnlockGraceReadStatus::Unreadable;
    std::string detail;
    std::optional<UnlockGraceRecord> record;  // only for Valid
};

enum class UnlockGraceWriteStatus {
    Written,
    // An equal-or-newer timestamp for the same generation, or a newer
    // activation generation, is already stored. Nothing was written: a late
    // completion must never move trust backwards or revive a stale generation.
    RefusedStale,
    // The supplied record cannot represent trust (invalid identity, zero
    // timestamp). Nothing was written.
    Rejected,
    // The write itself failed (I/O, unsafe path, metadata proof).
    Failed
};

struct UnlockGraceWriteResult {
    UnlockGraceWriteStatus status = UnlockGraceWriteStatus::Failed;
    std::string detail;
};

// Physical location and metadata expectations of the store. Production uses
// the root-private /run directory and MUST keep every expectation; a test
// fixture may point at its own directory and prove the same chain under its
// own ownership.
//
// `expectation.owner/group/exactMode` describe the state FILES, while
// `expectation.parentOwner/parentGroup/exactParentMode` describe the store
// DIRECTORY (and the lock file inside it shares the directory's owner/group
// with mode 0600).
struct UnlockGraceStorePaths {
    std::filesystem::path directory;
    fic::core::SecureStateFileExpectation expectation;
    // Prove every ancestor of `directory` is a real root-owned directory
    // without symlinks. Production keeps this enabled; only a disposable
    // fixture under /tmp disables it.
    bool enforceRootControlledPath = true;

    static UnlockGraceStorePaths production();
};


// One file per (user, session): "<directory>/<uid>-<session id>".
//
// Store directory contract (proved before a record is read, a lock file is
// created or a record is published): the path is root-controlled, and the
// directory itself matches `UnlockGraceStorePaths::expectation` (owner, group
// and exact mode; production: 0700 root:root). A directory that fails this
// proof is untrusted: reads report Unreadable and writes report Failed, so a
// successful write can never be contradicted by the next read.
//
// Guarantees provided BY the store:
//   * every read proves path, parent, single link and bounded size, then parses
//     the body exactly; anything unproven is Absent/Corrupt/Unreadable;
//   * reads compare boot id, user, session, incarnation and activation
//     generation, so a record can never be applied to another identity;
//   * writes are atomic (temp file + rename + directory fsync) and publish
//     0600 root-private metadata;
//   * WRITES AND REMOVALS are serialized by one exclusive lock in the proved
//     directory (the lock file itself must be a 0600, single-link, root-private
//     regular file), so concurrent completions cannot move the timestamp
//     backwards and an older activation generation cannot overwrite a newer
//     one;
//   * READS ARE LOCK-FREE on purpose: publication is a rename(2), so a reader
//     sees either the previous or the new inode, and the secure-read proof
//     chain rejects a body that changes underneath it. A lock per read would
//     only add contention on the unlock path.
// Guarantees the CALLER must provide:
//   * that a full MFA really succeeded for this session (graph proof, OTP
//     receipt, aggregate success) before calling write();
//   * that the activation generation it passes is the published authoritative
//     one and that generations increase monotonically;
//   * that the session identity came from a trusted binding (never from
//     environment variables or a client-supplied string).
class UnlockGraceStore {
public:
    explicit UnlockGraceStore(UnlockGraceStorePaths paths);

    const UnlockGraceStorePaths& paths() const { return paths_; }

    UnlockGraceReadResult read(const UnlockSessionIdentity& session,
                               std::uint64_t activationGeneration) const;

    UnlockGraceWriteResult write(const UnlockGraceRecord& record) const;

    // Removes the trust of exactly this session. Returns true when the state is
    // absent afterwards (removed now or already absent). A corrupt or foreign
    // body is never deleted by this call.
    bool remove(const UnlockSessionIdentity& session, std::string& error) const;

    // Store path of a session; empty + error when the identity is invalid.
    std::filesystem::path pathFor(const UnlockSessionIdentity& session,
                                  std::string& error) const;

private:
    // Parsed body without identity/generation filtering; write() and remove()
    // use it under the store lock.
    struct RawRead {
        // Proven absence (no object at the path).
        bool absent = false;
        // A proven object was read and parsed into `record`.
        bool parsed = false;
        // The proven object can be used as an atomic replacement precondition.
        bool snapshotValid = false;
        ::AtomicTargetState snapshot;
        UnlockGraceRecord record;
        std::string detail;
    };
    RawRead readRaw(const std::filesystem::path& path) const;

    UnlockGraceStorePaths paths_;
};

} // namespace fic::identity::pam

#endif // FIC_PAM_UNLOCK_GRACE_STATE_H
