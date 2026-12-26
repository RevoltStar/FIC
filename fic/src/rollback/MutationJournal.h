#ifndef FIC_ROLLBACK_MUTATION_JOURNAL_H
#define FIC_ROLLBACK_MUTATION_JOURNAL_H

#include "rollback/MutationRecord.h"
#include <fic/core/fs/AtomicFileWriter.h>

#include <filesystem>
#include <functional>
#include <string>
#include <set>
#include <vector>

namespace fic::rollback {
class SssdDisableProof;

// Persistent JSON journal of executed FIC mutations.
//
// Reliability contract:
//   * every update rewrites the whole document atomically (temp file + rename
//     + parent directory fsync);
//   * the document carries a schema_version and is rejected (fail closed) on
//     unknown schema versions, unknown enum values or structurally broken
//     content;
//   * a missing file is an empty journal ONLY for a never-loaded fresh
//     object without an initialization witness (see initializeOrLoad); a
//     malformed file, a file that cannot
//     be opened/read, and an existing zero-byte file are load errors and
//     callers must refuse rollback rather than guess;
//   * pre-install persist failure (the new document was NOT published by
//     rename): the observable journal state stays logically identical to the
//     state before the operation (including record ordering) and mutating
//     operations may be retried;
//   * post-rename persist failure (rename published the new document but the
//     parent directory fsync failed): persist() first tries to finish the
//     durability transparently (re-prove the installed document, fsync the
//     directory). When that is impossible, the journal becomes
//     Indeterminate: the in-memory state stays identical to the installed
//     document (never rolled back to the previous state), every mutating
//     operation fails closed, and only a successful load() may restore the
//     Healthy state.
//   * Healthy is a DURABILITY property, not a readability property: a
//     journal document that was successfully read and parsed is still not
//     Healthy until the exact captured snapshot was re-proved to still
//     occupy the path AND the parent directory fsync succeeded (visible !=
//     proven durable). A failed load durability barrier poisons the journal
//     (Indeterminate) and it stays unusable for ALL operational decisions
//     (reads included) until a successful witness-aware durable recovery
//     of persistent journal state (initializeOrLoad) — a daemon restart by
//     itself is NOT a recovery mechanism.
enum class JournalHealth {
    Healthy,
    Indeterminate
};

class MutationJournal {
public:
    static constexpr std::uint32_t kSchemaVersion = 3;
    // Independent version identifier of the initialization witness document;
    // the journal JSON schema itself is unchanged.
    static constexpr std::uint32_t kWitnessSchemaVersion = 1;

    explicit MutationJournal(std::filesystem::path path);

    // Companion witness path: <journal path>.initialized. Derived
    // deterministically from the journal path; no extra path plumbing.
    std::filesystem::path witnessPath() const;

    // Loads the journal from disk. Must be called before mutations. The load
    // is snapshot-bound and durability-proven: the exact current document is
    // captured, parsed, re-proved to still occupy the path, and the parent
    // directory is fsynced BEFORE any state is published; only then does the
    // journal become Healthy. A missing file is an empty journal ONLY during
    // the initial bootstrap of a never-loaded journal (loaded_ == false &&
    // Healthy): the disappearance of a previously loaded or Indeterminate
    // journal is NOT equivalent to an empty journal and fails closed. Any
    // failed load poisons the journal (health = Indeterminate, usable() ==
    // false) while records_/nextId_ stay untouched for diagnostics; a
    // successful load re-parses the current disk document and restores
    // Healthy.
    //
    // RAW PRIMITIVE (tests/diagnostics/legacy fixture generation only): this
    // method knows nothing about the initialization witness and keeps the
    // legacy bootstrap semantics (a missing file is an empty journal for a
    // never-loaded fresh object). Production facades MUST use
    // initializeOrLoad(); a successful raw load() makes the journal document
    // loaded/Healthy but never completes the witness-aware lifecycle
    // (lifecycleInitialized() stays false), so it must not be used as an
    // operational path.
    bool load(std::string& error);

    // Witness-aware lifecycle entrypoint — the ONLY entrypoint operational
    // facades (DaemonMutationJournal) may use for initialization. Handles the
    // persistent (journal, witness) state table:
    //   J missing + W missing → virgin bootstrap: durable empty journal,
    //                           then durable witness, then load/prove;
    //   J exists + W missing  → migration / interrupted bootstrap: prove the
    //                           journal, create a durable witness, only then
    //                           operational (journal never rewritten);
    //   J exists + W valid    → normal load (both proven before usable);
    //   J exists + W invalid  → fail closed, journal unchanged, no witness
    //                           repair (a malformed witness is a persistent
    //                           state anomaly);
    //   J missing + W valid   → provenance loss: fail closed ("manual
    //                           provenance recovery is required");
    //   J missing + W invalid → fail closed (persistent-state anomaly).
    // For a previously loaded (live) object this delegates to load(): the
    // witness question was already answered at initialization and a vanished
    // journal must never re-bootstrap (follow-up 6 semantics).
    // Any failure poisons the object (Indeterminate, usable() == false) while
    // records_/nextId_ stay untouched for diagnostics.
    bool initializeOrLoad(std::string& error);
    // Read-only persistent-state validation for non-daemon diagnostics
    // (package-side pre-attach proof). Implements the SAME witness-aware
    // (journal, witness) persistent state table as initializeOrLoad() with
    // the same security checks (witness proof + strict journal proof +
    // durability barriers), but performs NO filesystem mutation: no journal
    // bootstrap, no witness creation or repair, no journal rewrite, no
    // migration. The state table is evaluated strictly:
    //   J exists + W valid   → witness proven + strict journal load; the
    //                          records become available for inspection;
    //   J exists + W missing → FAIL: this is the migration branch of the
    //                          runtime lifecycle and the runtime accepts it
    //                          ONLY by creating a witness (a write); a
    //                          read-only validator must not, so the state
    //                          stays indeterminate until the migration is
    //                          completed through the normal daemon
    //                          lifecycle;
    //   J exists + W invalid → FAIL (persistent-state anomaly, exactly as
    //                          the runtime);
    //   J missing (any W)    → FAIL (virgin bootstrap, provenance loss or
    //                          persistent-state anomaly — none of them may
    //                          be healed read-only).
    // On failure the object is poisoned exactly like a failed load
    // (Indeterminate, usable() == false) and the caller must fail closed.
    bool validatePersistentStateReadOnly(std::string& error);
    bool loaded() const { return loaded_; }
    const std::vector<MutationRecord>& records() const { return records_; }
    JournalHealth health() const { return health_; }

    // A journal may drive operational decisions ONLY while it is loaded and
    // Healthy. Tests and diagnostics may still use records()/health() for
    // inspection, but daemon facades must gate every journal-backed decision
    // (apply, rollback, ownership resolution, detach) on usable().
    //
    // loaded vs lifecycleInitialized (distinct concepts):
    //   * loaded_ — the journal DOCUMENT was parsed and proven;
    //   * lifecycleInitialized() — the witness-aware persistent state machine
    //     (journal + initialization witness, including the final journal
    //     proof) completed successfully at least once on this object.
    // Operational access requires the second; a raw load() never provides it.
    bool usable() const { return loaded_ && health_ == JournalHealth::Healthy; }
    // True only after a fully successful witness-aware initialization on this
    // object (witness-aware state table completed, both persistent objects
    // proven). DaemonMutationJournal gates operational access on this in
    // addition to usable().
    bool lifecycleInitialized() const { return lifecycleInitialized_; }

    // Inserts a new Prepared record, or updates an existing active record for
    // the same (policy, backend, resource) triple. Returns the record id.
    bool prepareMutation(MutationRecord record, MutationId& id, std::string& error);
    // Durable recovery transition used only after the physical block was
    // proven to equal the previous side of an unresolved USER_CREATION
    // refresh. Rewrites Prepared(previous=A,target=B) to Prepared(target=A)
    // on the same id before rollback or compensation can resolve it.
    bool normalizeUserCreationPreparedToProvenState(
        MutationId id,
        const std::vector<UserCreationManagedAssignment>& provenAssignments,
        std::string& error);
    // Durable recovery transition used only after the physical managed line
    // was proven to equal the previous side of an unresolved shared
    // login.defs Prepared refresh. Rewrites
    // Prepared(previous=A,target=B) to Prepared(target=A) on the same id
    // before rollback or compensation can resolve it.
    bool normalizeIdentityLoginDefsPreparedToProvenState(
        MutationId id, const std::string& provenAppliedLine,
        std::string& error);

    // SUDO scoped-Defaults: a failed REFRESH must never delete the provenance
    // of wrappers FIC already owned.
    //
    // Rewrites Prepared(previous=P, target=P+F) into Applied(target=P) on the
    // SAME mutation id once the filesystem has been proven to hold exactly P
    // (durable state, exact proofs). No new record and no new wrapper id is
    // created; the pre-existing ownership stays authorized.
    //
    // A plain discard() would leave the physical wrappers of P on disk with no
    // active journal record, i.e. orphans FIC itself created.
    bool normalizeSudoScopedDefaultsPreparedToPrevious(
        MutationId id,
        const std::vector<SudoScopedDefaultsWrapperProof>& provenPrevious,
        std::string& error);
    bool normalizeSudoAuthenticationPreparedToPrevious(
        MutationId id, const std::vector<fic::sudoers::AuthenticationProof>& provenPrevious,
        std::string& error);
    // Typed in-place SSH ownership transition. The previous permission/value
    // remains in the record until runtime-verified atomic finalization. No
    // automatic Prepared recovery; only a proven no-effect attempt may abort.
    // I4-only typed API. No legacy adoption and no generic prepare/setStatus
    // projection may silently finalize an unresolved SSSD transition.
    bool beginSssdTransaction(const PolicyRef&, const SssdOwnershipTransition&, MutationId&, std::string&);
    bool advanceSssdTransaction(MutationId, const SssdOwnershipTransition&, std::string&);
    bool commitSssdTransaction(MutationId, std::string&);
    bool abortSssdNoEffect(MutationId, std::string&);
    // I5 typed transitions. The coordinator supplies physical/service/config
    // proofs; these APIs enforce immutable intent, phase order and atomic
    // surviving-container handoff. Generic disposition remains prohibited.
    bool beginSssdRelease(MutationId, const SssdOwnershipTransition&, std::string&);
    bool advanceSssdRelease(MutationId, const SssdOwnershipTransition&, std::string&);
    bool completeSssdRelease(MutationId, std::string&);
    bool acknowledgeSssdDisable(const SssdDisableProof&, std::string&);
    bool beginSshRefresh(MutationId,const UndoRemoveSshManagedPolicy& target,
        const std::string& beforeSha256,const std::string& targetSha256,std::string&);
    bool prepareSshPortInitial(const PolicyRef&,const std::string& mainPath,const UndoRemoveSshManagedPolicy&,
        const std::map<std::string,SshPlannedFilePublication>&,MutationId&,std::string&);
    bool beginSshPortChange(MutationId,const UndoRemoveSshManagedPolicy& target,
        const std::map<std::string,SshPlannedFilePublication>& files,bool release,std::string&);
    // Inline writer observations only; production never calls this to infer
    // semantic recovery from filesystem state after restart.
    bool abortSshPortNoEffect(MutationId,const std::set<std::string>& notInstalled,std::string&);
    bool noteSshFileAttempt(MutationId,const std::string& path,std::string&);
    bool noteSshFilePublication(MutationId,const std::string& path,const AtomicTargetState&,bool durable,std::string&);
    bool noteSshPublication(MutationId,const AtomicTargetState&,bool durable,std::string&);
    bool noteSshRuntime(MutationId,bool verified,const std::map<std::string,std::string>& facts,std::string&);
    bool commitSshRefresh(MutationId,std::string&);
    bool abortSshTransitionNoEffect(MutationId,std::string&);
    bool failSshTransition(MutationId,const std::string& diagnostic,std::string&);
    bool beginSshRelease(MutationId,const std::string& beforeSha,const std::string& targetSha,
        bool fileReplacement,std::string&);
    bool finishSshReleaseVerification(MutationId,std::string&);
    // Only the caller proving durable DISABLE + successful registry rebuild,
    // or the admitted UNINSTALLING coordinator, may acknowledge this intent.
    bool commitSshRelease(MutationId,std::string&);
    bool prepareSshMfa(UndoReleaseSshMfa, MutationId&, std::string&);
    bool proveCurrentSshMfaAuthority(std::string& error) const;
    bool noteSshMfaPamReceipt(MutationId, bool service, const AtomicTargetState&,
                              bool durable, std::string&);
    bool noteSshMfaPublication(MutationId, const AtomicTargetState&, bool durable, std::string&);
    bool rebindSshMfaPublication(const AtomicTargetState&, const std::map<std::string,std::string>&, std::string&);
    bool refreshExperimentalSshMfa(MutationId, std::uint64_t generation, const std::map<std::string,std::string>&, std::string&);
    bool commitSshMfaEnable(MutationId, const std::map<std::string, std::string>& runtimeFacts, std::string&);
    bool beginSshMfaRelease(MutationId, const std::string& beforeSha,
                            const std::string& targetSha, std::string&);
    bool noteSshMfaRuntimeReleased(MutationId, const std::map<std::string, std::string>& runtimeFacts, std::string&);
    bool finishSshMfaRelease(MutationId, std::string&);
    bool acknowledgeSshMfaDisable(MutationId, std::string&);
    // Called after an authorized uninstall has proven physical release.
    bool commitSshMfaUninstallRelease(MutationId, std::string&);
    // The caller must prove that the SSH predecessor is still durable and no
    // publication occurred, while holding the SSH resource lock.
    bool abortSshMfaReleaseNoEffect(const MutationRecord& applied, std::string&);
    bool abortSshMfaNoEffect(MutationId, std::string&);
    bool setStatus(MutationId id, MutationStatus status, std::string& error);
    bool setStatusWithMessage(MutationId id, MutationStatus status,
                              const std::string& message, std::string& error);
    bool discard(MutationId id, std::string& error);

    std::vector<MutationRecord> activeRecords(const PolicyRef& policy) const;
    bool prepareSysctl(const PolicyRef&,const std::string& key,const std::string& target,
                       bool containerCreated,MutationId legacyOrigin,const std::optional<AtomicTargetState>&,MutationId&,std::string&);
    bool finishSysctl(MutationId,const AtomicTargetState&,std::string&);
    bool beginSysctlRelease(MutationId,const std::optional<AtomicTargetState>&,
                            const std::optional<AtomicTargetState>&,std::string&);
    bool noteSysctlReleasePrepared(MutationId,const AtomicTargetState&,std::string&);
    bool finishSysctlRelease(MutationId,const std::optional<AtomicTargetState>&,std::string&);
    // Only an inline direct NotInstalled observation/no writer invocation permits abort.
    bool noteSysctlAttempt(MutationId,std::string&);
    bool abortSysctlNoEffect(MutationId,std::string&,bool inlineNotInstalled=false);


    // Test-only deterministic seam between the capture of the journal
    // document and its parse/re-proof/durability confirmation inside load().
    // It lets tests inject an external journal replacement exactly in the
    // window that targetStateMatches() must detect. Production code must
    // never set this hook.
    static void setLoadAfterCaptureHookForTests(std::function<void()> hook);

    // Test-only deterministic seams of the witness-aware initialization:
    //   * before-virgin-install hook runs in bootstrapVirgin() between the
    //     persistent state probe (J missing / W missing) and the exclusive
    //     journal install; it lets a test model a concurrent FIC instance
    //     creating the journal/witness in that window;
    //   * before-final-proof hook runs right before the final strict journal
    //     proof of the initialization transaction (after the witness was
    //     created/proven in both the virgin-bootstrap and migration flows);
    //     it lets a test remove/replace the journal exactly in that window.
    // Production code must never set these hooks.
    static void setBeforeVirginJournalInstallHookForTests(
        std::function<void()> hook);
    static void setBeforeFinalJournalProofHookForTests(
        std::function<void()> hook);

    // Narrow test-only seam for the public setStatus() convenience entrypoint:
    // the hook observes (id, status) and may refuse the transition with an
    // error. Used by the Debian 13 native driver to deterministically fail the
    // Applied write AFTER a proven publication. Production code must never set
    // this hook.
    static void setStatusHookForTests(
        std::function<bool(MutationId, MutationStatus, std::string&)> hook);

private:
    bool completeSssdReleaseImpl(MutationId, const SssdDisableProof*, std::string&);
    // Strict existing-journal load: identical parser/durability flow to
    // load(), except a missing journal is ALWAYS an error — no bootstrap
    // semantics. Used everywhere inside the witness-aware initialization
    // where the journal is required to exist, so a vanished journal can
    // never be silently accepted as an empty Healthy journal.
    bool loadExisting(std::string& error);
    // Single parser/durability implementation behind load()/loadExisting();
    // the policy only decides how a MISSING journal is classified.
    enum class MissingJournalPolicy {
        AllowFreshEmpty, // raw legacy primitive: fresh object, missing J →
                         // in-memory empty journal (no files written)
        RequireExisting  // strict: missing J is ALWAYS an error
    };
    bool loadImpl(MissingJournalPolicy policy, std::string& error);
    // Journal-exists branch of the witness-aware state table (migration or
    // normal startup); on success sets lifecycleInitialized_.
    bool initializeExistingJournal(bool witnessMissing, std::string& error);
    // Witness-aware initialization of a fresh (never-initialized) object:
    // implements the persistent (journal, witness) state table with a
    // bounded re-evaluation loop (an exclusive-create conflict means another
    // instance created the journal concurrently — the state table is
    // re-classified, never the file replaced).
    bool initializeFresh(std::string& error);
    // Virgin bootstrap result. The exclusive journal install NEVER replaces
    // an existing target: ConflictJournalExists means the journal appeared
    // after the probe (another FIC instance won the bootstrap race) and the
    // caller must re-evaluate the persistent state table.
    enum class BootstrapOutcome {
        Installed,
        ConflictJournalExists,
        Failed
    };
    // Virgin bootstrap: EXCLUSIVE-create durable empty journal, then
    // durable witness, then strict final journal proof (journal-before-
    // witness ordering keeps a crash between the two phases recoverable
    // through the migration path). On success sets lifecycleInitialized_.
    BootstrapOutcome bootstrapVirgin(std::string& error);

    enum class PersistOutcome {
        // The new document was installed and its durability confirmed.
        Persisted,
        // The new document was never published by rename: the persistent
        // journal definitely still holds the previous content.
        NotInstalled,
        // The new document was published by rename but its durability could
        // not be confirmed: the journal must become Indeterminate.
        Indeterminate
    };

    bool persistSysctlChange(const std::vector<MutationRecord>&,std::string&);
    bool persistSssdChange(const std::vector<MutationRecord>& previous, MutationId previousNext, std::string&);
    bool discardImpl(MutationId,std::string&,bool provenInitialNoEffect);
    bool prepareMutationImpl(MutationRecord,MutationId&,std::string&,bool sshInitial);
    bool persistRecordChange(const MutationRecord& previous, std::string& error);
    PersistOutcome persist(std::string& error);
    // Centralized failed-load handling: revoke operational trust (health =
    // Indeterminate, usable() == false) WITHOUT touching records_/nextId_/
    // loaded_, so the previous in-memory state stays available for
    // diagnostics and recovery while no operational decision may use it.
    bool failLoad(std::string message, std::string& error);
    // Witness primitives. witnessIsValid(): capture exact regular-file
    // snapshot, verify the exact versioned content and run the state-bound
    // durability barrier — a mere filesystem::exists() proves nothing.
    // createWitness(): crash-safe creation (temp fsync + rename + parent
    // fsync via AtomicFileWriter), exclusive create, mode 0600, refuses to
    // replace a foreign existing object; if a concurrent writer created a
    // valid durable witness first, that counts as success. The witness is
    // "created" only after confirmed durability (installed != durable).
    bool witnessIsValid(std::string& error);
    bool createWitness(std::string& error);
    MutationRecord* find(MutationId id);

    std::filesystem::path path_;
    std::vector<MutationRecord> records_;
    MutationId nextId_ = 1;
    bool loaded_ = false;
    // Witness-aware lifecycle state: true only after the full persistent
    // state machine (journal proof + witness proof + final journal proof)
    // completed successfully on this object. Distinct from loaded_: a raw
    // load() (or a migration whose witness creation failed) may leave
    // loaded_ == true while the lifecycle is NOT initialized.
    bool lifecycleInitialized_ = false;
    JournalHealth health_ = JournalHealth::Healthy;
};

// Status-aware suppression-wrapper authority of an EXISTING journal record
// (single authority model, do not duplicate): for the managed PAM flag
// record of `record`,
//   * Prepared       — suppressionIds ∪ previousSuppressionIds (the
//                      physical state may sit on either durable side);
//   * Applied/RollbackFailed — suppressionIds;
//   * resolved statuses (RolledBack/Detached, !isActive()) — none.
// Shared with the PAM provider package preflight orphan-proof: a physical
// suppression wrapper is journal-covered only when its suppression id
// belongs to the authority of EXACTLY ONE matching active record.
std::vector<std::string> activePamFlagSuppressionAuthority(
    const MutationRecord& record,
    const UndoRemovePamProviderManagedFlag& flag);

} // namespace fic::rollback

#endif // FIC_ROLLBACK_MUTATION_JOURNAL_H
