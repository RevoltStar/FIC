#ifndef FIC_ROLLBACK_MUTATION_RECORD_H
#define FIC_ROLLBACK_MUTATION_RECORD_H

#include <fic/policy/PolicyDependency.h>
#include <fic/core/fs/AtomicFileWriter.h>
#include <modules/dac/sudo/SudoersDisabledWrapper.h>
#include <modules/dac/sudo/SudoersAuthenticationWrapper.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <map>
#include <string>
#include <variant>
#include <vector>

namespace fic::rollback {

using MutationId = std::uint64_t;

// Persistent lifecycle of one executed FIC mutation.
// Prepared is committed before the backend touches the system, so a crash
// between the system mutation and the commit still leaves undo provenance.
enum class MutationStatus {
    Prepared,
    Applied,
    RolledBack,
    RollbackFailed,
    Detached
};

enum class MutationBackend {
    Sysctl,
    Sudo,
    Ssh,
    Firewall,
    Grub,
    Sssd,
    Kerberos,
    Pam,
    UserCreation,
    IdentityLoginDefs,
    Scope,
    Desktop,
    DisplayManager,
    AltGroups,
    PamSuppression
};

// Typed undo actions. Each payload carries everything the rollback executor
// needs to undo the mutation without calling Policy::rollback().
// SYSCTL-specific optional extension. Old key/value payloads retain legacy release semantics.
// appliedValue remains the predecessor while a target is Prepared.
struct SysctlContainerIdentity {
    std::uint64_t device=0, inode=0;
};
struct SysctlReleaseIntent {
    std::uint32_t version=1;
    bool previousLegacy=false;
    std::optional<AtomicTargetState> before;
    // Planned bytes/metadata; identity is deliberately zero until preparation.
    std::optional<AtomicTargetState> target;
    // Synchronized temp inode recorded durably BEFORE rename; not a rename proof.
    std::optional<AtomicTargetState> prepared;
};
struct SysctlSettingState {
    std::uint32_t version=1;
    bool containerCreated=false;
    std::optional<SysctlContainerIdentity> containerIdentity;
    std::uint64_t legacyContainerOrigin=0; // delegated existing legacy release authority, NOT creation proof
    bool pending=false;
    bool hadApplied=false;
    bool previousLegacy=false;
    bool attempted=false;
    std::string targetValue;
    std::optional<SysctlReleaseIntent> release;
};

struct UndoRemoveManagedSetting {
    std::string key;          // managed key (canonical sysctl key, sudoers Defaults key)
    std::string appliedValue; // value/line FIC last applied; drift fingerprint
    std::optional<SysctlSettingState> sysctl{};
};

// One global sudoers setting in a shared, exclusively created FIC container.
// containerId binds the owned file to journal provenance, independent of the
// policy which first created it. Surviving owners keep the same identity.
// Neither field contains foreign sudoers bytes. previousLine is ONLY an
// earlier FIC-owned assignment, retained while a refresh is Prepared.
struct UndoReleaseSudoGlobalDefault {
    std::string key;
    std::string appliedLine;
    std::string previousLine;
    std::string containerId;
    // Whether FIC added a separator before the EOF block to an unterminated
    // main file. Release may remove only that proven separator.
    bool addedSeparator = false;
    std::string separatorPrefixDigest;
};

// GRUB ownership-release payload. The record proves ONLY that FIC owns the
// managed setting (key, appliedValue); the storage location (Debian/Ubuntu
// owned drop-in vs ALT shared-defaults EOF managed block) is derived from
// the CURRENT platform profile at rollback time and is never journaled. No
// previous foreign value, no whole-file snapshot: rollback releases the FIC
// override, it never reconstructs pre-FIC state.
struct UndoRemoveGrubManagedSetting {
    std::string key;          // FIC-supported GRUB key (GRUB_TIMEOUT, ...)
    std::string appliedValue; // value FIC last applied; drift fingerprint
};

// Explicit FIC ownership payload for SSH rollback. The persistent rollback
// state lives in the FIC markers of the main sshd_config itself (managed
// block + disabled-line wrappers); the journal record only carries the
// policy reference, the exact applied line content (ownership proof against
// manual edits of the FIC block) and the provenance ids of the disabled
// blocks FIC created for this mutation. No reverse delta and no historical
// file content is recorded; old SSH payloads are not migrated.
enum class SshTransitionPhase { Prepared, Published, DurablePublished, RuntimeVerified, Completed, OfflineVerified, ReleasedAwaitingDisable };
enum class SshTransitionIntent { Refresh, Release };
using SshIncludedWrappers = std::map<std::string, std::map<std::string,std::string>>;
struct SshOwnedProjection {
    std::string value;
    std::vector<std::string> disabledIds;
    std::uint32_t ownershipVersion = 0; // 0: legacy ID-only, 1: creation-bound bodies
    std::map<std::string,std::string> wrapperFingerprints{};
    SshIncludedWrappers includedWrappers{}; // versioned, creation-time per-path authority
};
struct SshPublicationProof {
    std::uint64_t device=0, inode=0;
    std::uint32_t mode=0, owner=0, group=0;
    std::string sha256;
    bool durable=false;
};

// The only PAM paths in this contract are fixed by the Debian 13 SSH
// coordinator. Receipts bind the future publication to a prepared inode.
inline constexpr char sshMfaPolicy[] = "ssh_mfa_required";
inline constexpr char sshMfaResource[] = "ssh:/etc/ssh/sshd_config:fic-sshd-mfa";
enum class SshMfaPhase {
    PreparingEnable, Applied, PreparingRelease, SshReleased, AwaitingDisable, Released
};
struct SshMfaPamFile {
    std::string targetSha256;
    std::optional<SshPublicationProof> receipt;
};
struct UndoReleaseSshMfa {
    SshMfaPhase phase = SshMfaPhase::PreparingEnable;
    std::uint64_t experimentalGeneration = 0;
    bool sssd = false;
    std::string faillock;
    SshMfaPamFile service;
    SshMfaPamFile authSlot;
    std::string beforeSshSha256;
    std::string targetSshSha256;
    std::optional<SshPublicationProof> sshPublication;
    std::map<std::string, std::string> runtimeFacts;
};
struct SshPlannedFilePublication {
    SshPublicationProof before;
    std::string targetSha256;
    bool replacement=false;
    bool attempted=false; // checkpoint before CAS; unknown effect stays Prepared
    std::optional<SshPublicationProof> publication;
};
struct SshOwnershipTransition {
    std::uint32_t version=1;
    std::uint64_t sequence=0;
    SshTransitionPhase phase=SshTransitionPhase::Prepared;
    SshOwnedProjection previous, target;
    std::string beforeSha256, targetSha256;
    std::optional<SshPublicationProof> publication;
    std::map<std::string,std::string> runtimeFacts;
    SshTransitionIntent intent=SshTransitionIntent::Refresh;
    bool fileReplacement=true;
    MutationStatus predecessorStatus=MutationStatus::Applied;
    std::string predecessorError;
    // v3 only. Complete bounded file plan before the first CAS. No backup bytes.
    std::map<std::string,SshPlannedFilePublication> files;
    bool initial=false;
};
struct UndoRemoveSshManagedPolicy {
    std::string policyName;   // FIC policy name (e.g. ssh_root_login)
    std::string directive;    // normalized sshd directive keyword
    std::string appliedValue; // expected content of the managed directive line
    // mutation ids of the FIC_DISABLED blocks created by this mutation. The
    // payload is a proof of permission (rollback may unwrap the wrappers
    // that still exist), NOT a backup manifest: wrappers that disappeared
    // externally are treated as already released and are never
    // reconstructed.
    std::vector<std::string> disabledMutationIds;
    std::uint32_t ownershipVersion=0;
    std::map<std::string,std::string> wrapperFingerprints{};
    std::uint64_t operationSequence=0;
    std::optional<SshOwnershipTransition> transition{};
    SshIncludedWrappers includedWrappers{};
};
inline SshOwnedProjection sshOwnedProjection(const UndoRemoveSshManagedPolicy& p) {
    return {p.appliedValue,p.disabledMutationIds,p.ownershipVersion,p.wrapperFingerprints,p.includedWrappers};
}
inline bool sshTransitionPending(const UndoRemoveSshManagedPolicy& p) {
    return p.transition && p.transition->phase!=SshTransitionPhase::Completed;
}
inline bool sshReleaseAwaitingDisable(const UndoRemoveSshManagedPolicy& p) {
    return p.transition&&p.transition->intent==SshTransitionIntent::Release&&
        p.transition->phase==SshTransitionPhase::ReleasedAwaitingDisable;
}

// Explicit FIC ownership payload for the SUDO scoped-Defaults blocker
// (sudo_disable_scoped_defaults). The persistent ownership state lives in the
// FIC_SUDO_DISABLED wrappers inside the FOREIGN sudoers files themselves; this
// record carries only the policy identity and the provenance ids FIC created,
// which is a proof of PERMISSION to unwrap those wrappers — NOT a backup and
// NOT a file snapshot. The original entry bytes are stored byte-exact inside
// the wrappers, never in the journal, so rollback never reconstructs
// historical configuration and never re-creates a wrapper that disappeared
// externally.
// The proof type is owned by the SUDO backend component and REUSED here so the
// persisted record and the physical wrapper model can never drift apart into
// two incompatible shapes.
using SudoScopedDefaultsWrapperProof = fic::sudoers::SudoScopedDefaultsWrapperProof;

// Ownership provenance for the SUDO scoped-Defaults blocker
// (sudo_disable_scoped_defaults).
//
// The persistent ownership state lives in the FIC_SUDO_DISABLED wrappers inside
// the FOREIGN sudoers files themselves; this record carries ONLY provenance:
//   * each proof names a wrapper FIC created AND carries a SHA-256 fingerprint
//     of the exact bytes FIC suppressed inside it. Rollback re-computes that
//     fingerprint from the live file and refuses on any mismatch, so FIC can
//     never unwrap a body edited after FIC wrapped it.
//   * the suppressed bytes are NEVER stored here and no whole-file snapshot is
//     taken: this is not a backup.
//   * targetProofs is the ownership set of the CURRENT target state;
//     previousProofs is the ownership FIC released when the transition was
//     prepared. A repeated reconciliation grows targetProofs and moves the old
//     set into previousProofs, so a previously created wrapper never loses its
//     journal permission.
struct UndoReleaseSudoScopedDefaults {
    std::string policyName;
    std::vector<SudoScopedDefaultsWrapperProof> previousProofs;
    std::vector<SudoScopedDefaultsWrapperProof> targetProofs;
};

// Provenance only: foreign entry bytes live in FIC_AUTH frames.
struct UndoReleaseSudoAuthentication {
    std::vector<fic::sudoers::AuthenticationProof> previousProofs;
    std::vector<fic::sudoers::AuthenticationProof> targetProofs;
};

enum class UserCreationConfigKind { UseraddDefaults, LoginDefs, Adduser };

struct UserCreationManagedAssignment {
    std::string key;
    std::string appliedLine;
    bool operator==(const UserCreationManagedAssignment& other) const {
        return key == other.key && appliedLine == other.appliedLine;
    }
};

// Ownership-release provenance for one USER_CREATION policy sub-block. It
// intentionally contains no foreign line/value and no file snapshot.
struct UndoRemoveUserCreationManagedPolicy {
    std::string policyName;
    UserCreationConfigKind configKind = UserCreationConfigKind::UseraddDefaults;
    std::string configPath;
    std::vector<UserCreationManagedAssignment> appliedAssignments;
    // Non-empty only while a Prepared in-place refresh A -> B is unresolved.
    std::vector<UserCreationManagedAssignment> previousAppliedAssignments;
};

// Shared /etc/login.defs ownership-release provenance (one FIC container
// shared by USER_CREATION and PASSWORD_AGING scalar policies). The record
// proves ONLY that FIC owns ONE managed assignment (key, exact applied
// line); rollback releases the FIC sub-block — it never restores a foreign
// value or any pre-FIC state. previousAppliedLine carries the durable
// previous→target transition of an in-place refresh (crash-safe ownership
// recovery): empty = fresh create.
struct UndoRemoveIdentityLoginDefsManagedPolicy {
    std::string policyName; // FIC policy identity (physical sub-block marker)
    std::string configPath; // managed login.defs resource
    std::string key;        // managed login.defs key (PASS_MIN_DAYS, ...)
    std::string appliedLine;         // exact canonical owned line "KEY value"
    std::string previousAppliedLine; // empty = fresh create
};

struct UndoRemoveFirewallPolicy {
    std::string policyName;   // FIC-managed nftables policy table
};

// SSSD ownership-release payload for the FIC-owned drop-in
// (/etc/sssd/conf.d/zzzz-fic.conf). The record proves ONLY that FIC owns the
// managed setting (section, option, appliedValue); the foreign
// /etc/sssd/sssd.conf is never read into the payload and never restored:
// rollback releases the FIC override and the previous foreign value becomes
// effective naturally. No previous foreign value, no whole-file snapshot.
struct UndoRemoveSssdManagedSetting {
    std::string section;      // SSSD section (e.g. pam)
    std::string option;       // SSSD option (e.g. offline_credentials_expiration)
    std::string appliedValue; // value FIC last applied; drift fingerprint
};

// I4 is deliberately disjoint from the legacy scalar release permission.
// Only exact own assignments are retained; no foreign configuration backup.
struct SssdAssignment {
    std::string section, key, value;
    bool operator==(const SssdAssignment& b) const {
        return section==b.section && key==b.key && value==b.value;
    }
};
struct SssdImageWitness {
    bool present=false;
    std::uint64_t device=0, inode=0;
    std::uint32_t mode=0, owner=0, group=0;
    std::string sha256;
};
struct SssdOwnedState {
    std::vector<SssdAssignment> assignments;
    std::string scope;
    std::uint64_t sequence=0;
    SssdImageWitness publication;
};
// A release changes the container without changing a surviving policy's own
// assignments or inventing a new activation receipt for that policy.
struct SssdContainerWitness {
    std::uint64_t sequence=0;
    MutationId releaseId=0;
    SssdImageWitness publication;
};
enum class SssdReleaseIntent { ReleaseOnly, DisableRelease };
struct SssdReleaseSurvivor {
    MutationId id=0;
    std::string policy;
    SssdOwnedState state;
    std::optional<SssdContainerWitness> container;
};
// I6: facts copied from the successful protected I3 proof, never reconstructed
// from a later process tree. Journal publication authenticates this receipt.
struct SssdReleaseProcess {
    std::uint32_t pid=0, parent=0, uid=0, gid=0;
    std::string role, domain, startToken, executable;
    std::uint32_t consumerSocket=0, monitorSocket=0;
};
struct SssdReleaseRuntimeReceipt {
    std::string invocation, configDbGeneration;
    std::map<std::string,std::string> nativeCode;
    std::vector<SssdReleaseProcess> processes;
};
struct SssdReleaseDetails {
    SssdReleaseIntent intent=SssdReleaseIntent::ReleaseOnly;
    std::vector<SssdReleaseSurvivor> survivors;
    std::vector<SssdAssignment> remaining;
    bool targetAbsent=false, offline=false, offlineVerified=false;
    std::string ownershipGeneration, serviceBefore, serviceAfter, stagedPath;
    std::string disableGeneration, releasedGraphFingerprint;
    std::optional<SssdReleaseRuntimeReceipt> runtimeReceipt;
};
enum class SssdTransitionPhase {
    Prepared, MutationArmed, Published, DurablePublished, ActivationArmed,
    RuntimeVerified, Completed, OfflineVerified, ReleasedAwaitingDisable
};
struct SssdOwnershipTransition {
    std::uint32_t version=1;
    std::uint64_t sequence=0;
    SssdTransitionPhase phase=SssdTransitionPhase::Prepared;
    SssdOwnedState previous;
    std::vector<SssdAssignment> target;
    std::string targetScope, inputFingerprint, targetSha256;
    SssdImageWitness before, publication;
    bool publicationDurable=false, activationPossible=false;
    bool a=false, b=false, c=false, p=false, clean=false;
    std::vector<std::string> residuals, cleanupErrors;
    std::map<std::string,std::string> runtimeFacts;
    std::optional<SssdReleaseDetails> release;
};
struct SssdJournalOwnership {
    SssdOwnedState current;
    std::optional<SssdOwnershipTransition> transition;
    std::optional<SssdContainerWitness> container{};
};

// Kerberos reversible structured edit payload for a scalar relation of the
// root /etc/krb5.conf (foreign main config — no FIC-owned drop-in). The
// payload stores the EXACT pre-FIC before-state of the single target
// relation: the precise raw line (indentation, key-final/value-final '*'
// markers included) or the fact that the relation (or its whole section) was
// missing. No snapshot of the whole krb5.conf is ever stored; rollback is an
// inverse delta against the recorded target before-state.
enum class KerberosBeforeKind {
    Missing,
    Present
};

struct UndoRestoreKerberosScalar {
    std::string section;      // root profile section (e.g. libdefaults)
    std::string relation;     // relation name (e.g. ticket_lifetime)
    std::string appliedValue; // native applied value; drift fingerprint
    KerberosBeforeKind beforeKind = KerberosBeforeKind::Missing;
    // Exact pre-FIC line content; meaningful ONLY for Present. Includes the
    // original indentation and key/value '*' markers.
    std::string beforeRawLine;
    // Whether the section existed in the root profile before FIC touched it.
    // When false (and the relation was Missing) rollback may remove the
    // section header FIC created — but only while it is provably empty.
    bool sectionExistedBefore = false;
};

// PAM activation provenance, never a snapshot of PAM configuration. The
// identifiers form the complete FIC-owned selection domain for this
// capability (including all supported faillock strategies).
enum class PamTopologyKind { PamAuthUpdate, AltTcbManaged, AltTcbJournalBoundV1, ExperimentalSystemLogin };
struct UndoDisablePamCapability {
    std::string capability;
    PamTopologyKind topology = PamTopologyKind::PamAuthUpdate;
    std::vector<std::string> activationIdentifiers;
    // Set before reusing an already Applied record. Crash recovery may
    // discard Prepared+Disabled only for a genuinely fresh mutation.
    bool hadAppliedProvenance = false;
    // Persisted transaction identity for a strategy change. Recovery must
    // resolve this BEFORE consulting the possibly changed policy value.
    std::optional<std::string> previousStrategy{};
    std::optional<std::string> targetStrategy{};
    std::string previousError{};
};

// Requested placement contract of the FIC managed block inside a shared
// PAM provider configuration (Step 7A). Placement is an ownership-release
// contract, not stored history: the CURRENT effective placement is always
// re-proved from the physical file.
enum class PamProviderBlockPlacementContract { Beginning, End };

// Durable container-level FIC ownership record for a shared PAM provider
// primary configuration file (Step 7A). The record proves ONLY that FIC
// created the previously ABSENT container file after an explicitly proven
// safe-creation decision; it is completely independent of the lifecycle of
// the entry record that happened to trigger the creation: losing the
// creator entry (its rollback, detach or refresh) must never invalidate the
// container provenance. This is the only accepted proof for unlinking the
// container after the last FIC entry is released; a pre-existing file is
// never proven by this payload (fail closed on lost or corrupt provenance).
struct UndoOwnPamProviderContainer {
    std::string providerName; // PAM provider identity (physical block marker)
    std::string configPath;   // primary provider configuration resource
};

// PAM shared provider configuration ownership-release payload (Step 7A).
// The record proves ONLY FIC ownership of ONE managed entry inside the FIC
// managed block: the physical entry must carry this record's id as its
// physical mutation id (ABA protection), the exact policy identity, the
// exact canonical applied body and the correct provider identity. No
// previous foreign value, no whole-file snapshot, no foreign block copy:
// rollback releases the FIC entry, it never reconstructs pre-FIC state.
// previousAppliedBody carries the durable previous→target FIC-owned
// transition of an in-place refresh (crash-safe ownership recovery):
// empty = fresh create; non-empty = the exact previous canonical body of
// the SAME managed key that was FIC-owned immediately before this
// transition (recovery: previous present → continue; target present →
// adopt/complete; neither → fail closed).
struct UndoRemovePamProviderManagedEntry {
    std::string policyName;   // FIC policy identity (physical entry marker)
    std::string providerName; // PAM provider identity (physical block marker)
    std::string configPath;   // primary provider configuration resource
    std::string managedKey;   // managed key inside the canonical body
    std::string appliedBody;  // provider-specific canonical assignment body
    std::string previousAppliedBody; // empty = fresh create
    PamProviderBlockPlacementContract placement =
        PamProviderBlockPlacementContract::End;
};

// PAM shared provider configuration set-only FLAG ownership-release payload
// (Step 7E). The record proves ONLY FIC ownership of ONE managed set-only
// flag entry (bare enabled key / disabled sentinel) plus the PERMISSION to
// unwrap the suppression wrappers it lists — it is PROVENANCE, never a
// backup: no foreign line, no historical config content and no whole-file
// snapshot is ever stored. The embedded foreign lines live byte-exact
// inside the provider primary itself (inside the FIC suppression wrappers);
// rollback (Step 7F) removes the exact managed flag entry and unwraps only
// the CURRENTLY EXISTING wrappers proven by these suppression ids; a
// missing wrapper is an externally released subset and is NEVER
// reconstructed.
//
// appliedEnabled — the target flag state of the record;
// previousAppliedEnabled — nullopt = fresh transition (no previous FIC
// owned state); a value = refresh of the previous→target transition (the
// bool may legitimately be EQUAL for a false→false provenance refresh that
// only grows the suppression set);
// suppressionIds — the FIC-owned wrapper provenance of the TARGET state
// (always empty for an enabled target: an enabled flag never owns
// wrappers);
// previousSuppressionIds — the provenance of the PREVIOUS state (empty for
// a fresh transition).
struct UndoRemovePamProviderManagedFlag {
    std::string policyName;   // FIC policy identity (physical entry marker)
    std::string providerName; // PAM provider identity (physical block marker)
    std::string configPath;   // primary provider configuration resource
    std::string managedKey;   // managed set-only key
    bool appliedEnabled = false;
    std::optional<bool> previousAppliedEnabled;
    PamProviderBlockPlacementContract placement =
        PamProviderBlockPlacementContract::End;
    std::vector<std::string> suppressionIds;
    std::vector<std::string> previousSuppressionIds;
};

// Logical checkpoint in the SAME durable journal as physical ownership.
// Applied means targetScope was verified; Prepared/RollbackFailed retain
// committedScope as the last successful checkpoint, never an effective-state
// claim. This payload grants no authority over any physical resource.
struct ScopeTransitionCheckpoint {
    std::vector<std::string> committedScope;
    std::vector<std::string> targetScope;
    std::string phase = "pending";
};

// A scalar inverse delta, never a snapshot of the containing shared file.
// Paths are intentionally absent: routing comes from the trusted backend.
// The physical marker is derived from MutationRecord::id, not from input.
struct UndoRestoreDesktopScalar {
    std::string desktop;
    std::string setting;
    std::optional<std::string> originalLine;
    std::string appliedLine;
    std::optional<std::string> previousAppliedLine;
    std::vector<PolicyRef> owners;
    bool hadApplied = false;
    std::string phase = "ensure";
    // GNOME key + lock form one protected scalar. A foreign original lock
    // is restored exactly; its existence never authorizes deleting it.
    std::optional<std::string> originalLockLine;
    // Digests authorize retry of a stale/partially published native cache.
    // Rebuild always derives bytes from current sources, never restores a
    // whole compiled database snapshot. Empty for non-GNOME scalars.
    std::string compiledBeforeDigest;
    std::string compiledTargetDigest;
};

// Creation proof for a fixed GNOME resource route. No arbitrary path and no
// foreign file snapshot. Physical markers bind the artifact to the journal ID.
struct UndoOwnDesktopArtifact {
    std::string kind;
    std::string phase = "ensure";
    bool hadApplied = false;
    std::uint64_t device = 0;
    std::uint64_t inode = 0;
};

// Fixed trusted DM route; no path or foreign-file snapshot.
struct UndoRemoveDisplayManagerBlock {
    std::string manager;
    unsigned route = 0;
    std::vector<std::string> seats;
    bool createdFile = false;
    std::uint64_t creationDevice = 0;
    std::uint64_t creationInode = 0;
    std::string separator;
    bool hadApplied = false;
    std::string phase = "ensure";
};

// Whole-file state for /etc/role; the LDAP backend projects only its assignment.
struct UndoAltGroupConfig {
    std::optional<AtomicTargetState> original;
    std::optional<AtomicTargetState> before;
    std::optional<AtomicTargetState> published;
    bool releasing = false;
    // Exclusive /etc/role apply may replace drift without acquiring rollback
    // authority over the displaced foreign state.
    bool beforeOwned = true;
};

// The backup and link are exchanged within /etc/role.d. No role bytes are
// copied into the journal.
struct UndoAltRoleFile {
    std::uint64_t device;
    std::uint64_t fileInode;
    std::uint64_t linkInode;
    bool releasing = false;
};

// One suppressed service fragment. The physical witness uses the record id.
// Anchors describe adjacent auth rules, never whole-file rollback history.
struct UndoRestorePamSuppression {
    std::string service;
    std::string original;
    std::string previousAnchor;
    std::string nextAnchor;
    bool releasing = false;
};

using UndoPayload = std::variant<
    UndoRemoveManagedSetting,
    UndoReleaseSudoGlobalDefault,
    UndoReleaseSudoScopedDefaults,
    UndoReleaseSudoAuthentication,
    UndoRemoveSshManagedPolicy,
    UndoReleaseSshMfa,
    UndoRemoveUserCreationManagedPolicy,
    UndoRemoveFirewallPolicy,
    UndoRemoveGrubManagedSetting,
    UndoRemoveSssdManagedSetting,
    SssdJournalOwnership,
    UndoRestoreKerberosScalar,
    UndoDisablePamCapability,
    UndoRemovePamProviderManagedEntry,
    UndoRemovePamProviderManagedFlag,
    UndoOwnPamProviderContainer,
    UndoRemoveIdentityLoginDefsManagedPolicy,
    ScopeTransitionCheckpoint,
    UndoRestoreDesktopScalar,
    UndoOwnDesktopArtifact,
    UndoRemoveDisplayManagerBlock,
    UndoAltGroupConfig,
    UndoAltRoleFile,
    UndoRestorePamSuppression>;

struct UndoAction {
    MutationBackend backend = MutationBackend::Sysctl;
    UndoPayload payload;
};

struct MutationRecord {
    MutationId id = 0;
    PolicyRef policy;
    std::string resource;
    UndoAction undo;
    MutationStatus status = MutationStatus::Prepared;
    std::int64_t createdAtEpoch = 0;
    std::int64_t updatedAtEpoch = 0;
    std::string error;

    bool isActive() const {
        return status == MutationStatus::Prepared ||
               status == MutationStatus::Applied ||
               status == MutationStatus::RollbackFailed;
    }
};

// Shared pure schema guard for backend preflight and journal admission.
bool validateDisplayManagerMutationRecord(const MutationRecord&, std::string& error);

std::string mutationStatusToString(MutationStatus status);
bool mutationStatusFromString(const std::string& value, MutationStatus& status);
std::string mutationBackendToString(MutationBackend backend);
bool mutationBackendFromString(const std::string& value, MutationBackend& backend);
std::string undoActionTypeName(const UndoAction& action);

} // namespace fic::rollback

#endif // FIC_ROLLBACK_MUTATION_RECORD_H
