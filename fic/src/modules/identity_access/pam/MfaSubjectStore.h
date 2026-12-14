#pragma once

#include "MfaProfile.h"

#include <fic/core/runtime/FicRuntimePaths.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace fic::identity::pam::mfa_v2 {

struct Subject {
    std::uint32_t uid{};
    std::string name;
};

struct Empty {};

struct Grant {
    std::uint64_t id{};
    MfaProfile profile;
    std::uint64_t activation{};
    std::uint64_t issued{};
    std::uint64_t expires{};
    unsigned remaining{};
    std::string verifier; // 32 binary bytes, never the bearer token
    std::vector<std::uint64_t> attempts;
};

struct TotpRegistration {
    TotpProvisioning provisioning;
    std::string secret;
    std::uint64_t lastAccepted{};
};

struct HotpRegistration {
    HotpProvisioning provisioning;
    std::string secret;
    std::uint64_t nextCounter{};
};

enum class KeyProtocol { U2f, Fido2 };

struct Credential {
    KeyProtocol protocol{};
    std::string id;
    std::string publicKey; // ES256, x || y
};

struct FidoRegistration {
    std::string relyingParty;
    std::vector<Credential> keys;
};

struct Confirmed {
    std::uint64_t generation{};
    std::variant<TotpRegistration, HotpRegistration, FidoRegistration> factor;
};

struct SubjectData {
    std::variant<Empty, Grant, Confirmed> state;
    std::vector<std::uint64_t> otpAttempts;
};

struct SubjectRecord {
    Subject subject;
    std::string incarnation; // 16 bytes, new on every exclusive create
    std::uint64_t revision{};
    SubjectData data;
};

inline constexpr std::size_t maxRecordBytes = 4096;
std::optional<std::string> encodeRecord(const SubjectRecord&);
std::optional<SubjectRecord> decodeRecord(const std::string&);
bool compatible(const MfaProfile&, const SubjectData&);

enum class StoreStatus {
    Unavailable, Busy, Missing, Unsafe, Corrupt, Unowned, WrongSubject, Incompatible,
    Ready, Invalid, Conflict, LastRegistration, WriteFailed, DurabilityUnknown,
    Created, Updated, Removed, ReceiptCleanupFailed
};

struct Snapshot {
    SubjectRecord record;
    std::string objectWitness;
    std::string receiptWitness;
};

struct StoreRead {
    StoreStatus status{};
    // Incompatible records are available only for explicit retirement.
    std::optional<Snapshot> snapshot;
};

struct StorePaths {
    std::filesystem::path records{"/etc/security/fic-mfa-v2"};
    std::filesystem::path receipts{"/etc/security/fic-mfa-v2-confirmed"};
    std::filesystem::path runtime{fic::core::FicRuntimePaths::get().runtimeDir / "mfa-v2"};
    std::filesystem::path passwd{"/etc/passwd"};
};

// Paths, current profile and release authority must come from trusted callers.
// Directories are provisioned separately. No administrative or PAM entrypoint.
struct InventoryEntry {
    std::uint32_t uid;
    StoreStatus status;
    // Internal only. Never serialize a snapshot into an IPC response.
    std::optional<Snapshot> proven;
    bool missingObject{}, missingReceipt{};
};

class MfaSubjectStore {
public:
    std::optional<Subject> resolve(const std::string& name) const;
    MfaSubjectStore(StorePaths paths, MfaProfile profile);
    [[nodiscard]] std::optional<std::vector<InventoryEntry>> inventory() const;
    [[nodiscard]] StoreStatus retireOrphan(const Snapshot&) const;
    [[nodiscard]] StoreRead read(const Subject&) const;
    [[nodiscard]] StoreStatus create(const Subject&, const SubjectData&) const;
    [[nodiscard]] StoreStatus update(const Snapshot&, const SubjectData&) const;
    // With MFA active the caller must identify another confirmed local subject.
    // The store proves that subject again under the same lock as the withdrawal.
    [[nodiscard]] StoreStatus revoke(const Snapshot&, const Subject& survivor) const;
    [[nodiscard]] StoreStatus revokeReleased(const Snapshot&, ProfileChangeFacts) const;
    [[nodiscard]] StoreStatus eraseEmpty(const Snapshot&) const;

private:
    friend class MfaEnrollmentFlow;
    // Only the private provider copy used by an active flow has a gate.
    std::function<bool()> enrollmentGate_;
    StoreStatus grantOperation(const Subject&, bool retire,
        const std::function<bool(const Snapshot*, SubjectData&)>& prepare,
        const std::function<bool()>& admit, Snapshot* committed) const;
    friend class MfaOtp;
    friend class MfaFido;
    using Deadline = std::chrono::steady_clock::time_point;
    StoreRead readUntil(const Subject&, Deadline) const;
    StoreStatus finishFido(const Snapshot&, const SubjectData* next, Deadline,
                           const std::function<bool()>& admit) const;
    // Called only with a submitted answer. False discards the in-memory changes.
    StoreStatus applyOtp(const Subject&, const Snapshot* expected,
                         const std::function<bool(SubjectRecord&)>& evaluate) const;
    StorePaths paths_;
    MfaProfile profile_;
    StoreStatus withdraw(const Snapshot&, const Subject* survivor) const;
};

} // namespace fic::identity::pam::mfa_v2
